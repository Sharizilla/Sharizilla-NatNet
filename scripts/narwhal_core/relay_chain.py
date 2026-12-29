"""Overseas chain node management and server-side relay pool synchronization."""
import ipaddress
import re
import urllib.parse

from .api_client import _http_request
from .constants import DEFAULT_HY2_SNI, DEFAULT_SNI, RELAY_REGION_META
from .registry import (
    _find_vm_or_node,
    _mutate_registry_locked,
    ensure_account_credentials,
    load_registry,
    save_registry,
    sync_to_portal,
)
from .singbox_config import _format_primary_hy2_title
from .ssh_guard import (
    _detect_egress_detailed,
    _find_chain_entry_ips_for_exit,
    _get_managed_vm_ips,
    _normalize_ip,
)


def register_chain_node(
    entry_query: str,
    exit_query: str,
    title: str = None,
    proto: str = "vless",
    group: str = None,
    up_mbps: int = None,
    down_mbps: int = None,
) -> bool:
    reg = load_registry()
    e_kind, entry_obj = _find_vm_or_node(reg, entry_query, prefer_hy2=True)
    x_kind, exit_obj = _find_vm_or_node(reg, exit_query, prefer_hy2=(proto == "hy2"))

    if not entry_obj:
        print(f"[Error] 未找到匹配的前置入口节点: '{entry_query}'")
        return False
    if not exit_obj:
        print(f"[Error] 未找到匹配的落地出口节点: '{exit_query}'")
        return False

    if e_kind == "node":
        entry_title = entry_obj["title"]
        entry_vm_id = entry_obj.get("vm_id", entry_obj["id"])
        entry_up = int(entry_obj.get("up_mbps") or 0)
        entry_down = int(entry_obj.get("down_mbps") or 0)
    else:
        entry_vm_id = entry_obj["vm_id"]
        matching = [
            n for n in reg.get("nodes", [])
            if n.get("vm_id") == entry_vm_id and n.get("type") == "hysteria2" and not n.get("detour") and not n.get("pool") and not n.get("group") and not n.get("disabled")
        ]
        if not matching:
            matching = [
                n for n in reg.get("nodes", [])
                if n.get("vm_id") == entry_vm_id and n.get("type") == "hysteria2" and not n.get("detour") and not n.get("pool") and not n.get("disabled")
            ]
        entry_title = matching[0]["title"] if matching else _format_primary_hy2_title(entry_obj.get("label", ""))
        entry_up = int(matching[0].get("up_mbps") or entry_obj.get("client_up_mbps") or 0) if matching else int(entry_obj.get("client_up_mbps") or 0)
        entry_down = int(matching[0].get("down_mbps") or entry_obj.get("client_down_mbps") or 0) if matching else int(entry_obj.get("client_down_mbps") or 0)

    if proto == "hy2":
        if x_kind == "vm":
            exit_vm_id = exit_obj["vm_id"]
            exit_host = exit_obj["host"]
            exit_port = exit_obj.get("hy2_main_port")
            exit_pwd = exit_obj.get("hy2_pwd")
            exit_sni = exit_obj.get("hy2_sni", DEFAULT_HY2_SNI)
            exit_cert = exit_obj.get("hy2_cert_sha256", "")
            exit_spki = exit_obj.get("hy2_spki_sha256", "")
            exit_up = int(exit_obj.get("client_up_mbps") or 0)
            exit_down = int(exit_obj.get("client_down_mbps") or 0)
            exit_label = exit_obj.get("label", exit_vm_id[:8])
        else:
            exit_vm_id = exit_obj.get("vm_id", exit_obj["id"])
            exit_host = exit_obj["server"]
            exit_port = exit_obj.get("port")
            exit_pwd = exit_obj.get("password")
            exit_sni = exit_obj.get("sni", DEFAULT_HY2_SNI)
            exit_cert = exit_obj.get("cert_sha256", "")
            exit_spki = exit_obj.get("spki_sha256", "")
            exit_up = int(exit_obj.get("up_mbps") or 0)
            exit_down = int(exit_obj.get("down_mbps") or 0)
            exit_label = exit_obj.get("title", exit_vm_id[:8])
        if exit_vm_id == entry_vm_id:
            print(f"[Error] 禁止创建自环链式节点: 入口与出口均为同一实例 ({entry_vm_id[:8]})！")
            return False

        if not exit_pwd or not exit_port:
            print(f"[Error] 落地节点 '{exit_label}' 缺少 Hysteria 2 参数！")
            return False

        if not title:
            title = f"{exit_label}-UDP中转"

        # 双层 Hy2 严禁内外同速 Brutal：若外层已开 Brutal，默认内层切 0/0 原生 BBR 防双向重传踩踏（显式传 --up-mbps/--down-mbps 可覆写）
        if entry_up > 0 or entry_down > 0:
            cap_up, cap_down = 0, 0
        else:
            cap_up = exit_up if exit_up > 0 else 0
            cap_down = exit_down if exit_down > 0 else 0

        chain_id = f"chain-hy2-{exit_vm_id[:8]}-via-{entry_vm_id[:8]}"
        chain_entry = {
            "id": chain_id,
            "vm_id": exit_vm_id,
            "title": title,
            "type": "hysteria2",
            "server": exit_host,
            "port": exit_port,
            "password": exit_pwd,
            "sni": exit_sni,
            "cert_sha256": exit_cert,
            "spki_sha256": exit_spki,
            "insecure": not bool(exit_spki),
            "detour": entry_title,
        }
        if cap_up > 0 and cap_down > 0:
            chain_entry["up_mbps"] = cap_up
            chain_entry["down_mbps"] = cap_down
    else:
        # 当通过节点标题（如 "优选-日本"）匹配到 hy2 节点但目标是 VLESS 落地时，自动反查其所属 VM 元数据
        if x_kind == "node" and exit_obj.get("type") != "vless":
            mapped_vid = exit_obj.get("vm_id")
            if mapped_vid and mapped_vid in (reg.get("vms") or {}):
                x_kind = "vm"
                exit_obj = {"vm_id": mapped_vid, **reg["vms"][mapped_vid]}
        if x_kind == "vm":
            exit_vm_id = exit_obj["vm_id"]
            exit_host = exit_obj["host"]
            exit_port = exit_obj.get("vless_port")
            exit_uuid = exit_obj.get("vless_uuid")
            exit_pbk = exit_obj.get("vless_pbk")
            exit_sid = exit_obj.get("vless_sid")
            exit_sni = exit_obj.get("vless_sni", DEFAULT_SNI)
            exit_label = exit_obj.get("label", exit_vm_id[:8])
        else:
            exit_vm_id = exit_obj.get("vm_id", exit_obj["id"])
            exit_host = exit_obj["server"]
            exit_port = exit_obj.get("port")
            exit_uuid = exit_obj.get("uuid")
            exit_pbk = exit_obj.get("pbk")
            exit_sid = exit_obj.get("sid")
            exit_sni = exit_obj.get("sni", DEFAULT_SNI)
            exit_label = exit_obj.get("title", exit_vm_id[:8])
        if exit_vm_id == entry_vm_id:
            print(f"[Error] 禁止创建自环链式节点: 入口与出口均为同一实例 ({entry_vm_id[:8]})！")
            return False

        if not exit_uuid or not exit_pbk or not exit_port:
            print(f"[Error] 落地节点 '{exit_label}' 尚未启用海外中转落地 VLESS 引擎！请先执行: python narwhal_cli.py deploy-vpn {exit_vm_id} --enable-vless-exit")
            return False

        if not title:
            title = f"{exit_label}-中转"

        chain_id = f"chain-{exit_vm_id[:8]}-via-{entry_vm_id[:8]}"
        chain_entry = {
            "id": chain_id,
            "vm_id": exit_vm_id,
            "title": title,
            "type": "vless",
            "server": exit_host,
            "port": exit_port,
            "uuid": exit_uuid,
            "network": "tcp",
            "tls": True,
            "reality": True,
            "pbk": exit_pbk,
            "sid": exit_sid,
            "sni": exit_sni,
            "detour": entry_title,
        }

    existing_nodes = reg.get("nodes", [])
    prev_entry = next((n for n in existing_nodes if n.get("id") == chain_id), None)
    if proto == "hy2":
        if up_mbps is not None or down_mbps is not None:
            eff_up = max(0, int(up_mbps if up_mbps is not None else down_mbps))
            eff_dn = max(0, int(down_mbps if down_mbps is not None else up_mbps))
            if (eff_up > 0) != (eff_dn > 0):
                print(f"[Error] 非法双层 Hy2 限速组合: up_mbps={eff_up}, down_mbps={eff_dn}（切内层 BBR 请传双 0，Brutal 请传双正整数）")
                return False
            chain_entry["up_mbps"] = eff_up
            chain_entry["down_mbps"] = eff_dn
        elif prev_entry is not None and "up_mbps" in prev_entry and "down_mbps" in prev_entry:
            # 未显式传参时，保留已有双层 Hy2 链式节点手工调优的速率设定（如 美西-日转UDP 10/12M 或内层 BBR 0/0）
            chain_entry["up_mbps"] = int(prev_entry["up_mbps"])
            chain_entry["down_mbps"] = int(prev_entry["down_mbps"])
    eff_group = group if group is not None else (prev_entry.get("group") if prev_entry else None)
    if eff_group:
        chain_entry["group"] = eff_group

    clean_title = str(chain_entry.get("title") or "").strip()
    chain_entry["title"] = clean_title
    dup_node = next(
        (n for n in existing_nodes if n.get("id") != chain_id and str(n.get("title") or "").strip() == clean_title),
        None,
    )
    if dup_node:
        print(f"[Error] 节点标题重复：'{clean_title}' 已被节点 {dup_node.get('id')} 占用，已取消写入注册表！")
        return False

    old_chain_title = prev_entry.get("title") if prev_entry else None

    def _apply_chain(latest_reg: dict) -> None:
        cur_nodes = latest_reg.get("nodes", [])
        conflict = next(
            (n for n in cur_nodes if n.get("id") != chain_id and str(n.get("title") or "").strip() == clean_title),
            None,
        )
        if conflict:
            raise RuntimeError(f"节点标题重复：'{clean_title}' 已被节点 {conflict.get('id')} 占用")
        new_nodes = []
        replaced = False
        for n in cur_nodes:
            if n.get("id") == chain_id:
                new_nodes.append(chain_entry)
                replaced = True
            else:
                if old_chain_title and old_chain_title != clean_title and n.get("detour") == old_chain_title:
                    n = dict(n)
                    n["detour"] = clean_title
                new_nodes.append(n)
        if not replaced:
            new_nodes.append(chain_entry)
        latest_reg["nodes"] = new_nodes
        ensure_account_credentials(latest_reg)

    reg = _mutate_registry_locked(_apply_chain)
    grp_desc = f" [组: {eff_group}]" if eff_group else ""
    print(f"-> 已添加链式节点至注册表: {clean_title}{grp_desc} (detour -> {entry_title})")
    return sync_to_portal(reg, save_first=False)


def delete_portal_node(node_query: str, cascade: bool = False, allow_multi: bool = False) -> bool:
    reg = load_registry()
    q = str(node_query or "").strip().lower()
    if not q:
        print("[Error] 节点匹配关键字不能为空")
        return False
    nodes = reg.get("nodes", [])
    exact = [
        n for n in nodes
        if q == str(n.get("id", "")).strip().lower() or q == str(n.get("title", "")).strip().lower()
    ]
    if exact:
        matched = exact
    else:
        matched = [
            n for n in nodes
            if q in str(n.get("id", "")).lower() or q in str(n.get("title", "")).lower()
        ]
    if not matched:
        print(f"[Error] 未找到匹配节点: '{node_query}'")
        return False
    if len(matched) > 1 and not allow_multi:
        print(f"[Error] 关键字 '{node_query}' 命中了 {len(matched)} 个节点，为防批量误删已拒绝执行：")
        for n in matched:
            print(f"        - {n.get('id')} ({n.get('title')})")
        print("        请传入精确的节点 ID/完整标题，或显式追加 --all 确认批量删除。")
        return False

    # 不动点递归查找所有直接及多跳间接依赖的链式节点
    matched_ids = {n.get("id") for n in matched if n.get("id") is not None}
    drop_ids = set(matched_ids)
    removed_titles = {n.get("title") for n in matched if n.get("title")}
    dependent_chains = []
    while True:
        added = [
            n for n in nodes
            if n.get("id") not in drop_ids and n.get("detour") in removed_titles
        ]
        if not added:
            break
        dependent_chains.extend(added)
        for n in added:
            drop_ids.add(n.get("id"))
            if n.get("title"):
                removed_titles.add(n.get("title"))
    if dependent_chains and not cascade:
        dep_names = ", ".join(str(n.get("title") or n.get("id")) for n in dependent_chains)
        print(
            f"[Error] 拒绝删除：以下链式中转节点（含多跳）依赖待删除节点作为前置 detour: {dep_names}"
        )
        print("        为避免推送损坏配置导致客户端报错，请先删除依赖链式节点，或追加 --cascade 联动移除。")
        return False

    if not cascade:
        drop_ids = set(matched_ids)
    dropped_nodes = [n for n in nodes if n.get("id") in drop_ids]
    removed = [str(n.get("title") or n.get("id")) for n in dropped_nodes]
    dropped_relay_keys = {
        (str(n.get("pool") or ""), str(n.get("exit_key") or ""))
        for n in dropped_nodes
        if n.get("pool") and n.get("exit_key")
    }

    def _apply_delete(latest_reg: dict) -> None:
        cur_nodes = latest_reg.get("nodes") or []
        eff_drop_ids = set(drop_ids)
        if not cascade:
            cur_removed_titles = {n.get("title") for n in cur_nodes if n.get("id") in eff_drop_ids and n.get("title")}
            late_deps = [
                n for n in cur_nodes
                if n.get("id") not in eff_drop_ids and n.get("detour") in cur_removed_titles
            ]
            if late_deps:
                dep_names_late = ", ".join(str(n.get("title") or n.get("id")) for n in late_deps)
                raise RuntimeError(f"并发冲突拒绝删除：检测到依赖该前置 detour 的链式节点: {dep_names_late}")
        else:
            cur_removed_titles = {n.get("title") for n in cur_nodes if n.get("id") in eff_drop_ids and n.get("title")}
            while True:
                more = [n for n in cur_nodes if n.get("id") not in eff_drop_ids and n.get("detour") in cur_removed_titles]
                if not more:
                    break
                for n in more:
                    eff_drop_ids.add(n.get("id"))
                    if n.get("title"):
                        cur_removed_titles.add(n.get("title"))
        latest_reg["nodes"] = [n for n in cur_nodes if n.get("id") not in eff_drop_ids]
        if dropped_relay_keys:
            rpools = latest_reg.get("relay_pools") or {}
            for pid, ekey in dropped_relay_keys:
                if pid in rpools and isinstance(rpools[pid], dict):
                    rpools[pid]["exits"] = [
                        ex for ex in (rpools[pid].get("exits") or [])
                        if str(ex.get("key") or "") != ekey
                    ]
                    if not rpools[pid]["exits"]:
                        del rpools[pid]
        ensure_account_credentials(latest_reg)

    reg = _mutate_registry_locked(_apply_delete)
    print(f"-> 已移除节点: {', '.join(removed)}")
    return sync_to_portal(reg, save_first=False)


def purge_retired_vm_from_registry(vm_id: str) -> dict:
    """
    原子剔除已退订/退役实例在 nodes_registry.json 中的全部关联状态：
    1. 移除 vms[vm_id]，并自动清理其余实例指向该实例的悬空 ssh_jump_vm_id；
    2. 移除以该实例为入口的 relay_pools；
    3. 移除该实例名下直连/备用节点及所有直接或间接依赖它的链式中转节点 (chain-*)；
    4. 重整 accounts 一人一密凭据表（自动剥离已退役 VM 密码/UUID）与 relay-* 节点。
    """
    target_full = str(vm_id or "").strip().lower()
    short_id = target_full[:8]
    if len(short_id) < 4:
        raise ValueError(f"非法实例 ID: {vm_id!r}")

    summary = {
        "short_id": short_id,
        "removed_vms": [],
        "removed_nodes": [],
        "removed_pools": [],
        "cleared_jump_refs": [],
        "host_ip": "",
        "ssh_port": None,
        "shared_host_ip_in_use": False,
        "active_nodes_remaining": 0,
    }

    def _apply(latest_reg: dict) -> None:
        cur_vms = latest_reg.get("vms") or {}
        drop_vm_keys = [
            k for k in list(cur_vms.keys())
            if str(k).lower() == target_full or (len(short_id) == 8 and str(k)[:8].lower() == short_id)
        ]
        retired_ip_norm = ""
        for k in drop_vm_keys:
            vmeta = cur_vms.pop(k, None) or {}
            summary["removed_vms"].append(str(vmeta.get("label") or k[:8]))
            raw_h = str(vmeta.get("host") or "").strip()
            if raw_h and not summary["host_ip"]:
                summary["host_ip"] = raw_h
                try:
                    retired_ip_norm = _normalize_ip(raw_h)
                except ValueError:
                    retired_ip_norm = raw_h
            if vmeta.get("ssh_port") and summary["ssh_port"] is None:
                summary["ssh_port"] = int(vmeta["ssh_port"])

        for rem_vid, rem_meta in cur_vms.items():
            if not isinstance(rem_meta, dict):
                continue
            jmp = str(rem_meta.get("ssh_jump_vm_id") or "").strip().lower()
            if jmp and (jmp == target_full or jmp.startswith(short_id) or (len(jmp) >= 4 and short_id.startswith(jmp))):
                rem_meta.pop("ssh_jump_vm_id", None)
                summary["cleared_jump_refs"].append(str(rem_meta.get("label") or str(rem_vid)[:8]))
            if retired_ip_norm:
                rem_h = str(rem_meta.get("host") or "").strip()
                if rem_h:
                    try:
                        rem_norm = _normalize_ip(rem_h)
                    except ValueError:
                        rem_norm = rem_h
                    if rem_norm == retired_ip_norm:
                        summary["shared_host_ip_in_use"] = True

        cur_pools = latest_reg.get("relay_pools") or {}
        removed_pool_ids = set()
        for pid in list(cur_pools.keys()):
            evid = str((cur_pools[pid] or {}).get("entry_vm_id") or "").strip().lower()
            if evid == target_full or (len(short_id) == 8 and evid[:8] == short_id):
                removed_pool_ids.add(pid)
                summary["removed_pools"].append(pid)
                del cur_pools[pid]

        cur_nodes = latest_reg.get("nodes") or []
        drop_indices: set[int] = set()
        removed_titles: set[str] = set()
        for idx, n in enumerate(cur_nodes):
            if not isinstance(n, dict):
                continue
            n_vid = str(n.get("vm_id") or "").strip().lower()
            n_id = str(n.get("id") or "").strip().lower()
            hit_vm = bool(n_vid and (n_vid == target_full or (len(short_id) == 8 and n_vid[:8] == short_id)))
            hit_pool = bool(n.get("pool") and n.get("pool") in removed_pool_ids)
            hit_id = bool(len(short_id) == 8 and (n_id == short_id or n_id.startswith(f"{short_id}-") or f"-{short_id}" in n_id))
            if hit_vm or hit_pool or hit_id:
                drop_indices.add(idx)
                if n.get("title"):
                    removed_titles.add(str(n["title"]))

        while True:
            added_any = False
            for idx, n in enumerate(cur_nodes):
                if idx in drop_indices or not isinstance(n, dict):
                    continue
                if n.get("detour") and str(n.get("detour")) in removed_titles:
                    drop_indices.add(idx)
                    if n.get("title"):
                        removed_titles.add(str(n["title"]))
                    added_any = True
            if not added_any:
                break

        summary["removed_nodes"] = [
            str(cur_nodes[idx].get("title") or cur_nodes[idx].get("id"))
            for idx in sorted(drop_indices)
        ]
        latest_reg["nodes"] = [n for idx, n in enumerate(cur_nodes) if idx not in drop_indices]
        ensure_account_credentials(latest_reg)
        _refresh_relay_portal_nodes(latest_reg)
        summary["active_nodes_remaining"] = sum(
            1 for n in (latest_reg.get("nodes") or [])
            if isinstance(n, dict) and not n.get("disabled")
        )

    reg_after = _mutate_registry_locked(_apply)
    summary["reg"] = reg_after
    return summary


def _normalize_relay_region(raw_name: str) -> tuple[str, str, str, int]:
    """Map an upstream proxy name like 'Hong Kong-VLESS' or '🇸🇬 Singapore 3²' into (key, title, region, sort_order)."""
    base = re.sub(r"-(?:VLESS|Hy2|Hysteria2|Trojan|VMess)$", "", str(raw_name or "").strip(), flags=re.I)
    # Strip leading emoji/non-ASCII prefixes and trailing node index / superscript digits (e.g. '🇸🇬 Singapore 3²').
    ascii_base = re.sub(r"[^\x20-\x7e]+", " ", base).strip()
    ascii_base = re.sub(r"[\s0-9]+$", "", ascii_base).strip()
    key = re.sub(r"[^a-z0-9]+", "", ascii_base.lower())[:16] or "exit"
    if key in RELAY_REGION_META:
        title, region, order = RELAY_REGION_META[key]
        return key, title, region, order
    short_base = ascii_base[:6] if ascii_base else key[:6]
    return key, f"🌐 {short_base}-落地", key[:2], 99


def _select_exit_protocol(exit_cfg: dict, prefer_proto: str, cap_up: int = 0, cap_down: int = 0) -> dict:
    """Select active protocol ('hysteria2' or 'vless') on a relay exit without cross-protocol field clobbering."""
    out = dict(exit_cfg)
    want_hy2 = str(prefer_proto or "hy2").lower() in ("hy2", "hysteria2")
    has_hy2 = bool(out.get("hy2_password") or out.get("password"))
    has_vless = bool(out.get("uuid") and out.get("pbk"))
    if want_hy2 and has_hy2:
        out["type"] = "hysteria2"
        if out.get("hy2_server"):
            out["server"] = out["hy2_server"]
        if out.get("hy2_port"):
            out["port"] = int(out["hy2_port"])
        if out.get("hy2_sni"):
            out["sni"] = out["hy2_sni"]
        out["password"] = str(out.get("hy2_password") or out.get("password"))
        out.setdefault("insecure", True)
        if cap_up > 0 and cap_down > 0:
            out["up_mbps"] = int(cap_up)
            out["down_mbps"] = int(cap_down)
        else:
            out.pop("up_mbps", None)
            out.pop("down_mbps", None)
    elif has_vless:
        out["type"] = "vless"
        if out.get("vless_server"):
            out["server"] = out["vless_server"]
        if out.get("vless_port"):
            out["port"] = int(out["vless_port"])
        if out.get("vless_sni"):
            out["sni"] = out["vless_sni"]
        out.pop("up_mbps", None)
        out.pop("down_mbps", None)
    elif has_hy2:
        out["type"] = "hysteria2"
        if out.get("hy2_server"):
            out["server"] = out["hy2_server"]
        if out.get("hy2_port"):
            out["port"] = int(out["hy2_port"])
        if out.get("hy2_sni"):
            out["sni"] = out["hy2_sni"]
        out["password"] = str(out.get("hy2_password") or out.get("password"))
        out.setdefault("insecure", True)
        if cap_up > 0 and cap_down > 0:
            out["up_mbps"] = int(cap_up)
            out["down_mbps"] = int(cap_down)
        else:
            out.pop("up_mbps", None)
            out.pop("down_mbps", None)
    return out


def _parse_upstream_clash_exits(
    raw_yaml: str,
    prefer_proto: str = "hy2",
    cap_up: int = 0,
    cap_down: int = 0,
) -> list[dict]:
    """Parse upstream Clash YAML proxies into deduplicated server-side outbound definitions."""
    import yaml

    data = yaml.safe_load(raw_yaml)
    proxies = data.get("proxies", []) if isinstance(data, dict) else []
    by_region = {}
    for p in proxies:
        if not isinstance(p, dict):
            continue
        pname = str(p.get("name") or "").strip()
        ptype = str(p.get("type") or "").lower()
        server = str(p.get("server") or "").strip()
        port = p.get("port")
        if not pname or not server or not port or ptype not in ("vless", "hysteria2"):
            continue
        key, title, region, order = _normalize_relay_region(pname)
        item = by_region.setdefault(
            key,
            {
                "key": key,
                "region": region,
                "title": title,
                "outbound_tag": f"exit-{key}",
                "server": server,
                "port": int(port),
                "_order": order,
            },
        )
        if ptype == "vless":
            v_net = str(p.get("network") or "tcp").strip().lower()
            if v_net not in ("", "tcp"):
                continue
            ropts = p.get("reality-opts") or {}
            pbk = str(ropts.get("public-key") or "").strip()
            uuid_val = str(p.get("uuid") or "").strip()
            if not uuid_val or not pbk:
                continue
            v_sni = str(p.get("servername") or "www.microsoft.com")
            item.update({
                "vless_server": server,
                "vless_port": int(port),
                "vless_sni": v_sni,
                "uuid": uuid_val,
                "network": "tcp",
                "fp": str(p.get("fingerprint") or p.get("client-fingerprint") or "chrome"),
                "pbk": pbk,
                "sid": str(ropts.get("short-id") or ""),
            })
            if p.get("flow"):
                item["flow"] = str(p["flow"])
            else:
                item.pop("flow", None)
        else:
            pwd_val = str(p.get("password") or "").strip()
            if not pwd_val:
                continue
            h_sni = str(p.get("sni") or "www.microsoft.com")
            item.update({
                "hy2_server": server,
                "hy2_port": int(port),
                "hy2_sni": h_sni,
                "hy2_password": pwd_val,
                "password": pwd_val,
                "insecure": bool(p.get("skip-cert-verify", True)),
            })

    ordered = []
    for item in sorted(by_region.values(), key=lambda x: (x.pop("_order", 99), x["key"])):
        selected = _select_exit_protocol(item, prefer_proto=prefer_proto, cap_up=cap_up, cap_down=cap_down)
        if selected.get("type") in ("vless", "hysteria2"):
            ordered.append(selected)
    return ordered


def _refresh_relay_portal_nodes(reg: dict, entry_vm_id: str = None) -> None:
    """Sync reg['nodes'] relay-landing-* entries to mirror entry VM Hy2 params & pool exits."""
    vms = reg.get("vms") or {}
    accounts = reg.get("accounts") or {}
    admin_acc = next((acc for acc in accounts.values() if acc.get("uid") == "u_admin"), None)
    pools = reg.get("relay_pools") or {}

    def _should_drop_relay_node(n: dict) -> bool:
        nid = str(n.get("id") or "")
        npool = str(n.get("pool") or "")
        if not (npool or nid.startswith("relay-")):
            return False
        if not entry_vm_id:
            return True
        if npool in pools:
            return str((pools[npool] or {}).get("entry_vm_id") or "") == str(entry_vm_id)
        return str(n.get("vm_id") or "") == str(entry_vm_id)

    kept_nodes = [
        n for n in (reg.get("nodes") or [])
        if not _should_drop_relay_node(n)
    ]

    for pid, pool_cfg in pools.items():
        vid = str(pool_cfg.get("entry_vm_id") or "")
        if entry_vm_id and vid != str(entry_vm_id):
            continue
        vinfo = vms.get(vid)
        if not vinfo:
            continue
        entry_hy2_node = next(
            (n for n in kept_nodes if n.get("vm_id") == vid and n.get("type") == "hysteria2" and not n.get("detour") and not n.get("pool")),
            None,
        )
        entry_title = (entry_hy2_node or {}).get("title") or _format_primary_hy2_title(vinfo.get("label", vid[:8]))
        hy2_ports = vinfo.get("hy2_ports") or []
        ports_str = (entry_hy2_node or {}).get("ports") or ",".join(str(p) for p in hy2_ports)
        sb_ports = (entry_hy2_node or {}).get("singbox_ports") or [f"{p}:{p}" for p in hy2_ports]
        group_name = pool_cfg.get("group") or "🌐 落地IP"

        for ex in (pool_cfg.get("exits") or []):
            ek = ex.get("key")
            if not ek:
                continue
            cred_key = f"{vid}:{ek}"
            admin_pwd = ((admin_acc or {}).get("hy2_pwds") or {}).get(cred_key) or vinfo.get("hy2_pwd") or ""
            kept_nodes.append({
                "id": f"relay-{pid}-{ek}",
                "vm_id": vid,
                "pool": pid,
                "group": group_name,
                "exit_key": ek,
                "cred_key": cred_key,
                "relay_entry_title": entry_title,
                "title": ex.get("title") or ek,
                "type": "hysteria2",
                "server": vinfo["host"],
                "port": int(vinfo["hy2_main_port"]),
                "ports": ports_str,
                "singbox_ports": sb_ports,
                "hop_interval": (entry_hy2_node or {}).get("hop_interval") or vinfo.get("hy2_hop_interval") or "60s",
                "up_mbps": int(vinfo["client_up_mbps"]) if vinfo.get("client_up_mbps") is not None else 0,
                "down_mbps": int(vinfo["client_down_mbps"]) if vinfo.get("client_down_mbps") is not None else 0,
                "password": admin_pwd,
                "sni": vinfo.get("hy2_sni") or DEFAULT_HY2_SNI,
                "cert_sha256": vinfo.get("hy2_cert_sha256") or "",
                "spki_sha256": vinfo.get("hy2_spki_sha256") or "",
                "insecure": not bool(vinfo.get("hy2_spki_sha256")),
            })

    reg["nodes"] = kept_nodes


def sync_relay_pool(
    pool_id: str = "landing",
    sub_url: str = None,
    entry_query: str = None,
    quota_gb: float = None,
    reset_day: int = None,
    prefer_proto: str = None,
    from_cache: bool = False,
    deploy: bool = True,
    skip_active: bool = False,
    skip_chain_entries: bool = False,
    allow_self_restart: bool = False,
    allow_chain_entries: bool = False,
) -> bool:
    """拉取上游落地订阅（或切换缓存出口协议）并更新 relay_pools、一人一密派生凭据、入口服务端与门户。"""
    reg = load_registry()
    pools = reg.setdefault("relay_pools", {})
    pool = pools.get(pool_id) or {}

    eff_url = (sub_url or pool.get("sub_url") or "").strip()
    if not eff_url and not from_cache:
        raise RuntimeError(f"relay_pools['{pool_id}'] 缺少上游订阅链接，请传入 --sub-url")

    entry_vm_id = pool.get("entry_vm_id")
    if entry_query:
        kind, obj = _find_vm_or_node(reg, entry_query, prefer_hy2=True)
        if not obj:
            raise RuntimeError(f"未找到匹配的入口 VM/节点: {entry_query}")
        entry_vm_id = obj["vm_id"] if kind == "vm" else obj.get("vm_id")
    if not entry_vm_id or entry_vm_id not in (reg.get("vms") or {}):
        vms = reg.get("vms") or {}
        jp_vid = next(
            (vid for vid, v in vms.items() if "日本" in str(v.get("label", "")) or str(v.get("region", "")).upper() == "JP"),
            None,
        )
        entry_vm_id = jp_vid or next(iter(vms), "")
    if not entry_vm_id:
        raise RuntimeError("注册表中没有可用作中转入口的 VM")
    entry_vm = (reg.get("vms") or {}).get(entry_vm_id) or {}

    # 服务端第二跳 Hy2 出站统一保持 0/0 原生 QUIC BBR，防止双层 Brutal 丢包放大
    cap_up, cap_down = 0, 0
    eff_proto = (prefer_proto or pool.get("prefer_proto") or "hy2").lower()

    exits = None
    if not from_cache:
        import ipaddress as _ipaddr
        import urllib.parse as _urlp
        _pu = _urlp.urlparse(eff_url)
        if _pu.scheme.lower() not in ("http", "https") or not _pu.hostname:
            raise RuntimeError(f"非法上游订阅 URL scheme（仅允许 http/https）: {eff_url}")
        _hn = _pu.hostname.strip().lower()
        if _hn in ("localhost", "localhost.localdomain"):
            raise RuntimeError(f"拒绝访问本地回环订阅地址: {eff_url}")
        try:
            _ip_obj = _ipaddr.ip_address(_hn)
            if _ip_obj.is_private or _ip_obj.is_loopback or _ip_obj.is_link_local or _ip_obj.is_reserved or _ip_obj.is_multicast:
                raise RuntimeError(f"拒绝访问私网/回环/保留 IP 订阅地址: {eff_url}")
        except ValueError:
            pass
        print(f"[*] 正在拉取上游落地订阅 ({pool_id}, 目标协议: {eff_proto.upper()})...")
        try:
            st, _, _, raw = _http_request(
                eff_url,
                headers={"User-Agent": "clash-verge/v2.0.0"},
                timeout=25,
                err_prefix="拉取上游落地订阅失败",
            )
            if raw and len(raw) > 2 * 1024 * 1024:
                raise RuntimeError(f"上游订阅响应过大 ({len(raw)} B > 2MB 上限)，已拒绝解析")
            if st >= 400:
                raise RuntimeError(f"上游订阅返回 HTTP {st}")
            exits = _parse_upstream_clash_exits(
                raw.decode("utf-8", errors="replace"),
                prefer_proto=eff_proto,
                cap_up=cap_up,
                cap_down=cap_down,
            )
        except Exception as exc:
            if pool.get("exits"):
                print(f"  -> [Warning] 上游拉取异常 ({exc})，自动回退使用本地已缓存的 {len(pool['exits'])} 个出口参数切换协议")
            else:
                raise
    if exits is None:
        cached_exits = pool.get("exits") or []
        if not cached_exits:
            raise RuntimeError("未从上游获取到可用节点，且本地无缓存出口")
        exits = [_select_exit_protocol(ex, prefer_proto=eff_proto, cap_up=cap_up, cap_down=cap_down) for ex in cached_exits]

    if not exits:
        raise RuntimeError("未解析出任何可用 VLESS/Hysteria2 节点")

    if deploy:
        # 前置防断联熔断校验：一次性复用单次探测，校验所有将被 sync_all_nodes_users 触及的 VM（含入口机与其余在役机），杜绝脏写注册表
        entry_ip = str(entry_vm.get("host") or "").strip()
        try:
            norm_entry_ip = _normalize_ip(entry_ip) if entry_ip else ""
        except ValueError:
            norm_entry_ip = entry_ip
        if not allow_self_restart:
            cur_ips, failed_ports, env_failed_ports, has_v4 = _detect_egress_detailed()
            has_v6 = any(
                _safe_ip_version(ip) == 6
                for ip in cur_ips
            )
            if not cur_ips:
                raise RuntimeError("[防 AGY 自断联硬熔断] 无法探测当前活跃代理出口 IP，已中止 sync-relay 防止脏写注册表与误断联！")
            if env_failed_ports:
                raise RuntimeError(
                    f"[防 AGY 自断联硬熔断] 环境变量代理端口 ({', '.join(env_failed_ports)}) 探活失败，已中止 sync-relay！"
                )
            if failed_ports:
                raise RuntimeError(
                    f"[防 AGY 自断联硬熔断] 本地开放代理端口 ({', '.join(failed_ports)}) 探活失败，已中止 sync-relay！"
                )
            entry_ver = _safe_ip_version(norm_entry_ip)
            if norm_entry_ip and entry_ver == 0:
                raise RuntimeError(
                    f"[防 AGY 自断联硬熔断] 入口 VM 地址 ({norm_entry_ip!r}) 非合法公网 IP，已中止 sync-relay！"
                )
            if entry_ver == 4 and not has_v4:
                raise RuntimeError(
                    f"[防 AGY 自断联硬熔断] 缺失 IPv4 出口探测，无法排除入口 VM ({norm_entry_ip}) 是当前双栈出口，已中止 sync-relay！"
                )
            if entry_ver == 6 and not has_v6:
                raise RuntimeError(
                    f"[防 AGY 自断联硬熔断] 缺失 IPv6 出口探测，无法排除入口 VM ({norm_entry_ip}) 是当前双栈出口，已中止 sync-relay！"
                )
            chain_entries_map = {}
            for cip in cur_ips:
                for eip, etitle in _find_chain_entry_ips_for_exit(reg, cip):
                    chain_entries_map[eip] = etitle
            # 校验入口机以及所有会被 sync_all_nodes_users 同步的非跳过 VM
            for vid_chk, vinfo_chk in (reg.get("vms") or {}).items():
                vip_raw = str(vinfo_chk.get("host") or "").strip()
                if not vip_raw:
                    continue
                try:
                    vip = _normalize_ip(vip_raw)
                except ValueError:
                    vip = vip_raw
                vlbl = vinfo_chk.get("label") or vid_chk[:8]
                is_entry = (vid_chk == entry_vm_id)
                vip_ver = _safe_ip_version(vip)
                if vip_ver == 4 and not has_v4:
                    raise RuntimeError(
                        f"[防 AGY 自断联硬熔断] 缺失 IPv4 出口探测，无法排除在役节点 {vlbl} ({vip}) 为双栈出口，已中止 sync-relay！"
                    )
                if vip_ver == 6 and not has_v6:
                    raise RuntimeError(
                        f"[防 AGY 自断联硬熔断] 缺失 IPv6 出口探测，无法排除在役节点 {vlbl} ({vip}) 为双栈出口，已中止 sync-relay！"
                    )
                if vip in cur_ips:
                    if is_entry:
                        if skip_active:
                            raise RuntimeError(
                                f"[防 AGY 自断联硬熔断] 落地池入口 VM ({vlbl} {vip}) 正是当前活跃出口！"
                                "若跳过入口机却推送门户会导致线上 relay-* 凭据与服务端不一致，已中止执行。请先切走本地代理或使用 --no-deploy。"
                            )
                        raise RuntimeError(
                            f"[防 AGY 自断联硬熔断] 落地池入口 VM ({vlbl} {vip}) 正是当前活跃代理出口，已中止 sync-relay！"
                        )
                    if not skip_active:
                        raise RuntimeError(
                            f"[防 AGY 自断联硬熔断] 在役节点 {vlbl} ({vip}) 正是当前活跃代理出口，sync-relay 联动全网同步将触及该节点！"
                            "请加 --skip-active 跳过该节点，或先切走代理再重试（本地注册表未改动）。"
                        )
                if vip in chain_entries_map:
                    if is_entry:
                        if skip_chain_entries:
                            raise RuntimeError(
                                f"[防 AGY 自断联硬熔断] 落地池入口 VM ({vip}) 是当前出口的链式首跳且被 --skip-chain-entries 排除，"
                                "为防门户与入口服务端分裂已中止。请先切换至非中转直连节点。"
                            )
                        if not allow_chain_entries:
                            raise RuntimeError(
                                f"[防 AGY 自断联硬熔断 · 链式首跳保护] 落地池入口 VM ({vlbl} {vip}) 是当前出口的潜在链式首跳，已中止 sync-relay（可加 --allow-chain-entries 确认直连）。"
                            )
                    elif not skip_chain_entries and not allow_chain_entries:
                        raise RuntimeError(
                            f"[防 AGY 自断联硬熔断 · 链式首跳保护] 在役节点 {vlbl} ({vip}) 是当前出口的潜在链式首跳，sync-relay 联动同步将触及该节点！"
                            "请加 --skip-chain-entries 或确认直连后加 --allow-chain-entries（本地注册表未改动）。"
                        )

    def _apply_relay_pool(latest_reg: dict) -> None:
        cur_pool = (latest_reg.get("relay_pools") or {}).get(pool_id) or pool
        merged_pool = {
            "label": cur_pool.get("label") or "落地IP",
            "group": cur_pool.get("group") or "🌐 落地IP",
            "entry_vm_id": entry_vm_id,
            "sub_url": eff_url,
            "prefer_proto": eff_proto,
            "quota_gb": float(quota_gb if quota_gb is not None else (cur_pool.get("quota_gb") or 100)),
            "reset_day": int(reset_day if reset_day is not None else (cur_pool.get("reset_day") or 1)),
            "enforce_quota": bool(cur_pool.get("enforce_quota", False)),
            "over_quota_action": str(cur_pool.get("over_quota_action") or "reject"),
            "offset_bytes": int(cur_pool.get("offset_bytes") or 0),
            "exits": exits,
        }
        if cur_pool.get("offset_month"):
            merged_pool["offset_month"] = str(cur_pool["offset_month"])
        latest_reg.setdefault("relay_pools", {})[pool_id] = merged_pool
        ensure_account_credentials(latest_reg)
        _refresh_relay_portal_nodes(latest_reg, entry_vm_id=entry_vm_id)

    reg = _mutate_registry_locked(_apply_relay_pool)
    proto_summary = ", ".join(f"{e['title']}({e['type']})" for e in exits)
    print(f"  -> 已就绪 {len(exits)} 个落地出口 [{proto_summary}] -> 入口 VM {entry_vm_id[:8]} (限速 {cap_up}/{cap_down}M)")

    if deploy:
        from .sync_orchestrator import sync_all_nodes_users
        return sync_all_nodes_users(
            skip_active=skip_active,
            skip_chain_entries=skip_chain_entries,
            allow_self_restart=allow_self_restart,
            allow_chain_entries=allow_chain_entries,
        )
    return sync_to_portal(reg, save_first=False)


def _safe_ip_version(addr: str) -> int:
    try:
        return ipaddress.ip_address(str(addr or "").strip()).version
    except ValueError:
        return 0
