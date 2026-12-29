"""Thread/process-safe nodes_registry.json persistence, per-user credentials, and portal sync."""
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import urllib.parse
import uuid

from .constants import (
    DEFAULT_HY2_SNI,
    REGISTRY_PATH,
    _format_uri_host,
    _mask_secret,
    file_lock,
    get_secret,
)


def _load_registry_unlocked() -> dict:
    if os.path.exists(REGISTRY_PATH):
        with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "whitelist": {},
        "vms": {},
        "nodes": [],
    }


def load_registry() -> dict:
    lock_path = f"{REGISTRY_PATH}.lock"
    with file_lock(lock_path):
        return _load_registry_unlocked()


def _harden_local_file_acl(path: str) -> None:
    """Ensure sensitive local JSON file keeps strict owner-only ACL."""
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if (domain and user) else user
        if principal:
            try:
                res = subprocess.run(
                    ["icacls", path, "/inheritance:r", "/grant:r", f"{principal}:F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if res.returncode != 0 and domain and user:
                    res = subprocess.run(
                        ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                if res.returncode != 0:
                    print(f"  -> [Warning] 加固本地文件 ACL 失败 ({path}): {res.stderr.strip()}", file=sys.stderr)
            except Exception as exc:
                print(f"  -> [Warning] 加固本地文件 ACL 异常 ({path}): {exc}", file=sys.stderr)
    else:
        try:
            os.chmod(path, 0o600)
        except Exception as exc:
            print(f"  -> [Warning] chmod 600 失败 ({path}): {exc}", file=sys.stderr)


def _save_registry_unlocked(reg: dict) -> None:
    tmp_path = f"{REGISTRY_PATH}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        if os.name != "nt":
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            fobj = os.fdopen(fd, "w", encoding="utf-8")
        else:
            fobj = open(tmp_path, "w", encoding="utf-8")
        with fobj as f:
            json.dump(reg, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        _harden_local_file_acl(tmp_path)
        os.replace(tmp_path, REGISTRY_PATH)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
    _harden_local_file_acl(REGISTRY_PATH)


def save_registry(reg: dict) -> None:
    lock_path = f"{REGISTRY_PATH}.lock"
    with file_lock(lock_path):
        _save_registry_unlocked(reg)


def _mutate_registry_locked(mutator) -> dict:
    """Atomically read-modify-write nodes_registry.json under cross-process lock to eliminate lost updates."""
    lock_path = f"{REGISTRY_PATH}.lock"
    with file_lock(lock_path):
        reg = _load_registry_unlocked()
        mutator(reg)
        _save_registry_unlocked(reg)
        return reg


def _is_admin_label(label: str) -> bool:
    s = str(label or "")
    return ("管理员" in s) or ("admin" in s.lower())


def _iter_relay_exits_for_vm(reg: dict, vm_id: str) -> list[tuple[str, dict, dict]]:
    """Return [(pool_id, pool_cfg, exit_cfg), ...] hosted by vm_id."""
    results = []
    for pool_id, pool_cfg in (reg.get("relay_pools") or {}).items():
        if str(pool_cfg.get("entry_vm_id") or "") != str(vm_id):
            continue
        for exit_cfg in (pool_cfg.get("exits") or []):
            if exit_cfg.get("key") and exit_cfg.get("outbound_tag"):
                results.append((pool_id, pool_cfg, exit_cfg))
    return results


def ensure_account_credentials(reg: dict, rotate_non_admin_vm: str = None, rotate_all_vm: str = None) -> dict:
    """
    维护一人一密账号表 (reg['accounts'])：
    - 策略 1：管理员固定 uid='u_admin'，沿用各 VM 现有默认 hy2_pwd / vless_uuid（管理员零操作不断网）；
    - 其他白名单账号保持既有 uid 或按序分配 u_1, u_2, ...，每台 VM 分配独立高熵 Hy2 密码与 VLESS UUID；
    - 为承载 relay_pools 服务端转发的入口 VM，按 <vm_id>:<exit_key> 为每个账号派生独立 Hy2 密码；
    - 自动剔除已移出白名单的账号与已退役 VM/落地节点键。
    """
    whitelist = reg.get("whitelist") or {}
    vms = reg.get("vms") or {}
    old_accounts = reg.get("accounts") or {}
    new_accounts = {}

    used_uids = set()
    max_uid_num = max(0, int(reg.get("next_uid_seq") or 0) - 1)
    # 扫描既有账号（含可能刚移出白名单的老账号），确保单调递增绝不回收复用历史 UID 污染 6 个月账单
    for acc_obj in old_accounts.values():
        u_str = str((acc_obj or {}).get("uid") or "")
        m_u = re.match(r"^u_(\d+)$", u_str)
        if m_u:
            max_uid_num = max(max_uid_num, int(m_u.group(1)))
    # 先收集保留下来的既有 uid（包括多管理员标签账号可能已持有的旧独立 uid，避免重复分配冲突）
    for tk, label in whitelist.items():
        if _is_admin_label(label):
            used_uids.add("u_admin")
        if tk in old_accounts and old_accounts[tk].get("uid"):
            u_str = str(old_accounts[tk]["uid"])
            used_uids.add(u_str)
            m_u = re.match(r"^u_(\d+)$", u_str)
            if m_u:
                max_uid_num = max(max_uid_num, int(m_u.group(1)))

    admin_assigned = False
    next_idx = max(1, max_uid_num + 1)
    # 优先锁定已经持有 u_admin 的白名单管理员 Token，避免多管理员标签或顺序变动劫持管理员身份
    ordered_tokens = sorted(
        whitelist.keys(),
        key=lambda t: (
            0 if (_is_admin_label(whitelist[t]) and (old_accounts.get(t) or {}).get("uid") == "u_admin") else
            (1 if _is_admin_label(whitelist[t]) else 2)
        ),
    )
    for tk in ordered_tokens:
        label = whitelist[tk]
        is_admin = _is_admin_label(label) and not admin_assigned
        prev = old_accounts.get(tk) or {}
        if is_admin:
            uid = "u_admin"
            admin_assigned = True
        else:
            if _is_admin_label(label):
                print(f"  -> [Warning] 白名单存在多个管理员标签，Token {_mask_secret(tk, 4, 2)} 将按独立成员 UID 分配以防 sing-box 用户名冲突")
            if prev.get("uid") and prev.get("uid") != "u_admin":
                uid = str(prev["uid"])
            else:
                while f"u_{next_idx}" in used_uids:
                    next_idx += 1
                uid = f"u_{next_idx}"
                used_uids.add(uid)
                next_idx += 1
                max_uid_num = max(max_uid_num, int(uid.split("_", 1)[1]))

        prev_hy2 = prev.get("hy2_pwds") or {}
        prev_vless = prev.get("vless_uuids") or {}
        hy2_pwds = {}
        vless_uuids = {}

        for vid, vinfo in vms.items():
            if vinfo.get("hy2_pwd"):
                if is_admin:
                    hy2_pwds[vid] = vinfo["hy2_pwd"]
                elif rotate_all_vm == vid or rotate_non_admin_vm == vid or not prev_hy2.get(vid):
                    hy2_pwds[vid] = secrets.token_urlsafe(18)
                else:
                    hy2_pwds[vid] = prev_hy2[vid]

            if vinfo.get("vless_uuid"):
                if is_admin:
                    vless_uuids[vid] = vinfo["vless_uuid"]
                elif rotate_all_vm == vid or rotate_non_admin_vm == vid or not prev_vless.get(vid):
                    vless_uuids[vid] = str(uuid.uuid4())
                else:
                    vless_uuids[vid] = prev_vless[vid]

        for vid in vms:
            if not (vms[vid] or {}).get("hy2_pwd"):
                continue
            for _, _, exit_cfg in _iter_relay_exits_for_vm(reg, vid):
                cred_key = f"{vid}:{exit_cfg['key']}"
                should_rotate = (rotate_all_vm == vid) or (rotate_non_admin_vm == vid and not is_admin)
                if should_rotate or not prev_hy2.get(cred_key):
                    hy2_pwds[cred_key] = secrets.token_urlsafe(18)
                else:
                    hy2_pwds[cred_key] = prev_hy2[cred_key]

        new_accounts[tk] = {
            "uid": uid,
            "label": label,
            "hy2_pwds": hy2_pwds,
            "vless_uuids": vless_uuids,
        }

    reg["accounts"] = new_accounts
    reg["next_uid_seq"] = max(int(reg.get("next_uid_seq") or 1), max_uid_num + 1)
    return new_accounts


def _build_vm_users_lists(reg: dict, vm_id: str, fallback_hy2_pwd: str, fallback_vless_uuid: str = "", warp_user_uuid: str = ""):
    """为指定 VM 生成服务端 sing-box 的 hy2_users、vless_users、v2ray_api stats users 与 relay_routes 列表。"""
    accounts = reg.get("accounts") or {}
    hy2_users = []
    vless_users = []
    stat_users = []
    relay_exits = _iter_relay_exits_for_vm(reg, vm_id)
    relay_auth_map = {}

    if accounts:
        for _, acc in accounts.items():
            uid = acc.get("uid")
            if not uid:
                continue
            hpwd = (acc.get("hy2_pwds") or {}).get(vm_id)
            if not hpwd and uid == "u_admin":
                hpwd = fallback_hy2_pwd
            if hpwd:
                hy2_users.append({"name": uid, "password": hpwd})
                if uid not in stat_users:
                    stat_users.append(uid)
            for _, _, exit_cfg in relay_exits:
                ek = exit_cfg["key"]
                cred_key = f"{vm_id}:{ek}"
                epwd = (acc.get("hy2_pwds") or {}).get(cred_key)
                if epwd:
                    v_uid = f"{uid}.{ek}"
                    hy2_users.append({"name": v_uid, "password": epwd})
                    if v_uid not in stat_users:
                        stat_users.append(v_uid)
                    relay_auth_map.setdefault(ek, []).append(v_uid)
            if fallback_vless_uuid:
                vu = (acc.get("vless_uuids") or {}).get(vm_id)
                if not vu and uid == "u_admin":
                    vu = fallback_vless_uuid
                if vu:
                    vless_users.append({"name": uid, "uuid": vu})
                    if uid not in stat_users:
                        stat_users.append(uid)

    if not hy2_users:
        hy2_users = [{"name": "u_admin", "password": fallback_hy2_pwd}]
        stat_users.append("u_admin")
    if fallback_vless_uuid and not vless_users:
        vless_users = [{"name": "u_admin", "uuid": fallback_vless_uuid}]
        if "u_admin" not in stat_users:
            stat_users.append("u_admin")
    if warp_user_uuid:
        vless_users.append({"name": "warp-user", "uuid": warp_user_uuid})
        if "warp-user" not in stat_users:
            stat_users.append("warp-user")

    relay_routes = []
    for _, _, exit_cfg in relay_exits:
        v_uids = relay_auth_map.get(exit_cfg["key"]) or []
        if v_uids:
            relay_routes.append((exit_cfg, v_uids))

    return hy2_users, vless_users, stat_users, relay_routes


def sync_to_portal(reg: dict = None, save_first: bool = True) -> bool:
    from update_worker_portal import (
        update_portal,
        _build_vms_meta_from_registry,
        _build_relay_pools_meta_from_registry,
    )
    if reg is None:
        if save_first:
            reg = _mutate_registry_locked(lambda r: ensure_account_credentials(r))
        else:
            reg = load_registry()
            ensure_account_credentials(reg)
    else:
        ensure_account_credentials(reg)
        if save_first:
            save_registry(reg)
    env_admin_key = get_secret("PORTAL_ADMIN_KEY")
    reg_admin_key = str(reg.get("admin_key") or "").strip()
    if env_admin_key and reg_admin_key and env_admin_key != reg_admin_key:
        raise RuntimeError(
            "安全中止 (Fail-Closed): .env 中的 PORTAL_ADMIN_KEY 与 nodes_registry.json 残留的 admin_key 不一致，"
            "请先清理注册表中的旧 admin_key 或统一密钥后再同步门户！"
        )
    return update_portal(
        nodes=reg.get("nodes", []),
        whitelist_map=reg.get("whitelist"),
        admin_key=env_admin_key or reg_admin_key,
        accounts_map=reg.get("accounts"),
        vms_meta=_build_vms_meta_from_registry(reg),
        relay_pools_meta=_build_relay_pools_meta_from_registry(reg),
        report_secret=get_secret("PORTAL_REPORT_SECRET"),
    )


def format_node_link(n: dict, mask_secrets: bool = True) -> str:
    host_disp = _format_uri_host(n.get("server", ""))
    if n.get("detour"):
        return f"[仅限 Sing-box / Clash / Shadowrocket 订阅生效] detour -> {n['detour']} (落地 {host_disp}:{n['port']})"
    if n.get("type") == "hysteria2":
        mport = f"mport={urllib.parse.quote(str(n['ports']), safe=',-')}&" if n.get("ports") else ""
        cert_fp = n.get("cert_sha256")
        pin_clause = f"insecure=0&pinSHA256={urllib.parse.quote(str(cert_fp), safe='')}" if cert_fp else "insecure=1"
        bw_clause = ""
        if int(n.get("up_mbps") or 0) > 0 and int(n.get("down_mbps") or 0) > 0:
            bw_clause = f"&upmbps={int(n['up_mbps'])}&downmbps={int(n['down_mbps'])}"
        pwd_disp = _mask_secret(n.get("password", ""), 4, 2) if mask_secrets else urllib.parse.quote(str(n.get("password", "")), safe="")
        sni_q = urllib.parse.quote(str(n.get("sni") or "bing.com"), safe="")
        return f"hysteria2://{pwd_disp}@{host_disp}:{n['port']}?{mport}{pin_clause}&sni={sni_q}{bw_clause}#{urllib.parse.quote(n['title'])}"
    if n.get("type") == "anytls":
        cert_fp = n.get("cert_sha256")
        pin_clause = f"insecure=0&pinSHA256={urllib.parse.quote(str(cert_fp), safe='')}" if cert_fp else "insecure=1"
        pwd_disp = _mask_secret(n.get("password", ""), 4, 2) if mask_secrets else urllib.parse.quote(str(n.get("password", "")), safe="")
        sni_q = urllib.parse.quote(str(n.get("sni") or "bing.com"), safe="")
        return f"anytls://{pwd_disp}@{host_disp}:{n['port']}?sni={sni_q}&fp=chrome&{pin_clause}#{urllib.parse.quote(n['title'])}"
    uuid_disp = _mask_secret(n.get("uuid", ""), 4, 4) if mask_secrets else urllib.parse.quote(str(n.get("uuid", "")), safe="")
    sni_q = urllib.parse.quote(str(n.get("sni") or ""), safe="")
    pbk_q = urllib.parse.quote(str(n.get("pbk") or ""), safe="")
    sid_q = urllib.parse.quote(str(n.get("sid") or ""), safe="")
    link = (
        f"vless://{uuid_disp}@{host_disp}:{n['port']}"
        f"?encryption=none&security=reality&sni={sni_q}&fp=chrome&pbk={pbk_q}&sid={sid_q}&type={n.get('network', 'tcp')}&uot=1"
    )
    if n.get("flow"):
        link += f"&flow={urllib.parse.quote(str(n['flow']), safe='')}"
    link += f"#{urllib.parse.quote(n['title'])}"
    return link


def list_portal_nodes(show_secrets: bool = False) -> None:
    reg = load_registry()
    nodes = reg.get("nodes", [])
    vms = reg.get("vms", {})
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().strip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()

    active_cnt = sum(1 for n in nodes if not n.get("disabled"))
    disabled_cnt = len(nodes) - active_cnt
    cnt_note = f"共 {active_cnt} 个活跃下发节点" + (f" (+ {disabled_cnt} 个已暂停隐藏)" if disabled_cnt else "")
    print("=" * 65)
    print(f" 🌐 权威订阅门户节点池 (https://{portal_host}) | {cnt_note}")
    print("=" * 65)
    for i, n in enumerate(nodes, 1):
        kind = n.get("type", "").upper()
        extra = f"跳跃: {n['ports']}" if n.get("ports") else (f"中转: {n['detour']}" if n.get("detour") else "直连")
        bw_info = (
            f" | Brutal {n['up_mbps']}/{n['down_mbps']}M"
            if n.get("up_mbps")
            else (" | QUIC BBR" if n.get("type") == "hysteria2" else (" | TLS 1.3 + ML-KEM" if n.get("type") == "anytls" else ""))
        )
        dis_tag = f" [⏸️ 已暂停隐藏{': ' + str(n['disabled_reason']) if n.get('disabled_reason') else ''}]" if n.get("disabled") else ""
        print(f"[{i}] {n.get('title')} ({kind} | {extra}{bw_info}){dis_tag}")
        print(f"    ID:     {n.get('id')} | VM: {n.get('vm_id', 'N/A')}")
        print(f"    入口:   {n.get('server')}:{n.get('port')} (SNI: {n.get('sni')})")
        print(f"    链接:   {format_node_link(n, mask_secrets=not show_secrets)}")
        print("-" * 65)
    if not show_secrets:
        print("🔒 节点密码/UUID 已默认脱敏，如需明文导入链接请追加 --show-secrets")

    if vms:
        print(f"\n📦 已纳管实例 ({len(vms)} 台):")
        for vid, v in vms.items():
            tcp_parts = []
            if v.get("vless_port"):
                tcp_parts.append(f"海外中转落地TCP:{v.get('vless_port')}")
            if v.get("anytls_port"):
                tcp_parts.append(f"AnyTLS备用TCP:{v.get('anytls_port')}")
            tcp_tag = " · ".join(tcp_parts) if tcp_parts else "纯UDP(无TCP)"
            print(f"  - {v.get('label', vid)} ({vid[:8]}): {v.get('host')} | {tcp_tag} | UDP:{v.get('hy2_ports')}")

    print("\n🔗 私有鉴权订阅地址 (需携带白名单 ?token=<TOKEN>):")
    print(f"  • Sing-box 1.14+: https://{portal_host}/sing-box.json?token=<TOKEN>")
    print(f"  • Sing-box 全局 : https://{portal_host}/sing-box-global.json?token=<TOKEN>")
    print(f"  • Clash / Mihomo: https://{portal_host}/clash.yaml?token=<TOKEN>")
    print(f"  • Shadowrocket  : https://{portal_host}/shadowrocket.yaml?token=<TOKEN>")
    print(f"  • Base64 直连源 : https://{portal_host}/sub.txt?token=<TOKEN>")


_FULL_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def resolve_vm_id(raw_vm_id: str, reg: dict = None, remote_vms_fetcher=None) -> tuple[str, dict]:
    """
    将用户传入的 8 位短 ID 或完整 UUID 归一化解析为 (full_vm_id, local_vm_meta)：
    - 优先匹配本地注册表 reg['vms']（精确命中 -> 无歧义前缀命中；多命中直接 Fail-Closed 抛错）；
    - 若本地未命中且非完整 UUID，在提供 remote_vms_fetcher 时从远端 /vms 列表无歧义前缀补全。
    """
    raw = str(raw_vm_id or "").strip()
    if not raw:
        raise RuntimeError("实例 ID 不能为空")
    reg_obj = reg if isinstance(reg, dict) else load_registry()
    vms = (reg_obj.get("vms") or {}) if isinstance(reg_obj, dict) else {}
    if raw in vms:
        return raw, dict(vms[raw] or {})
    q = raw.lower()
    for k, v in vms.items():
        if str(k).lower() == q:
            return str(k), dict(v or {})
    if len(q) >= 4:
        local_matches = [str(k) for k in vms if str(k).lower().startswith(q)]
        if len(local_matches) == 1:
            mk = local_matches[0]
            return mk, dict(vms.get(mk) or {})
        if len(local_matches) > 1:
            raise RuntimeError(
                f"实例短 ID 前缀 {raw!r} 存在歧义，同时命中多个已纳管实例: {', '.join(sorted(local_matches))}；请传入更长前缀或完整 UUID"
            )
    if _FULL_UUID_RE.match(raw):
        return q, {}
    if callable(remote_vms_fetcher) and len(q) >= 4:
        remote_ids = [str(x).strip() for x in (remote_vms_fetcher() or []) if str(x or "").strip()]
        for rid in remote_ids:
            if rid.lower() == q:
                return rid, {}
        remote_matches = [rid for rid in remote_ids if rid.lower().startswith(q)]
        if len(remote_matches) == 1:
            return remote_matches[0], {}
        if len(remote_matches) > 1:
            raise RuntimeError(
                f"实例短 ID 前缀 {raw!r} 存在歧义，同时命中多个独角鲸云远端实例: {', '.join(sorted(remote_matches))}；请传入完整 UUID"
            )
    return raw, {}


def _find_vm_or_node(reg: dict, query: str, prefer_hy2: bool = False):
    q = query.lower()
    nodes = reg.get("nodes", [])
    vms = reg.get("vms", {})

    if prefer_hy2:
        # 第一轮优先匹配顶层无 group 且未暂停的直连节点（如 🇯🇵 优选-日本），避免误匹配 ⚡ 备用-Brutal 或已隐藏受阻节点
        for allow_disabled in (False, True):
            for allow_grouped in (False, True):
                for n in nodes:
                    if not allow_disabled and n.get("disabled"):
                        continue
                    if not allow_grouped and n.get("group"):
                        continue
                    if (
                        n.get("type") == "hysteria2"
                        and not n.get("detour")
                        and not n.get("pool")
                        and not n.get("pool_id")
                        and not str(n.get("id", "")).startswith(("chain-", "relay-"))
                        and (q in n.get("id", "").lower() or q in n.get("vm_id", "").lower() or q in n.get("title", "").lower())
                    ):
                        return "node", n

    for vid, v in vms.items():
        if q in vid.lower() or q in v.get("label", "").lower():
            return "vm", {"vm_id": vid, **v}

    for n in nodes:
        if q in n.get("id", "").lower() or q in n.get("vm_id", "").lower() or q in n.get("title", "").lower():
            return "node", n
    return None, None
