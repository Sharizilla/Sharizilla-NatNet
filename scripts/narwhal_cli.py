#!/usr/bin/env python3
"""
Narwhal Cloud (独角鲸云) CLI & Automation Tool 2.1
Core REST commands use stdlib + common_env.py (deploy/audit subcommands delegate to deploy_node.py with paramiko).
Enhanced with Local Proxy Fallback, Market Sold-Out Listing (--all for snipe), Quality Auditing, GFW-block filtering, Speedtesting, and Anti-Ban Sniping.
"""

import sys
import os
import json
import random
import time
import argparse
from datetime import datetime, timedelta, timezone

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_SKILLS_ROOT = os.path.dirname(os.path.dirname(_SCRIPT_DIR))
for _p in (_SKILLS_ROOT, _SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from common_env import ensure_utf8_stdio, get_secret, http_request_with_fallback, mask_secret

ensure_utf8_stdio()

DEFAULT_API_BASE = "https://api.fuckip.me/api/v1"
CST_TZ = timezone(timedelta(hours=8))

# 商家说明避坑黑名单关键词 (阻断机/纯落地/套CF机/禁UDP/锁SNI/仅IPv6/非直连陷阱)
RISKY_KEYWORDS = [
    "被墙", "tcp阻断", "gfw", "不能直连", "不建议直连",
    "不保证大陆", "不保证直连", "不保证大陆值", "值连",
    "不适合梯子", "不适合代理", "不适合科学", "不适合翻墙", "普通线路",
    "ipv6 only", "仅ipv6", "仅 ipv6", "仅v6", "v6 only", "纯ipv6", "纯v6",
    "纯落地", "仅落地", "挂cf", "套cf", "cf中转",
    "argo", "屏蔽tcp22出", "已阻断",
    "禁udp", "禁止udp", "无udp", "封udp", "阻断udp",
    "锁sni", "白名单sni", "特定sni", "指定sni", "仅限sni",
]


def get_headers(api_key: str):
    return {
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Content-Type": "application/json",
        "Accept": "application/json"
    }


_PROXY_STATE = {}


def api_request(path: str, method: str = "GET", data: dict = None, api_key: str = None, api_base: str = None, timeout: int = 15):
    key = api_key or get_secret("NARWHAL_API_KEY")
    if not key:
        return {"error": True, "msg": "缺少 NARWHAL_API_KEY，请在环境变量或 .env 中配置"}
    base = api_base or os.environ.get("NARWHAL_API_BASE") or DEFAULT_API_BASE
    url = f"{base.rstrip('/')}/{path.lstrip('/')}"
    body = json.dumps(data).encode("utf-8") if data is not None else None

    is_read = method.upper() in ("GET", "HEAD", "OPTIONS")
    try:
        status, _, resp_headers, raw = http_request_with_fallback(
            url,
            method=method,
            headers=get_headers(key),
            data=body,
            timeout=timeout,
            include_env=True,
            channel_cache=_PROXY_STATE,
            err_prefix="Narwhal API 请求失败",
            retry_statuses=(502, 503, 504) if is_read else (),
        )
    except Exception as e:
        return {"error": True, "msg": str(e)}

    if status >= 400:
        err_body = raw.decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
            return {"error": True, "http_code": status, "msg": err_json.get("msg", err_body), "detail": err_json}
        except Exception:
            return {"error": True, "http_code": status, "msg": err_body}

    content_type = next((str(v) for k, v in resp_headers.items() if str(k).lower() == "content-type"), "").lower()
    text = raw.decode("utf-8", errors="replace")
    if "application/json" in content_type:
        try:
            return json.loads(text)
        except Exception:
            return {"error": True, "msg": "API 返回了非法 JSON 响应", "raw": text}
    try:
        return json.loads(text)
    except Exception:
        return {"code": 0, "raw": text}


def format_bytes(bytes_num):
    if bytes_num is None:
        return "N/A"
    bytes_num = float(bytes_num)
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_num < 1024.0:
            return f"{bytes_num:.2f} {unit}"
        bytes_num /= 1024.0
    return f"{bytes_num:.2f} PB"


def format_timestamp(ts):
    if not ts:
        return "N/A"
    try:
        return datetime.fromtimestamp(ts, tz=CST_TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


def cmd_profile(args):
    res = api_request("/user/me", api_key=args.api_key)
    if res.get("code") == 0:
        d = res.get("data") or {}
        print("=" * 45)
        print(" Narwhal Cloud - 账户概要")
        print("=" * 45)
        print(f" 用户邮箱:     {d.get('email')}")
        print(f" 用户 ID:      {d.get('id')}")
        print(f" 角色类型:     {d.get('role')}")
        print(f" 可用余额:     ${float(d.get('available_balance') or 0):.2f} USD")
        print(f" 托管收益余额: ${float(d.get('escrow_balance') or 0):.2f} USD")
        print(f" 佣金比例:     {float(d.get('commission_rate') or 0) * 100:.1f}%")
        print(f" 通知语言/方式:{d.get('notify_lang')} / {d.get('notify_via')}")
        totp_ok = bool(d.get("two_factor_enabled") or d.get("has_totp"))
        print(f" 双因素验证:   {'🟢 已开启 (TOTP/2FA)' if totp_ok else '⚠️ 未开启 (建议立即在网页端开启 TOTP 2FA)'}")
        print(f" 注册时间:     {format_timestamp(d.get('created_at'))}")
        print("=" * 45)
        return 0
    print("查询失败:", res, file=sys.stderr)
    return 1


def cmd_vms(args):
    res = api_request("/vms", api_key=args.api_key)
    if res.get("code") == 0:
        data_obj = res.get("data") or {}
        vms = data_obj.get("vms") or []
        total = data_obj.get("total", len(vms))
        print(f"当前共有 {total} 台实例:\n")
        for i, vm in enumerate(vms, start=1):
            status = (vm.get("status") or "unknown").upper()
            status_symbol = "🟢" if status == "RUNNING" else ("🔴" if status == "ERROR" else "⚪")
            print(f"[{i}] {status_symbol} {vm.get('machine_name', '未命名')} (ID: {vm.get('id')})")
            print(f"    状态: {status} | 地区: {vm.get('machine_region')} | 镜像: {vm.get('os_name')}")
            print(f"    内网IP: {vm.get('ip')} | 出口IPv4: {vm.get('machine_entry_host')}")
            print(f"    配置: {vm.get('cpu')} Core / {vm.get('ram_mb')} MB RAM / {vm.get('disk_gb')} GB 硬盘 / {vm.get('bandwidth_mbps')} Mbps")
            m_in_raw = vm.get('monthly_traffic_in')
            m_out_raw = vm.get('monthly_traffic_out')
            t_in_raw = vm.get('traffic_in_bytes')
            t_out_raw = vm.get('traffic_out_bytes')
            cur_in = int(m_in_raw) if m_in_raw is not None else int(t_in_raw or 0)
            cur_out = int(m_out_raw) if m_out_raw is not None else int(t_out_raw or 0)
            traffic_in = format_bytes(cur_in)
            traffic_out = format_bytes(cur_out)
            traffic_sum = format_bytes(cur_in + cur_out)
            limit_gb = float(vm.get('monthly_traffic_gb') or 0)
            print(f"    本月流量: 入 {traffic_in} / 出 {traffic_out} (双向 {traffic_sum} / 限制: {limit_gb if limit_gb > 0 else '不限'} GB)")
            if m_in_raw is not None and t_in_raw is not None and (int(t_in_raw) != cur_in or int(t_out_raw or 0) != cur_out):
                tot_in = int(t_in_raw)
                tot_out = int(t_out_raw or 0)
                print(f"    历史累计: 入 {format_bytes(tot_in)} / 出 {format_bytes(tot_out)} (双向 {format_bytes(tot_in + tot_out)})")
            print(f"    到期时间: {format_timestamp(vm.get('expires_at'))} (自动续费: {'开' if vm.get('auto_renew') else '关'})")
            if vm.get("tags"):
                print(f"    标签: {', '.join(vm.get('tags'))}")
            print("-" * 50)
        return 0
    print("获取实例列表失败:", res, file=sys.stderr)
    return 1


def _sanitize_vm_detail(data):
    """Mask sensitive credentials in /vms/{id} output unless --show-secrets is explicitly passed."""
    if isinstance(data, list):
        return [_sanitize_vm_detail(item) for item in data]
    if not isinstance(data, dict):
        return data
    out = {}
    for k, v in data.items():
        kl = str(k).lower()
        if kl == "credentials" and isinstance(v, dict):
            cred_masked = {}
            for ck, cv in v.items():
                ckl = str(ck).lower()
                if any(s in ckl for s in ("pass", "pwd", "secret", "token", "key")) and isinstance(cv, str) and cv:
                    cred_masked[ck] = mask_secret(cv)
                else:
                    cred_masked[ck] = cv
            out[k] = cred_masked
        elif any(s in kl for s in ("password", "root_pass", "secret", "private_key", "api_key")) and isinstance(v, str) and v:
            out[k] = mask_secret(v)
        elif isinstance(v, (dict, list)):
            out[k] = _sanitize_vm_detail(v)
        else:
            out[k] = v
    return out


def _resolve_narwhal_cli_vm_id(raw_vm_id: str, api_key: str = None) -> str:
    """将 CLI 传入的 8 位短 ID 或完整 UUID 归一化为完整 UUID，并对非独角鲸云外部联管实例给出友好提示。"""
    from narwhal_core.registry import resolve_vm_id

    def _fetch_remote_ids():
        res = api_request("/vms", api_key=api_key)
        if isinstance(res, dict) and res.get("code") == 0:
            vms = ((res.get("data") or {}).get("vms")) or []
            return [str(v.get("id") or "") for v in vms if isinstance(v, dict) and v.get("id")]
        return []

    resolved_id, vm_meta = resolve_vm_id(raw_vm_id, remote_vms_fetcher=_fetch_remote_ids)
    ext_provider = str((vm_meta or {}).get("provider") or "narwhal").lower()
    if vm_meta and ext_provider != "narwhal":
        label_disp = vm_meta.get("label") or resolved_id[:8]
        safe_prov = ext_provider if ext_provider.isalnum() else ""
        prov_script = (
            os.path.join(_SKILLS_ROOT, "free-vps-ops", "scripts", "providers", f"{safe_prov}.py")
            if safe_prov and safe_prov not in ("base", "init")
            else ""
        )
        if prov_script and os.path.isfile(prov_script):
            hint = f"请使用 `vps_cli.py {safe_prov}` 或 `narwhal_cli.py audit / sync-users`。"
        else:
            hint = "请前往对应厂商控制台操作，或使用 `narwhal_cli.py audit / sync-users`。"
        raise RuntimeError(
            f"实例 {label_disp} ({resolved_id[:8]}, provider={ext_provider}) 属于外部联管节点，"
            f"不支持独角鲸云平台实例/端口转发 API；{hint}"
        )
    return resolved_id


def cmd_vm_detail(args):
    vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
    res = api_request(f"/vms/{vm_id}", api_key=args.api_key)
    if res.get("code") == 0:
        data = res.get("data")
        show_secrets = getattr(args, "show_secrets", False)
        rendered = data if show_secrets else _sanitize_vm_detail(data)
        print(json.dumps(rendered, indent=2, ensure_ascii=False))
        if not show_secrets:
            print("\n🔒 实例凭据已默认脱敏，如需明文密码请追加 --show-secrets", file=sys.stderr)
        return 0
    print("获取实例详情失败:", res, file=sys.stderr)
    return 1


def cmd_vm_action(args):
    vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
    action = args.action.lower()
    mapping = {
        "start": f"/vms/{vm_id}/start",
        "stop": f"/vms/{vm_id}/stop",
        "restart": f"/vms/{vm_id}/restart",
        "reset-pw": f"/vms/{vm_id}/reset-password",
        "renew": f"/vms/{vm_id}/renew",
    }
    path = mapping.get(action)
    if not path:
        print(f"不支持的操作: {action}", file=sys.stderr)
        return 1
    if action in ("stop", "restart") and not getattr(args, "allow_self_restart", False):
        vm_res = api_request(f"/vms/{vm_id}", api_key=args.api_key)
        vm_data = (vm_res.get("data") or {}) if isinstance(vm_res, dict) else {}
        vm_ip = str(vm_data.get("machine_entry_host") or "").strip()
        vm_name = vm_data.get("machine_name") or vm_id[:8]
        if not vm_ip:
            print(
                f"[防 AGY 自断联硬熔断] 无法查询实例 {vm_id} 的公网出口 IP (API 返回异常)，"
                "为防误停当前代理节点已中止执行！请确认目标非当前出口后重试或显式加 --allow-self-restart。",
                file=sys.stderr,
            )
            return 1
        from deploy_node import guard_against_self_disconnect
        try:
            guard_against_self_disconnect(
                vm_ip,
                label=vm_name,
                allow_self_restart=False,
                allow_chain_entries=getattr(args, "allow_chain_entries", False),
            )
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    res = api_request(path, method="POST", api_key=args.api_key, timeout=35)
    print(f"执行 [{action}] 操作结果:")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if (isinstance(res, dict) and res.get("code") == 0 and not res.get("error")) else 1


def cmd_auto_renew(args):
    vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
    enabled = args.enable.lower() in ("true", "1")
    res = api_request(f"/vms/{vm_id}/auto-renew", method="PATCH", data={"auto_renew": enabled}, api_key=args.api_key)
    print(f"设置自动续费为 {enabled}:", json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if (isinstance(res, dict) and res.get("code") == 0 and not res.get("error")) else 1


def cmd_unsubscribe(args):
    """退订并销毁实例，并自动完成五步退役闭环（尾账冲刷 -> 平台退款销毁 -> 注册表级联剔除 -> D1/KV/known_hosts 清理 -> 门户零重启热推）。"""
    if not getattr(args, "yes", False):
        print("[Error] 退订销毁实例将永久删除容器并触发退款结算，请显式追加 --yes 确认执行！", file=sys.stderr)
        return 1

    api_only = bool(getattr(args, "api_only", False))
    cleanup_only = bool(getattr(args, "cleanup_only", False))
    preserve_history = bool(getattr(args, "preserve_traffic_history", False))
    skip_flush = bool(getattr(args, "skip_flush", False))
    allow_self = bool(getattr(args, "allow_self_restart", False))
    allow_chain = bool(getattr(args, "allow_chain_entries", False))

    if api_only and cleanup_only:
        print("[Error] 参数冲突：--api-only 与 --cleanup-only 不能同时传入！", file=sys.stderr)
        return 1

    from deploy_node import (
        _ssh_exec,
        connect_ssh,
        guard_against_self_disconnect,
        load_registry,
        purge_retired_node_storage,
        purge_retired_vm_from_registry,
        remove_known_host_entries,
        resolve_vm_id,
        sync_to_portal,
    )

    if cleanup_only:
        vm_id, local_meta = resolve_vm_id(args.vm_id)
        vm_ip = str((local_meta or {}).get("host") or "").strip()
        vm_ssh_port = int((local_meta or {}).get("ssh_port") or 0) or None
        vm_name = (local_meta or {}).get("label") or vm_id[:8]
        if vm_ip and not allow_self:
            try:
                guard_against_self_disconnect(
                    vm_ip,
                    label=f"{vm_name} (退役下线清理)",
                    allow_self_restart=False,
                    allow_chain_entries=allow_chain,
                )
            except RuntimeError as exc:
                print(str(exc), file=sys.stderr)
                return 1
    else:
        vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
        local_reg = load_registry()
        local_meta = ((local_reg.get("vms") or {}).get(vm_id)) or {}
        vm_res = api_request(f"/vms/{vm_id}", api_key=args.api_key)
        vm_data = (vm_res.get("data") or {}) if isinstance(vm_res, dict) else {}
        vm_ip = str(vm_data.get("machine_entry_host") or local_meta.get("host") or "").strip()
        vm_ssh_port = int(local_meta.get("ssh_port") or 0) or None
        vm_name = vm_data.get("machine_name") or local_meta.get("label") or vm_id[:8]
        if not allow_self:
            if not vm_ip:
                print(
                    f"[防 AGY 自断联硬熔断] 无法查询实例 {vm_id} 的公网出口 IP，已中止退订！"
                    "请确认目标非当前出口后重试或显式加 --allow-self-restart。",
                    file=sys.stderr,
                )
                return 1
            try:
                guard_against_self_disconnect(
                    vm_ip,
                    label=f"{vm_name} (退订销毁)",
                    allow_self_restart=False,
                    allow_chain_entries=allow_chain,
                )
            except RuntimeError as exc:
                print(str(exc), file=sys.stderr)
                return 1

        # Step 1/5: 销毁前尽力而为 SSH 冲刷最后一轮 WAL 流量尾账
        if not api_only and not skip_flush and vm_ip and vm_ssh_port:
            try:
                print(f"📤 [1/5] 正在连接 {vm_ip}:{vm_ssh_port} 冲刷销毁前最后一轮流量尾账...")
                ssh = connect_ssh(vm_ip, vm_ssh_port)
                try:
                    _ssh_exec(
                        ssh,
                        "if [ -x /usr/local/bin/report-traffic.sh ]; then /usr/local/bin/report-traffic.sh --quiet; fi",
                        timeout=20,
                    )
                finally:
                    ssh.close()
            except Exception as exc:
                print(f"[Warning] 销毁前 SSH 尾账冲刷已跳过 ({exc})，继续执行退订流程...")

        # Step 2/5: 平台退款预估与 DELETE 销毁结算
        prev_res = api_request(f"/vms/{vm_id}/refund-preview", api_key=args.api_key)
        if isinstance(prev_res, dict) and prev_res.get("code") == 0:
            print(f"📋 退订退款预估 ({vm_name} | {vm_id[:8]}):")
            print(json.dumps(prev_res.get("data"), indent=2, ensure_ascii=False))
        else:
            print(f"[Info] 退款预估查询返回: {prev_res}")

        del_res = api_request(f"/vms/{vm_id}", method="DELETE", api_key=args.api_key, timeout=35)
        print(f"🗑️ [2/5] 执行退订销毁 [{vm_name} ({vm_id})] 结果:")
        print(json.dumps(del_res, indent=2, ensure_ascii=False))
        if not (isinstance(del_res, dict) and del_res.get("code") == 0 and not del_res.get("error")):
            return 1
        if api_only:
            return 0

    # Step 3/5: 原子剔除本地 nodes_registry.json 实例、节点、级联链式 detour、落地池与一人一密凭据
    reg_summary = purge_retired_vm_from_registry(vm_id)
    print(
        f"🧹 [3/5] 已原子清理本地注册表 ({vm_id[:8]}): "
        f"移除实例={len(reg_summary['removed_vms'])}, "
        f"级联移除节点={len(reg_summary['removed_nodes'])} ({', '.join(reg_summary['removed_nodes']) or '无'})"
        + (f", 移除落地池={', '.join(reg_summary['removed_pools'])}" if reg_summary["removed_pools"] else "")
    )

    # Step 4/5: 清理 ~/.ssh/known_hosts 指纹 + Cloudflare D1 7 张节点表与冷备 PORTAL_KV
    eff_ip = vm_ip or reg_summary.get("host_ip") or ""
    eff_port = vm_ssh_port or reg_summary.get("ssh_port")
    if eff_ip:
        kh_removed = remove_known_host_entries(
            eff_ip,
            ssh_port=eff_port,
            remove_bare_ip=not reg_summary.get("shared_host_ip_in_use", False),
        )
        if kh_removed:
            print(f"🔑 [4/5] 已从 known_hosts 清理 {kh_removed} 条旧主机公钥指纹 ({eff_ip}{':' + str(eff_port) if eff_port else ''})")

    storage_ok = True
    try:
        st_res = purge_retired_node_storage(vm_id[:8], preserve_traffic_history=preserve_history)
        print(
            f"☁️ [4/5] 已清理云端存储 ({st_res['short_id']}): "
            f"D1={len(st_res['d1_tables'])} 张表"
            + (" [已保留历史月度流量账单]" if preserve_history else "")
            + f", 冷备KV={len(st_res['kv_keys'])} 键"
        )
        for w in (st_res.get("kv_warnings") or []):
            print(f"  -> [Warning] KV 清理提示: {w}", file=sys.stderr)
    except Exception as exc:
        storage_ok = False
        print(f"  -> [Warning] D1/KV 云端存储清理异常 ({exc})，将继续推送门户摘除死节点...", file=sys.stderr)

    # Step 5/5: 零重启热推 Cloudflare sub-portal Worker，立即从全网订阅与 /admin 看板摘除退役节点
    if reg_summary["active_nodes_remaining"] > 0:
        print("🚀 [5/5] 正在零重启热更新 Cloudflare sub-portal Worker...")
        portal_ok = bool(sync_to_portal(reg_summary["reg"], save_first=False))
    else:
        print("ℹ️ [5/5] 注册表中已无剩余活跃下发节点，跳过 sub-portal 推送（门户防空池保护）。")
        portal_ok = True

    return 0 if (storage_ok and portal_ok) else 1


def cmd_port_forwards(args):
    vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
    res = api_request(f"/vms/{vm_id}/port-forwards", api_key=args.api_key)
    if res.get("code") == 0:
        rules = res.get("data") or []
        print(f"实例 {vm_id} 当前端口转发规则 (共 {len(rules)} 条):")
        for r in rules:
            print(f"  - 协议: {r.get('protocol')} | 主机端口: {r.get('host_port')} -> 实例内端口: {r.get('guest_port')} ({r.get('description', '')})")
        return 0
    print("查询端口转发失败:", res, file=sys.stderr)
    return 1


def cmd_add_port_forward(args):
    vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
    data = {
        "protocol": args.protocol.lower(),
        "host_port": int(args.host_port),
        "guest_port": int(args.guest_port),
        "description": args.description or ""
    }
    res = api_request(f"/vms/{vm_id}/port-forwards", method="POST", data=data, api_key=args.api_key)
    print("添加端口转发规则结果:", json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if (isinstance(res, dict) and res.get("code") == 0 and not res.get("error")) else 1


def cmd_del_port_forward(args):
    vm_id = _resolve_narwhal_cli_vm_id(args.vm_id, api_key=args.api_key)
    if not getattr(args, "allow_self_restart", False):
        vm_res = api_request(f"/vms/{vm_id}", api_key=args.api_key)
        vm_data = (vm_res.get("data") or {}) if isinstance(vm_res, dict) else {}
        vm_ip = str(vm_data.get("machine_entry_host") or "").strip()
        vm_name = vm_data.get("machine_name") or vm_id[:8]
        if not vm_ip:
            print(
                f"[防 AGY 自断联硬熔断] 无法查询实例 {vm_id} 的公网出口 IP，已中止删除端口转发！"
                "请确认安全后重试或显式加 --allow-self-restart。",
                file=sys.stderr,
            )
            return 1
        from deploy_node import guard_against_self_disconnect
        try:
            guard_against_self_disconnect(
                vm_ip,
                label=f"{vm_name} (删除端口 {args.protocol}/{args.host_port})",
                allow_self_restart=False,
                allow_chain_entries=getattr(args, "allow_chain_entries", False),
            )
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    path = f"/vms/{vm_id}/port-forwards/{args.protocol.lower()}/{args.host_port}"
    res = api_request(path, method="DELETE", api_key=args.api_key)
    print("删除端口转发规则结果:", json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if (isinstance(res, dict) and res.get("code") == 0 and not res.get("error")) else 1


def cmd_ips(args):
    res = api_request("/ip-resources", api_key=args.api_key)
    if res.get("code") == 0:
        raw_data = res.get("data")
        ips = (raw_data.get("items", raw_data) if isinstance(raw_data, dict) else (raw_data or []))
        print("IP 资源列表:")
        print(json.dumps(ips, indent=2, ensure_ascii=False))
        return 0
    print("获取 IP 资源失败:", res, file=sys.stderr)
    return 1


def cmd_wg_config(args):
    conf = api_request(f"/ip-resources/{args.ip_id}/client-config", api_key=args.api_key)
    if isinstance(conf, dict) and conf.get("error"):
        print("获取 WireGuard 配置失败:", conf.get("msg"), file=sys.stderr)
        return 1
    if isinstance(conf, dict) and isinstance(conf.get("raw"), str):
        conf_str = conf["raw"]
    else:
        conf_str = conf if isinstance(conf, str) else json.dumps(conf, indent=2, ensure_ascii=False)
    if args.output:
        from narwhal_core.registry import _harden_local_file_acl
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(conf_str)
        _harden_local_file_acl(args.output)
        print(f"WireGuard 配置文件已保存至: {args.output} (已加固仅当前用户可读权限)")
    else:
        print(conf_str)
    return 0


def cmd_nodes(args):
    from deploy_node import list_portal_nodes
    list_portal_nodes(show_secrets=getattr(args, "show_secrets", False))
    return 0


def cmd_chain(args):
    from deploy_node import register_chain_node, delete_portal_node

    if args.delete:
        return 0 if delete_portal_node(
            args.delete,
            cascade=getattr(args, "cascade", False),
            allow_multi=getattr(args, "all", False),
        ) else 1

    if args.list or (not args.entry and not args.exit):
        cmd_nodes(args)
        print("\n[使用提示]")
        print("  创建链式中转节点 (自动同步至 Cloudflare Worker 门户 sub.example.com):")
        print("    python narwhal_cli.py chain --entry <入口节点关键字/ID> --exit <出口节点关键字/ID> [--title <标题>]")
        print("  示例 (日本 Hy2 中转连接美西):")
        print("    python narwhal_cli.py chain --entry 日本 --exit 美西")
        print("  删除指定节点:")
        print("    python narwhal_cli.py chain --delete <节点ID/标题关键字>")
        return 0

    if not args.entry or not args.exit:
        print("[Error] 创建链式节点必须同时指定 --entry (前置入口) 和 --exit (落地出口)！", file=sys.stderr)
        return 1

    ok = register_chain_node(
        entry_query=args.entry,
        exit_query=args.exit,
        title=args.title,
        proto=getattr(args, "proto", "vless"),
        group=getattr(args, "group", None),
        up_mbps=getattr(args, "up_mbps", None),
        down_mbps=getattr(args, "down_mbps", None),
    )
    return 0 if ok else 1


def cmd_deploy_vpn(args):
    from deploy_node import deploy_triad_node
    ok = deploy_triad_node(
        vm_id=args.vm_id,
        api_key=args.api_key,
        password=args.password,
        sni=args.sni,
        label=args.label,
        container_port=args.container_port,
        hy2_rate_limit=getattr(args, "hy2_rate_limit", None),
        srv_up_mbps=getattr(args, "srv_up_mbps", None),
        srv_down_mbps_arg=getattr(args, "srv_down_mbps", None),
        client_up_limit=getattr(args, "client_up_limit", None),
        client_down_limit=getattr(args, "client_down_limit", None),
        include_tcp_direct=getattr(args, "include_tcp", False),
        enable_vless_exit=getattr(args, "enable_vless_exit", False),
        enable_anytls=getattr(args, "enable_anytls", False),
        rotate_keys=getattr(args, "rotate_keys", False),
        allow_self_restart=getattr(args, "allow_self_restart", False),
        allow_chain_entries=getattr(args, "allow_chain_entries", False),
        force_restart=getattr(args, "force_restart", False),
    )
    return 0 if ok else 1


def cmd_audit(args):
    from deploy_node import audit_portal_and_vms
    audit_portal_and_vms(
        api_key=args.api_key,
        reset_kv_token=args.reset_kv,
        reset_traffic=getattr(args, "reset_traffic", None),
        with_ssh_nic=getattr(args, "with_ssh_nic", False),
        check_health=getattr(args, "check_health", False),
        no_write=getattr(args, "no_write", False),
    )
    return 0


def cmd_sync_users(args):
    from deploy_node import sync_all_nodes_users
    return 0 if sync_all_nodes_users(
        skip_active=getattr(args, "skip_active", False),
        skip_chain_entries=getattr(args, "skip_chain_entries", False),
        allow_self_restart=getattr(args, "allow_self_restart", False),
        allow_chain_entries=getattr(args, "allow_chain_entries", False),
        hot_only=getattr(args, "hot_only", False),
        portal_only=getattr(args, "portal_only", False),
        force_restart=getattr(args, "force_restart", False),
        skip_binary_upgrade=getattr(args, "skip_binary_upgrade", False),
    ) else 1


def cmd_sync_relay(args):
    from deploy_node import sync_relay_pool
    ok = sync_relay_pool(
        pool_id=args.pool_id,
        sub_url=args.sub_url,
        entry_query=args.entry,
        quota_gb=args.quota_gb,
        reset_day=args.reset_day,
        prefer_proto=args.proto,
        from_cache=args.from_cache,
        deploy=not args.no_deploy,
        skip_active=getattr(args, "skip_active", False),
        skip_chain_entries=getattr(args, "skip_chain_entries", False),
        allow_self_restart=getattr(args, "allow_self_restart", False),
        allow_chain_entries=getattr(args, "allow_chain_entries", False),
    )
    return 0 if ok else 1


def cmd_test(args):
    from tests.run_all import run_all
    return run_all(verbose=not args.quiet)


def cmd_portal_ips(args):
    from narwhal_core.portal_ips import (
        _resolve_portal_hostname,
        check_portal_direct_ips,
        detect_egress_trace,
        is_proxied_egress,
        refresh_portal_direct_ips,
    )
    if args.refresh:
        return refresh_portal_direct_ips(
            apply=args.apply,
            count=args.count,
            rounds=args.rounds,
            allow_proxied=bool(getattr(args, "allow_proxied", False)),
        )
    egress_ip, egress_loc = detect_egress_trace()
    proxied = is_proxied_egress(egress_loc)
    if proxied:
        print(
            f"[⚠️ 代理环境提示] 检测到当前本机出口为 {egress_ip or '?'} ({egress_loc})，"
            "以下延迟/机房结果可能经由代理节点而非国内直连。"
        )
    host = _resolve_portal_hostname()
    rows = check_portal_direct_ips(hostname=host, rounds=args.rounds, timeout=3.0)
    print(f"🌐 门户 Cloudflare 直连 IP 拨测 ({host} | 每 IP {args.rounds} 轮):")
    bad_cnt = 0
    for r in rows:
        if not r["ok"]:
            bad_cnt += 1
        print(f"  {r['icon']} {r['ip']:16s} | colo={r['colo']:4s} | avg={r['avg_ms']:4d}ms | max={r['max_ms']:4d}ms | codes={r['codes']}")
    if bad_cnt > 0:
        if proxied:
            print("\n💡 当前处于代理出口，部分 IP 抖动可能源于代理绕行；请切回国内直连复测后再决定是否 `narwhal_cli.py portal-ips --refresh --apply`。")
        else:
            print("\n💡 发现异常 IP（非 Worker 隐身 404 或超时），可执行 `narwhal_cli.py portal-ips --refresh --apply` 一键测速优选更换（零重启）。")
        return 1
    print("\n✅ 全部现役 Cloudflare 直连 IP 均正常命中 Worker。")
    return 0


def cmd_market(args):
    res = api_request("/plans", api_key=args.api_key)
    if res.get("code") != 0:
        print("获取市场方案失败:", res, file=sys.stderr)
        return 1

    plans = (res.get("data") or {}).get("plans") or []
    filtered = []

    min_ram = getattr(args, "min_ram", None)
    min_traffic = getattr(args, "min_traffic", None)

    for p in plans:
        is_ram_insuff = bool(p.get("ram_insufficient"))
        rem_cnt = int(p.get("remaining") or 0)
        if args.in_stock and (p.get("sold_out") or rem_cnt <= 0 or is_ram_insuff):
            continue
        price = float(p.get("price_monthly") if p.get("price_monthly") is not None else 999)
        if args.max_price is not None and price > args.max_price:
            continue
        region = (p.get("machine_region") or "").upper()
        if args.region and region != args.region.upper():
            continue
        ram_mb = int(p.get("ram_mb") or 0)
        if min_ram is not None and ram_mb < int(min_ram):
            continue
        traffic_gb = float(p.get("monthly_traffic_gb") or 0)
        if min_traffic is not None and traffic_gb > 0 and traffic_gb < float(min_traffic):
            continue

        desc = (p.get("machine_description") or "") + " " + (p.get("description") or "")
        desc_lower = desc.lower()

        is_risky = any(k in desc_lower for k in RISKY_KEYWORDS)
        if args.safe_only and is_risky:
            continue

        p["_is_risky"] = is_risky
        p["_is_ram_insuff"] = is_ram_insuff
        filtered.append(p)

    def _traffic_sort_key(plan_obj: dict) -> float:
        raw_t = float(plan_obj.get("monthly_traffic_gb") or 0)
        return float("-inf") if raw_t <= 0 else -raw_t

    filtered.sort(key=lambda x: (float(x.get("price_monthly") if x.get("price_monthly") is not None else 999), _traffic_sort_key(x)))

    mode_str = "仅看有货" if args.in_stock else "含售罄全部方案"
    print(f"共筛选出 {len(filtered)} 款方案 [{mode_str}] (平台总方案: {len(plans)} 款):\n")
    for i, p in enumerate(filtered[:args.limit], start=1):
        rem_cnt = int(p.get("remaining") or 0)
        if p.get("_is_ram_insuff"):
            stock_status = "🟠 宿主机内存不足 (ram_insufficient)"
        elif not p.get("sold_out") and rem_cnt > 0:
            stock_status = f"🟢 剩余 {rem_cnt} 个"
        else:
            stock_status = "🔴 售罄 (可传方案ID给 snipe 蹲守)"
        warning = " ⚠️ [高危避坑: 描述含被墙/禁UDP/锁SNI/纯落地/仅IPv6/套CF/非直连]" if p.get("_is_risky") else ""
        refund_val = p.get("allow_full_refund")
        refund_tag = ""
        if refund_val is not None:
            refund_tag = " | 🟢 支持早期全额退" if refund_val else " | ⚠️ 不支持早期全额退"
        ram_mb = int(p.get("ram_mb") or 0)
        ram_warn = " ⚠️ [<128MB 严禁高并发跑满防cgroup OOM]" if 0 < ram_mb < 128 else ""
        traffic_gb = float(p.get("monthly_traffic_gb") or 0)
        traffic_disp = f"{traffic_gb:g} GB" if traffic_gb > 0 else "不限"
        traffic_warn = " ⚠️ [<2000GB 双向计费易超额]" if 0 < traffic_gb < 2000 else ""
        vm_type = p.get("machine_vm_type") or "unknown"
        rec_os = _pick_os_id_from_plan(p)
        print(f"[{i}] [{p.get('machine_region')}] {p.get('machine_name')} - {p.get('name')}{warning}")
        print(f"    方案 ID:   {p.get('id')}")
        print(f"    母鸡 ID:   {p.get('machine_id')} (商家: {p.get('owner_name')} | 架构: {vm_type} | 镜像: {rec_os})")
        print(f"    价格/库存: ${p.get('price_monthly')}/月 | {stock_status}{refund_tag}")
        print(f"    规格参数:  {p.get('cpu')} Core / {ram_mb} MB RAM{ram_warn} / {p.get('disk_gb')} GB 硬盘 / {p.get('bandwidth_mbps')} Mbps")
        print(f"    月流量:    {traffic_disp}{traffic_warn}")
        if p.get("machine_description"):
            raw_desc = str(p.get("machine_description") or "").replace("\n", " ").strip()
            if getattr(args, "full_desc", False) or len(raw_desc) <= 90:
                print(f"    商家说明:  {raw_desc}")
            else:
                print(f"    商家说明:  {raw_desc[:90]}...")
        print("-" * 55)
    return 0


def cmd_test_speed(args):
    payload = {
        "country_codes": [],
        "nodes": ["cn-mobile", "cn-telecom", "cn-unicom", "hk"]
    }
    print(f"正在对母鸡 {args.machine_id} 发起三网实时测速...")
    res = api_request(f"/machines/{args.machine_id}/test-speed", method="POST", data=payload, api_key=args.api_key)
    if res.get("code") == 0:
        data = res.get("data") or []
        print("=" * 48)
        print(" 中国三网与重点节点实时测速报告")
        print("=" * 48)
        for s in data:
            node = s.get("node_id")
            city = s.get("probe_city", "")
            network = s.get("probe_network", "")
            rtt_raw = s.get("avg_rtt")
            loss_raw = s.get("packet_loss")
            loss_val = float(loss_raw) if loss_raw is not None else 0.0
            rtt_val = float(rtt_raw) if rtt_raw is not None else 999.0
            loss_str = f" [丢包 {loss_val:g}%]" if loss_val > 0 else " [零丢包]"
            if rtt_raw is None or loss_val >= 10.0:
                status_dot = "🔴"
            elif rtt_val < 100 and loss_val == 0:
                status_dot = "🟢"
            else:
                status_dot = "🟡"
            print(f"{status_dot} {node:<10} | {rtt_val:.1f}ms {loss_str:<12} | {city} ({network})")
        print("=" * 48)
        return 0
    print("测速失败:", res, file=sys.stderr)
    return 1


def _pick_os_id_from_plan(plan: dict, explicit_os_id: str = None) -> str:
    """根据目标方案的 supported_os / machine_vm_type 自动匹配 Alpine 镜像 ID（兼容 Podman 与 Runman/Incus）。"""
    if explicit_os_id:
        return explicit_os_id
    supported = (plan or {}).get("supported_os") or []
    for item in supported:
        if isinstance(item, dict):
            oid = str(item.get("id") or "")
            oname = str(item.get("name") or "")
            if "alpine" in oid.lower() or "alpine" in oname.lower():
                return oid
        elif isinstance(item, str) and "alpine" in item.lower():
            return item
    if supported:
        first = supported[0]
        if isinstance(first, dict) and first.get("id"):
            return str(first["id"])
        if isinstance(first, str):
            return first
    vm_type = str((plan or {}).get("machine_vm_type") or "").lower()
    if vm_type == "podman":
        return "docker.io/narwhalcloud/alpine:podman"
    return "alpine"


def _resolve_plan_os_id(plan_id: str, explicit_os_id: str = None, api_key: str = None) -> str:
    if explicit_os_id:
        return explicit_os_id
    res = api_request("/plans", api_key=api_key)
    if res.get("code") == 0:
        for p in ((res.get("data") or {}).get("plans") or []):
            if p.get("id") == plan_id:
                return _pick_os_id_from_plan(p)
    print("[Warning] 无法从 /plans 匹配方案架构，回退默认 Podman Alpine 镜像（如为 Runman/Incus 请显式传 --os-id alpine）")
    return "docker.io/narwhalcloud/alpine:podman"


def cmd_buy(args):
    resolved_os = _resolve_plan_os_id(args.plan_id, args.os_id, api_key=args.api_key)
    payload = {
        "plan_id": args.plan_id,
        "os_id": resolved_os,
        "os_image": resolved_os,
        "auto_renew": not args.no_auto_renew
    }
    print(f"正在下单方案: {args.plan_id} (自动匹配镜像: {resolved_os})...")
    res = api_request("/vms", method="POST", data=payload, api_key=args.api_key, timeout=40)
    if res.get("code") == 0:
        d = res.get("data") or {}
        vm_id = d.get("vm_id") or d.get("id")
        print(f"🎉 购买成功！新实例 UUID: {vm_id}")
        print("建议执行一键纯 Hy2 10端口跳跃节点部署:")
        print(f"  python narwhal_cli.py deploy-vpn {vm_id}")
        return 0
    print("购买失败:", res.get("msg", res), file=sys.stderr)
    return 1


def cmd_snipe(args):
    print("=" * 55)
    print("🛡️ 独角鲸云防封蹲守捡漏器已启动")
    print(f"  监控目标方案: {args.plan_id}")
    print(f"  镜像策略:     {args.os_id or '自动按目标架构匹配 Alpine (兼容 Podman/Runman/Incus)'}")
    print("  安全策略:     只读查询 + 15~25秒随机延迟 + 429自动熔断保护")
    print("=" * 55)

    count = 0
    buy_fail_streak = 0
    try:
        while True:
            count += 1
            res = api_request("/plans", api_key=args.api_key)

            if isinstance(res, dict) and res.get("http_code") == 429:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 触发频率控制 (429)，自动进入安全熔断，强制休眠 300 秒...")
                time.sleep(300)
                continue

            if res.get("code") != 0:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 查询异常: {res.get('msg')}，稍后重试...")
                time.sleep(20)
                continue

            target = None
            for p in ((res.get("data") or {}).get("plans") or []):
                if p.get("id") == args.plan_id:
                    target = p
                    break

            if not target:
                print(f"未找到目标方案 {args.plan_id}")
                time.sleep(30)
                continue

            remaining = int(target.get("remaining") or 0)
            sold_out = bool(target.get("sold_out", True))
            ram_insuff = bool(target.get("ram_insufficient"))

            if not sold_out and remaining > 0 and not ram_insuff:
                resolved_os = _pick_os_id_from_plan(target, args.os_id)
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 🎉 发现库存放量！剩余: {remaining} 个 (镜像: {resolved_os})，立即执行单次安全下单...")
                buy_payload = {
                    "plan_id": args.plan_id,
                    "os_id": resolved_os,
                    "os_image": resolved_os,
                    "auto_renew": not getattr(args, "no_auto_renew", False)
                }
                buy_res = api_request("/vms", method="POST", data=buy_payload, api_key=args.api_key, timeout=40)
                if isinstance(buy_res, dict) and buy_res.get("http_code") == 429:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 下单接口触发频率控制 (429)，进入安全熔断，休眠 300 秒...")
                    time.sleep(300)
                    continue
                if buy_res.get("code") == 0:
                    bd = buy_res.get("data") or {}
                    vm_id = bd.get("vm_id") or bd.get("id")
                    print(f"✅ 抢购成功！新实例 UUID: {vm_id}")
                    print("任务达成，安全退出监控。")
                    return 0
                buy_msg = str(buy_res.get("msg") or "")
                buy_http = buy_res.get("http_code")
                if buy_res.get("error") and buy_http is None:
                    print(
                        f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 下单请求发生网络中断/超时且结果未决 ({buy_msg})，"
                        "为防止服务端已扣款建机后重复下单，已立即中止蹲守！请先运行 `python narwhal_cli.py vms` 核实实例列表。",
                        file=sys.stderr,
                    )
                    return 1
                buy_msg_lower = buy_msg.lower()
                fatal_keywords = (
                    "insufficient balance",
                    "insufficient funds",
                    "not enough balance",
                    "余额不足",
                    "unauthorized",
                    "forbidden",
                    "invalid os",
                    "os_id",
                    "banned",
                )
                if buy_http in (401, 402, 403) or any(k in buy_msg_lower for k in fatal_keywords):
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] ❌ 下单遇到不可重试错误 (HTTP {buy_http}): {buy_msg}，已安全中止蹲守防风控！", file=sys.stderr)
                    return 1
                buy_fail_streak += 1
                print(f"下单返回: {buy_msg} (累计失败 {buy_fail_streak}/5 次，可能已被他人同秒拍下)")
                if buy_fail_streak >= 5:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ 累计下单失败达到 5 次上限，已自动退出防触发风控。", file=sys.stderr)
                    return 1
            else:
                if count % 10 == 1:
                    reason = "宿主机内存不足" if ram_insuff else "暂无库存"
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] 第 {count} 次安全巡检: {reason} (保持待命中)...")

            jitter = random.uniform(15.0, 25.0)
            time.sleep(jitter)
    except KeyboardInterrupt:
        print("\n[Info] 已收到中断信号，安全退出蹲守。")
        return 0


def main():
    parser = argparse.ArgumentParser(description="Narwhal Cloud (独角鲸云) 管理 CLI 2.1")
    parser.add_argument("--api-key", default=None, help="自定义 API Key (默认从环境变量或 .env 读取)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_profile = subparsers.add_parser("profile", help="查看账户个人信息与余额")
    p_profile.set_defaults(func=cmd_profile)

    p_vms = subparsers.add_parser("vms", help="列出所有虚拟机/容器实例")
    p_vms.set_defaults(func=cmd_vms)

    p_vm = subparsers.add_parser("vm", help="查看指定实例详细信息")
    p_vm.add_argument("vm_id", help="实例 UUID")
    p_vm.add_argument("--show-secrets", action="store_true", default=False, help="显示明文登录凭据/密码（默认脱敏）")
    p_vm.set_defaults(func=cmd_vm_detail)

    p_action = subparsers.add_parser("action", help="执行实例动作 (start, stop, restart, reset-pw, renew)")
    p_action.add_argument("vm_id", help="实例 UUID")
    p_action.add_argument("action", choices=["start", "stop", "restart", "reset-pw", "renew"], help="动作名称")
    p_action.add_argument("--allow-chain-entries", action="store_true", help="已确认当前走直连出口（非跨洲中转）时放行链式前置入口节点操作")
    p_action.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    p_action.set_defaults(func=cmd_vm_action)

    p_renew = subparsers.add_parser("auto-renew", help="设置自动续费")
    p_renew.add_argument("vm_id", help="实例 UUID")
    p_renew.add_argument("enable", choices=["true", "false", "1", "0"], help="是否开启")
    p_renew.set_defaults(func=cmd_auto_renew)

    p_unsub = subparsers.add_parser("unsubscribe", aliases=["destroy"], help="退订销毁实例并自动执行五步退役清理闭环（尾账冲刷+退款销毁+注册表+D1/KV/known_hosts+门户热推）")
    p_unsub.add_argument("vm_id", help="实例 UUID 或 8 位短前缀")
    p_unsub.add_argument("--yes", action="store_true", help="显式确认永久销毁实例并退订")
    p_unsub.add_argument("--api-only", action="store_true", help="仅调用平台 DELETE 接口退款销毁，跳过本地注册表/D1/KV/门户清理")
    p_unsub.add_argument("--cleanup-only", action="store_true", help="针对云端已销毁或已下线实例，跳过平台 DELETE 仅补做注册表/D1/KV/known_hosts/门户清理")
    p_unsub.add_argument("--preserve-traffic-history", action="store_true", help="清理节点心跳/网卡基线快照但保留 D1 历史月度/日度流量账单")
    p_unsub.add_argument("--skip-flush", action="store_true", help="跳过销毁前 SSH 最后一轮 report-traffic.sh 流量尾账冲刷")
    p_unsub.add_argument("--allow-chain-entries", action="store_true", help="已确认当前走直连出口时放行链式前置入口节点退订")
    p_unsub.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    p_unsub.set_defaults(func=cmd_unsubscribe)

    p_pf = subparsers.add_parser("port-forwards", help="查询端口转发列表")
    p_pf.add_argument("vm_id", help="实例 UUID")
    p_pf.set_defaults(func=cmd_port_forwards)

    p_add_pf = subparsers.add_parser("add-port-forward", help="添加端口转发")
    p_add_pf.add_argument("vm_id", help="实例 UUID")
    p_add_pf.add_argument("protocol", choices=["tcp", "udp"], help="协议")
    p_add_pf.add_argument("host_port", type=int, help="宿主机外部端口")
    p_add_pf.add_argument("guest_port", type=int, help="容器/虚拟机内部端口")
    p_add_pf.add_argument("--description", "-d", default="", help="说明")
    p_add_pf.set_defaults(func=cmd_add_port_forward)

    p_del_pf = subparsers.add_parser("del-port-forward", help="删除端口转发（内置防 AGY 自断联硬熔断）")
    p_del_pf.add_argument("vm_id", help="实例 UUID")
    p_del_pf.add_argument("protocol", choices=["tcp", "udp"], help="协议")
    p_del_pf.add_argument("host_port", type=int, help="宿主机外部端口")
    p_del_pf.add_argument("--allow-chain-entries", action="store_true", help="已确认当前走直连出口（非跨洲中转）时放行链式前置入口节点端口删除")
    p_del_pf.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    p_del_pf.set_defaults(func=cmd_del_port_forward)

    p_ips = subparsers.add_parser("ips", help="列出 IP 资源")
    p_ips.set_defaults(func=cmd_ips)

    p_wg = subparsers.add_parser("wg-config", help="下载 WireGuard 配置文件")
    p_wg.add_argument("ip_id", help="IP 资源 UUID")
    p_wg.add_argument("--output", "-o", default=None, help="输出文件路径")
    p_wg.set_defaults(func=cmd_wg_config)

    p_nodes = subparsers.add_parser("nodes", help="查看所有在订阅中注册的 VPN 节点与状态")
    p_nodes.add_argument("--show-secrets", action="store_true", default=False, help="显示明文节点密码/UUID 链接（默认脱敏）")
    p_nodes.set_defaults(func=cmd_nodes)

    p_dep = subparsers.add_parser(
        "deploy-vpn",
        aliases=["deploy-triad"],
        help="为指定实例一键部署纯 Hy2 (10端口跳跃 · 免TCP) 节点（可选启用海外链式落地）并同步至门户",
    )
    p_dep.add_argument("vm_id", help="实例 UUID")
    p_dep.add_argument("--password", default=None, help="实例 root 回退密码 (默认优先 SSH 私钥，其次读取实例详情)")
    p_dep.add_argument("--sni", default="itunes.apple.com", help="海外落地 REALITY 伪装域名 (默认 itunes.apple.com)")
    p_dep.add_argument("--label", default=None, help="自定义节点名称标签")
    p_dep.add_argument("--container-port", type=int, default=443, help="容器内部 TCP 端口 (默认 443)")
    p_dep.add_argument("--hy2-rate-limit", type=int, default=None, help="Hysteria 2 服务端对称限制速率 Mbps (同时覆盖 up/down)")
    p_dep.add_argument("--srv-up-mbps", type=int, default=None, help="Hysteria 2 服务端出站限速 (客户下行护栏) Mbps")
    p_dep.add_argument("--srv-down-mbps", type=int, default=None, help="Hysteria 2 服务端入站限速 (客户上行护栏) Mbps")
    p_dep.add_argument("--client-up-limit", type=int, default=None, help="客户端声明上行速率上限 Mbps (0=原生 BBR)")
    p_dep.add_argument("--client-down-limit", type=int, default=None, help="客户端声明下行速率上限 Mbps (0=原生 BBR)")
    p_dep.add_argument("--enable-vless-exit", action="store_true", help="按需启用海外链式中转落地 VLESS 引擎（默认不启用大陆 TCP）")
    p_dep.add_argument("--enable-anytls", action="store_true", help="按需启用同机 AnyTLS (TLS 1.3 + X25519MLKEM768) TCP 备用直连口")
    p_dep.add_argument("--rotate-keys", action="store_true", help="强制轮换已有密码与密钥对")
    p_dep.add_argument("--force-restart", action="store_true", help="即使远端 sing-box 配置/内核/证书无变更也强制重启（默认未变更走零重启热部署）")
    p_dep.add_argument("--allow-chain-entries", action="store_true", help="已确认当前走直连出口（非跨洲中转）时放行链式前置入口节点部署")
    p_dep.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    p_dep.add_argument("--include-tcp", action="store_true", help="[已弃用] 向下兼容保留")
    p_dep.set_defaults(func=cmd_deploy_vpn)

    p_market = subparsers.add_parser("market", help="浏览市场方案并执行避坑审查")
    p_market.add_argument("--max-price", type=float, default=None, help="最高月付价格 (美元)")
    p_market.add_argument("--region", default=None, help="按地区过滤 (如 JP, HK, US, SG)")
    p_market.add_argument("--min-ram", type=int, default=None, help="最低内存规格 MB (如 128，排除小内存易 OOM 机型)")
    p_market.add_argument("--min-traffic", type=float, default=None, help="最低月流量配额 GB (如 2000，不限流量机型自动保留)")
    p_market.add_argument("--in-stock", dest="in_stock", action="store_true", default=True, help="仅看有货 (默认)")
    p_market.add_argument("--all", dest="in_stock", action="store_false", help="包含售罄缺货方案 (便于查询 PLAN_ID 供 snipe 蹲守)")
    p_market.add_argument("--safe-only", action="store_true", default=False, help="严格过滤被墙/禁UDP/锁SNI/套CF/病鸡")
    p_market.add_argument("--limit", type=int, default=15, help="展示数量")
    p_market.add_argument("--full-desc", action="store_true", default=False, help="展示完整商家说明（默认截断前 90 字符）")
    p_market.set_defaults(func=cmd_market)

    p_speed = subparsers.add_parser("test-speed", help="对指定母鸡发起官方三网实时测速")
    p_speed.add_argument("machine_id", help="母鸡 UUID")
    p_speed.set_defaults(func=cmd_test_speed)

    p_buy = subparsers.add_parser("buy", help="安全下单购买指定方案")
    p_buy.add_argument("plan_id", help="方案 UUID")
    p_buy.add_argument("--os-id", default=None, help="容器系统镜像 (默认自动按方案架构匹配 Alpine，兼容 Podman/Runman/Incus)")
    p_buy.add_argument("--no-auto-renew", action="store_true", help="不开启自动续费")
    p_buy.set_defaults(func=cmd_buy)

    p_snipe = subparsers.add_parser("snipe", help="启动防封捡漏蹲守任务 (自动随机 15~25s 轮询，带 429 熔断)")
    p_snipe.add_argument("plan_id", help="目标方案 UUID")
    p_snipe.add_argument("--os-id", default=None, help="容器系统镜像 (默认自动按方案架构匹配 Alpine，兼容 Podman/Runman/Incus)")
    p_snipe.add_argument("--no-auto-renew", action="store_true", help="抢购后不开启自动续费")
    p_snipe.set_defaults(func=cmd_snipe)

    p_chain = subparsers.add_parser("chain", help="创建/管理跨国链式中转代理节点并同步至 Cloudflare 门户")
    p_chain.add_argument("--entry", help="前置入口节点 ID 或关键字 (如 '日本' 或 VM ID)")
    p_chain.add_argument("--exit", help="落地出口节点 ID 或关键字 (如 '美西' 或 VM ID)")
    p_chain.add_argument("--title", help="自定义链式节点名称")
    p_chain.add_argument("--group", default=None, help="可选分组名 (如 '🔄 中转落地'；传空串取消分组)")
    p_chain.add_argument("--proto", choices=["vless", "hy2"], default="vless", help="第二跳落地协议 (vless=VLESS-Reality TCP, hy2=Hysteria2 UDP热备)")
    p_chain.add_argument("--up-mbps", type=int, default=None, help="可选：显式指定双层 Hy2 第二跳上行速率 Mbps（传 0 表示切内层原生 BBR）")
    p_chain.add_argument("--down-mbps", type=int, default=None, help="可选：显式指定双层 Hy2 第二跳下行速率 Mbps（传 0 表示切内层原生 BBR）")
    p_chain.add_argument("--delete", help="从订阅门户移除指定的节点 ID 或关键字（精确匹配优先，子串多命中默认拦截）")
    p_chain.add_argument("--all", action="store_true", help="配合 --delete 显式允许子串命中多个节点时批量删除")
    p_chain.add_argument("--cascade", action="store_true", help="删除前置入口节点时联动移除依赖它的链式中转节点")
    p_chain.add_argument("--list", action="store_true", help="列出所有已纳管与活跃节点")
    p_chain.add_argument("--show-secrets", action="store_true", default=False, help="配合 --list 显示明文节点链接（默认脱敏）")
    p_chain.set_defaults(func=cmd_chain)

    p_audit = subparsers.add_parser("audit", help="一键巡检账户余额、实例健康度、单账号月流量与 D1/KV 访问审计")
    p_audit.add_argument("--reset-kv", default=None, help="重置指定 Token 的 D1/KV 访问审计记录，传 all 清空全部")
    p_audit.add_argument("--reset-traffic", default=None, help="清零指定 UID（如 u_admin）、pool:<id> 或 all 的本月 D1/KV 流量统计")
    p_audit.add_argument("--with-ssh-nic", action="store_true", help="对非独角鲸云外部纳管节点（systemd/OpenRC）执行只读 SSH /proc/net/dev 网卡补采并写入 nic:node:* 与 D1")
    p_audit.add_argument("--check-health", action="store_true", help="并发对全部在役节点执行只读 SSH 深层健康体检（sing-box RSS、cgroup anon/oom_kill、WAL .batch/.bad、日志、CAKE/nftables/timers）")
    p_audit.add_argument("--no-write", action="store_true", help="严格只读模式：仅巡检展示，跳过写入 D1/KV nic:node:*（禁止与 --reset-* 混用）")
    p_audit.set_defaults(func=cmd_audit)

    p_sync_users = subparsers.add_parser("sync-users", help="同步一人一密凭据、流量上报与门户（默认差量比对零重启，优先热部署，内置防 AGY 自断联硬熔断）")
    p_sync_users.add_argument("--portal-only", action="store_true", help="纯 Cloudflare 边缘热部署：仅同步本地凭据/节点至 sub-portal Worker（0 SSH、0 重启）")
    p_sync_users.add_argument("--hot-only", "--no-restart", dest="hot_only", action="store_true", help="纯外围无损热部署：仅原子更新各节点 report-traffic.sh/report.env/定时器与门户，绝不改动或重启 sing-box")
    p_sync_users.add_argument("--force-restart", action="store_true", help="即使远端 sing-box 配置未变也强制重启进程（默认未变更自动跳过重启）")
    p_sync_users.add_argument("--skip-binary-upgrade", action="store_true", help="保持远端现有 sing-box 内核版本不升级，仅同步账号配置并免除内核替换重启")
    p_sync_users.add_argument("--skip-active", action="store_true", help="自动跳过当前 AGY 活跃代理出口所在节点，安全同步其余节点与门户")
    p_sync_users.add_argument("--skip-chain-entries", action="store_true", help="配合 --skip-active，同时跳过指向当前出口的链式前置入口节点")
    p_sync_users.add_argument("--allow-chain-entries", action="store_true", help="已确认当前走直连出口（非跨洲中转）时放行链式前置入口节点同步")
    p_sync_users.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    p_sync_users.set_defaults(func=cmd_sync_users)

    p_sync_relay = subparsers.add_parser("sync-relay", help="拉取上游落地订阅并同步服务端转发出口与 落地IP 门户策略组")
    p_sync_relay.add_argument("--pool-id", default="landing", help="落地池标识 (默认 landing)")
    p_sync_relay.add_argument("--sub-url", default=None, help="上游 Clash 订阅地址 (首次接入必传，后续可省略自动沿用)")
    p_sync_relay.add_argument("--entry", default="日本", help="中转入口节点关键字或 VM ID (默认 日本)")
    p_sync_relay.add_argument("--proto", choices=["hy2", "vless"], default=None, help="优先服务端出站协议 (hy2 或 vless，默认 hy2)")
    p_sync_relay.add_argument("--from-cache", action="store_true", help="跳过上游拉取，直接用本地已缓存的出口参数切换协议/部署")
    p_sync_relay.add_argument("--quota-gb", type=float, default=None, help="月共享总配额 GB (默认 100)")
    p_sync_relay.add_argument("--reset-day", type=int, default=None, help="每月重置日 (默认 1)")
    p_sync_relay.add_argument("--no-deploy", action="store_true", help="仅更新本地注册表与门户，不下发小鸡服务端")
    p_sync_relay.add_argument("--skip-active", action="store_true", help="同步小鸡时跳过当前 AGY 活跃出口节点")
    p_sync_relay.add_argument("--skip-chain-entries", action="store_true", help="配合 --skip-active，同时跳过指向当前出口的链式前置入口节点")
    p_sync_relay.add_argument("--allow-chain-entries", action="store_true", help="已确认当前走直连出口（非跨洲中转）时放行链式前置入口节点部署")
    p_sync_relay.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    p_sync_relay.set_defaults(func=cmd_sync_relay)

    p_portal_ips = subparsers.add_parser("portal-ips", help="检测或一键优选更换 sub-portal 的 Cloudflare 直连容灾 IP（零重启热推）")
    p_portal_ips.add_argument("--refresh", action="store_true", help="并发测速全部候选 Cloudflare IP 并推荐 Top N（默认仅预览不改配置）")
    p_portal_ips.add_argument("--apply", action="store_true", help="配合 --refresh 将优选结果写入 .env (CF_PORTAL_DIRECT_IPS) 并零重启热推 Worker")
    p_portal_ips.add_argument("--allow-proxied", action="store_true", help="允许在非 CN 代理出口环境下强行执行 --apply（默认 Fail-Closed 拦截防误写）")
    p_portal_ips.add_argument("--count", type=int, default=3, help="优选 IP 数量 (默认 3)")
    p_portal_ips.add_argument("--rounds", type=int, default=2, help="每个 IP 探测轮数 (默认 2；--refresh 建议 2~3)")
    p_portal_ips.set_defaults(func=cmd_portal_ips)

    p_test = subparsers.add_parser("test", help="运行离线全栈回归单测套件（Python + Shell/Protobuf + Worker ES Module，零网络请求）")
    p_test.add_argument("-q", "--quiet", action="store_true", help="精简测试输出")
    p_test.set_defaults(func=cmd_test)

    args = parser.parse_args()
    try:
        rc = args.func(args)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
    if isinstance(rc, int) and rc != 0:
        sys.exit(rc)


if __name__ == "__main__":
    main()
