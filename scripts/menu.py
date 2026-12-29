#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Interactive Chinese terminal menu for Sharizilla-NatNet (`natnet.py menu`)."""

import getpass
import json
import os
import subprocess
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
for _p in (SCRIPTS_DIR, ROOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common_env import (
    ensure_utf8_stdio,
    get_env_file_path,
    get_registry_path,
    get_secret,
    upsert_env_vars,
)

ensure_utf8_stdio()


def _prompt(text: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{text}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    return val if val else default


def _prompt_secret(text: str, required: bool = False) -> str:
    while True:
        try:
            val = getpass.getpass(f"{text} (输入不回显): ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return ""
        if val or not required:
            return val
        print("  [!] 此项不能为空，请重新输入。")


def _confirm(text: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    raw = _prompt(f"{text} ({hint})", "y" if default else "n").lower()
    return raw in ("y", "yes", "1", "true")


def _pause() -> None:
    try:
        input("\n按回车键返回主菜单...")
    except (EOFError, KeyboardInterrupt):
        print()


def _read_status_snapshot() -> dict:
    env_path = get_env_file_path()
    reg_path = get_registry_path()
    has_env = os.path.isfile(env_path)
    cf_ready = bool(get_secret("CF_API_TOKEN") or get_secret("CF_API_KEY"))
    domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "").strip()
    storage_mode = get_secret("CF_PORTAL_STORAGE_MODE", "kv_only").strip()
    has_narwhal = bool(get_secret("NARWHAL_API_KEY"))
    nodes_cnt = 0
    users_cnt = 0
    vms_cnt = 0
    if os.path.isfile(reg_path):
        try:
            with open(reg_path, "r", encoding="utf-8") as f:
                reg = json.load(f) or {}
            nodes_cnt = len(reg.get("nodes") or [])
            users_cnt = len(reg.get("whitelist") or {})
            vms_cnt = len(reg.get("vms") or {})
        except Exception:
            pass
    return {
        "has_env": has_env,
        "cf_ready": cf_ready,
        "domain": domain,
        "storage_mode": storage_mode,
        "has_narwhal": has_narwhal,
        "nodes_cnt": nodes_cnt,
        "users_cnt": users_cnt,
        "vms_cnt": vms_cnt,
    }


def _print_banner() -> None:
    st = _read_status_snapshot()
    print("\n" + "=" * 66)
    print(" 🦖 Sharizilla-NatNet 控制面交互菜单")
    print("=" * 66)
    env_tag = "已就绪" if st["has_env"] else "未创建"
    cf_tag = st["domain"] if (st["cf_ready"] and st["domain"]) else "待配置"
    nw_tag = "已配置" if st["has_narwhal"] else "未配置"
    print(
        f" 状态: .env {env_tag} | CF门户: {cf_tag} ({st['storage_mode']}) | 独角鲸API: {nw_tag}"
    )
    print(
        f" 资产: {st['vms_cnt']} 台节点 | {st['nodes_cnt']} 条订阅项 | {st['users_cnt']} 位白名单用户"
    )
    print("-" * 66)
    print("  1. 初始化向导（配置 .env + 一键初始化 CF 边缘控制面）")
    print("  2. 查看节点池与订阅入口（默认脱敏）")
    print("  3. 部署 / 更换节点（独角鲸云 API 或 通用 SSH NAT）")
    print("  4. 编排跨国链式中转（入口 + 出口）")
    print("  5. 白名单一人一密用户管理（列表 / 新增 / 删除）")
    print("  6. 三级无损热部署（L1 推门户 / L2 热更脚本 / L3 差量同步）")
    print("  7. 流量与健康只读巡检（audit）")
    print("  8. 运行离线回归测试套件（test）")
    print("  9. 高级工具（CF 域名 / D1 对账 / 市场筛选 / 优选 CF IP）")
    print("  0. 退出")
    print("-" * 66)


_SECRET_FLAGS = {"--password", "--cf-token", "--api-key", "--token"}


def _format_cli_preview(args: list[str]) -> str:
    out = []
    hide_next = False
    for a in args:
        if hide_next:
            out.append("***")
            hide_next = False
            continue
        low = a.lower()
        if low in _SECRET_FLAGS:
            out.append(a)
            hide_next = True
            continue
        if "=" in a and a.split("=", 1)[0].lower() in _SECRET_FLAGS:
            out.append(f"{a.split('=', 1)[0]}=***")
            continue
        out.append(a)
    return " ".join(out)


def _run_natnet(args: list[str]) -> int:
    natnet_py = os.path.join(ROOT_DIR, "natnet.py")
    print(f"\n> python natnet.py {_format_cli_preview(args)}\n")
    return subprocess.call([sys.executable, natnet_py, *args])


def _handle_init() -> None:
    print("\n--- [1] 初始化控制面 ---")
    print("  1. 仅初始化本地密钥与注册表（暂不请求 Cloudflare）")
    print("  2. 完整初始化（自动创建 PORTAL_KV、关闭 ECH、部署 21 模块 Worker）")
    print("  3. 仅更新 .env 配置项（如独角鲸云 API Key）")
    print("  0. 返回")
    sub = _prompt("请选择", "2")
    if sub == "0":
        return
    if sub == "1":
        show = _confirm("完成后显示明文管理员 Token 与后台密码?", False)
        args = ["init", "--local-only"] + (["--show-secrets"] if show else [])
        _run_natnet(args)
        return
    if sub == "2":
        cur_dom = get_secret("CF_PORTAL_ROOT_DOMAIN", "")
        domain = _prompt("请输入托管在 Cloudflare 的主域名 (如 example.com)", cur_dom)
        if not domain:
            print("  [!] 域名不能为空，已取消。")
            return
        cur_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{domain}")
        hostname = _prompt("门户完整域名", cur_host)
        token = ""
        if get_secret("CF_API_TOKEN"):
            if _confirm("检测到已保存 CF_API_TOKEN，是否直接沿用?", True):
                token = get_secret("CF_API_TOKEN")
        if not token:
            token = _prompt_secret("请输入 Cloudflare Scoped API Token", required=True)
            if not token:
                return
        skip_waf = _confirm("是否跳过 WAF/限频规则 (Token 未授 Zone WAF 权限时选 Y)?", False)
        show = _confirm("完成后显示明文管理员 Token 与后台密码?", False)
        args = ["init", "--cf-token", token, "--domain", domain, "--hostname", hostname]
        if skip_waf:
            args.append("--skip-waf")
        if show:
            args.append("--show-secrets")
        _run_natnet(args)
        return
    if sub == "3":
        updates = {}
        nw_key = _prompt_secret("独角鲸云 API Key (留空跳过)")
        if nw_key:
            updates["NARWHAL_API_KEY"] = nw_key
        dom = _prompt("CF_PORTAL_ROOT_DOMAIN (留空跳过)", get_secret("CF_PORTAL_ROOT_DOMAIN", ""))
        if dom:
            updates["CF_PORTAL_ROOT_DOMAIN"] = dom
        cf_tk = _prompt_secret("CF_API_TOKEN (留空跳过)")
        if cf_tk:
            updates["CF_API_TOKEN"] = cf_tk
        if updates:
            p = upsert_env_vars(updates)
            print(f"[+] 已安全写入: {p}")
        else:
            print("未做任何更改。")


def _handle_nodes() -> None:
    show = _confirm("是否显示未脱敏的明文节点 URI?", False)
    _run_natnet(["nodes"] + (["--show-secrets"] if show else []))


def _handle_deploy() -> None:
    print("\n--- [3] 部署 / 更换节点 ---")
    print("  1. 独角鲸云 API 模式（自动申请 10 个离散 UDP 端口）")
    print("  2. 通用 SSH NAT / 独立 VPS 模式（任意云商家）")
    print("  0. 返回")
    mode = _prompt("请选择", "2")
    if mode == "0":
        return
    if mode == "1":
        vm_id = _prompt("独角鲸云实例 UUID 或 8 位短前缀")
        if not vm_id:
            return
        label = _prompt("节点名称 (如 '🇯🇵 日本')", "")
        is_exit = _confirm("是否同时开启 VLESS-Reality 作为海外落地机?", False)
        anytls = _confirm("是否额外开启 AnyTLS 后量子 TCP 兜底?", False)
        args = ["deploy-vpn", vm_id]
        if label:
            args += ["--label", label]
        if is_exit:
            args.append("--enable-vless-exit")
        if anytls:
            args.append("--enable-anytls")
        _run_natnet(args)
    elif mode == "2":
        print("\n  [NAT 端口提示] 打开商家面板「端口映射表」确认模式:")
        print("   • 1:1 同端口（如 41001->41001）: 仅填外网端口段，内网监听端口直接留空")
        print("   • 异端口转发（如 外网 35704->内网 8443）: 额外填写内网固定监听端口")
        print("   • 详见 docs/BUYING_GUIDE.md（部分 NAT 出站 IP ≠ 面板入口 IP，请以面板为准）\n")
        host = _prompt("面板显示的公网入口 IP 或域名")
        udp_ports = _prompt("可用外网 UDP 端口 (如 '40101-40110' 或 '40101,40105')")
        guest_hy2_port = _prompt("可选：容器内 Hy2 固定监听端口 (1:1 同端口直接回车留空)", "")
        label = _prompt("节点名称 (如 '🇺🇸 美南')")
        if not host or not udp_ports or not label:
            print("  [!] host / udp-ports / label 均为必填。")
            return
        ssh_port = _prompt("SSH 端口", "22")
        if not ssh_port.isdigit() or not (1 <= int(ssh_port) <= 65535):
            print("  [!] SSH 端口必须是 1-65535 的数字。")
            return
        ssh_user = _prompt("SSH 用户名", "root")
        pw = _prompt_secret("SSH 密码 (已配公钥免密可留空)")
        region = _prompt("地区代码 (如 JP/HK/SG/US/DE，可留空)", "")
        args = [
            "deploy-ssh",
            "--host", host,
            "--udp-ports", udp_ports,
            "--label", label,
            "--ssh-port", ssh_port,
            "--ssh-user", ssh_user,
        ]
        if guest_hy2_port:
            if not guest_hy2_port.isdigit() or not (1 <= int(guest_hy2_port) <= 65535):
                print("  [!] 容器内 Hy2 监听端口必须是 1-65535 的数字。")
                return
            args += ["--guest-hy2-port", guest_hy2_port]
        if pw:
            args += ["--password", pw]
        if region:
            args += ["--region", region]
        if _confirm("是否开启 VLESS-Reality 作为海外落地机?", False):
            vport = _prompt("外网可用 TCP 端口 (如 40120)")
            if not vport or not vport.isdigit() or not (1 <= int(vport) <= 65535):
                print("  [!] 启用 VLESS 必须填写 1-65535 的有效 --vless-port。")
                return
            cport = _prompt("可选：容器内 VLESS 监听端口 (1:1 同端口直接回车留空)", "")
            if cport and (not cport.isdigit() or not (1 <= int(cport) <= 65535)):
                print("  [!] 容器内 VLESS 监听端口必须是 1-65535 的数字。")
                return
            args += ["--enable-vless-exit", "--vless-port", vport]
            if cport:
                args += ["--container-port", cport]
        _run_natnet(args)


def _handle_chain() -> None:
    print("\n--- [4] 跨国链式中转 ---")
    print("  1. 新增链式中转节点")
    print("  2. 删除节点")
    print("  3. 查看当前节点池")
    print("  0. 返回")
    sub = _prompt("请选择", "1")
    if sub == "1":
        entry = _prompt("入口节点关键字或 ID (如 '日本')")
        exit_n = _prompt("出口落地节点关键字或 ID (如 '美西')")
        if not entry or not exit_n:
            return
        title = _prompt("自定义链式节点名称 (留空自动生成)", "")
        proto = _prompt("第二跳协议 (vless / hy2)", "vless")
        args = ["chain", "--entry", entry, "--exit", exit_n, "--proto", proto]
        if title:
            args += ["--title", title]
        _run_natnet(args)
    elif sub == "2":
        target = _prompt("要删除的节点关键字或 ID")
        if not target:
            return
        cascade = _confirm("若为入口节点，是否级联删除依赖它的链式节点?", False)
        args = ["chain", "--delete", target] + (["--cascade"] if cascade else [])
        _run_natnet(args)
    elif sub == "3":
        _run_natnet(["chain", "--list"])


def _handle_users() -> None:
    print("\n--- [5] 白名单一人一密用户管理 ---")
    print("  1. 列出用户（脱敏）")
    print("  2. 列出用户（显示完整订阅链接）")
    print("  3. 新增用户")
    print("  4. 删除用户")
    print("  0. 返回")
    sub = _prompt("请选择", "1")
    if sub == "1":
        _run_natnet(["user", "list"])
    elif sub == "2":
        _run_natnet(["user", "list", "--show-secrets"])
    elif sub == "3":
        name = _prompt("用户备注名称 (如 '朋友小王')")
        if not name:
            return
        sync = _confirm("立即同步下发至所有小鸡与 Cloudflare 门户?", True)
        _run_natnet(["user", "add", name] + (["--sync"] if sync else []))
    elif sub == "4":
        target = _prompt("用户名或 Token 前缀")
        if not target:
            return
        sync = _confirm("立即从小鸡与 Cloudflare 门户吊销?", True)
        _run_natnet(["user", "del", target] + (["--sync"] if sync else []))


def _handle_sync() -> None:
    print("\n--- [6] 三级无损热部署 ---")
    print("  1. L1 仅热推 Cloudflare Worker 门户（0 SSH · 0 重启，最快）")
    print("  2. L2 热推上报/日志脚本与定时器（0 重启 sing-box）")
    print("  3. L3 常规差量同步（跳过活跃代理出口节点）")
    print("  4. L3 全量差量同步（请确认本机未经由待升级节点上网）")
    print("  0. 返回")
    sub = _prompt("请选择", "1")
    if sub == "1":
        _run_natnet(["sync-users", "--portal-only"])
    elif sub == "2":
        _run_natnet(["sync-users", "--hot-only"])
    elif sub == "3":
        _run_natnet(["sync-users", "--skip-active"])
    elif sub == "4":
        if _confirm("确认执行全量差量同步 (可能会重启需要升级的节点)?", False):
            _run_natnet(["sync-users"])


def _handle_advanced() -> None:
    print("\n--- [9] 高级工具 ---")
    print("  1. 浏览独角鲸云市场方案（--safe-only）")
    print("  2. 查看独角鲸云账户与在役实例")
    print("  3. 优选门户直连 Cloudflare Anycast IP（仅检测）")
    print("  4. Cloudflare D1 主库与 KV 对账（diff-d1）")
    print("  5. 查看 Cloudflare 托管域名列表")
    print("  0. 返回")
    sub = _prompt("请选择", "0")
    if sub == "1":
        region = _prompt("按地区筛选 (如 JP/US，留空不限)", "")
        max_p = _prompt("最高月付 USD (如 0.50，留空不限)", "")
        args = ["market", "--safe-only"]
        if region:
            args += ["--region", region]
        if max_p:
            args += ["--max-price", max_p]
        _run_natnet(args)
    elif sub == "2":
        _run_natnet(["profile"])
        _run_natnet(["vms"])
    elif sub == "3":
        _run_natnet(["portal-ips"])
    elif sub == "4":
        _run_natnet(["diff-d1"])
    elif sub == "5":
        _run_natnet(["cf", "list-zones"])


def run_menu() -> int:
    while True:
        _print_banner()
        choice = _prompt("请输入菜单编号", "0")
        if choice == "0":
            print("已退出。")
            return 0
        elif choice == "1":
            _handle_init()
        elif choice == "2":
            _handle_nodes()
        elif choice == "3":
            _handle_deploy()
        elif choice == "4":
            _handle_chain()
        elif choice == "5":
            _handle_users()
        elif choice == "6":
            _handle_sync()
        elif choice == "7":
            _run_natnet(["audit", "--no-write", "--with-ssh-nic", "--check-health"])
        elif choice == "8":
            _run_natnet(["test"])
        elif choice == "9":
            _handle_advanced()
        else:
            print(f"[!] 无效编号: {choice}")
        _pause()


if __name__ == "__main__":
    sys.exit(run_menu())
