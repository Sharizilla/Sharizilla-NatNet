"""Fleet-wide per-user credential & server config synchronization (OpenRC + systemd)."""
import ipaddress
import json
import sys

from .constants import (
    DEFAULT_ANYTLS_CONTAINER_PORT,
    DEFAULT_CONTAINER_PORT,
    DEFAULT_HY2_PORT,
    DEFAULT_HY2_SNI,
    DEFAULT_SNI,
    LOGTRIM_SCRIPT,
)
from .provision_openrc import (
    _configure_singbox_gomemlimit,
    _configure_tc_cake_fair_queue,
    _ensure_alpine_crond,
    _install_singbox_lite_and_reporter,
    _remove_tc_cake_fair_queue,
)
from .provision_systemd import _install_systemd_singbox_and_reporter
from .registry import (
    _build_vm_users_lists,
    _iter_relay_exits_for_vm,
    _mutate_registry_locked,
    ensure_account_credentials,
    load_registry,
    save_registry,
    sync_to_portal,
)
from .relay_chain import _refresh_relay_portal_nodes
from .singbox_config import _build_vm_singbox_config
from .ssh_guard import (
    _detect_egress_detailed,
    _find_chain_entry_ips_for_exit,
    _get_managed_vm_ips,
    _is_remote_singbox_config_unchanged,
    _normalize_ip,
    _read_remote_reality_privkey,
    _read_remote_singbox_pid,
    _read_remote_warp_config,
    _sftp_write_atomic,
    _ssh_exec,
    _verify_remote_singbox_alive,
    connect_ssh,
    guard_against_self_disconnect,
    harden_ssh_access,
)


def sync_all_nodes_users(
    skip_active: bool = False,
    skip_chain_entries: bool = False,
    allow_self_restart: bool = False,
    allow_chain_entries: bool = False,
    hot_only: bool = False,
    portal_only: bool = False,
    force_restart: bool = False,
    skip_binary_upgrade: bool = False,
) -> bool:
    """
    一键同步白名单一人一密账号、流量上报器与云端门户（遵循「能不重启就不重启 · 优先热部署」原则）：
    - `--portal-only`：纯 Cloudflare Worker 边缘热部署（0 SSH、0 重启）；
    - `--hot-only`（或 `--no-restart`）：仅热替换全部节点外围上报器/密钥/日志定时器 + 云端门户，硬锁死绝不改动或重启 sing-box；
    - 默认差量模式：自动语义比对远端现役 `/etc/sing-box/config.json`、内核哈希、证书与单元配置；若核心配置未变且进程存活则自动走零重启热更新，仅当核心配置确有变更（或传 `--force-restart`）时才按防 AGY 自断联硬熔断规程执行脱离重启。
    """
    if portal_only and (hot_only or force_restart):
        raise RuntimeError("参数冲突：--portal-only（纯云端门户热部署）不能与 --hot-only 或 --force-restart 同时使用")
    if hot_only and force_restart:
        raise RuntimeError("参数冲突：--hot-only（零重启热部署）禁止与 --force-restart 同时传入")

    def _prep_reg(latest_reg: dict) -> None:
        ensure_account_credentials(latest_reg)
        _refresh_relay_portal_nodes(latest_reg)

    if portal_only:
        reg = _mutate_registry_locked(_prep_reg)
        print("[⚡ 纯边缘热部署 · 零重启] 已跳过全部小鸡 SSH 与进程重启，仅热更新 Cloudflare sub-portal Worker...")
        return bool(sync_to_portal(reg, save_first=False))

    reg = load_registry()
    vms = reg.get("vms") or {}
    if not vms:
        reg = _mutate_registry_locked(_prep_reg)
        print("[Warning] 注册表中无已纳管实例，仅热更新 Cloudflare 门户...")
        return bool(sync_to_portal(reg, save_first=False))

    # 优先同步海外落地/非直连主力机，最后同步日本入口机
    ordered_vm_ids = sorted(
        vms.keys(),
        key=lambda vid: (1 if ("日本" in str(vms[vid].get("label", "")) or str(vms[vid].get("region", "")).upper() == "JP") else 0, vid),
    )

    active_egress_ips, failed_proxy_ports, env_failed_proxy_ports, has_v4 = _detect_egress_detailed()
    has_v6 = any(
        ipaddress.ip_address(ip).version == 6
        for ip in active_egress_ips
        if _can_parse_ip(ip)
    )
    if (not hot_only) and (not allow_self_restart):
        if not active_egress_ips:
            guard_against_self_disconnect("", label="全部节点", active_egress_ip="", allow_self_restart=False)
        if env_failed_proxy_ports:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 环境变量配置的本地代理端口 ({', '.join(env_failed_proxy_ports)}) 无法探活，"
                "为防误操作当前 AGY 代理节点已中止同步！（如仅需热更新门户或上报器可改用 --portal-only / --hot-only）"
            )
        if failed_proxy_ports:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 检测到本机开放代理端口 ({', '.join(failed_proxy_ports)}) 但探活失败，"
                "为防多代理并存场景误操作当前代理节点已中止同步！（如仅需热更新门户或上报器可改用 --portal-only / --hot-only）"
            )

    chain_entry_ips = set()
    if active_egress_ips:
        print(f"[🛡️ 防断联前置检测] 当前本机/AGY 活跃代理出口 IP: {', '.join(active_egress_ips)}" + (" [模式: --hot-only 零重启热更新]" if hot_only else ""))
        chain_entries_map = {}
        for cip in active_egress_ips:
            for eip, etitle in _find_chain_entry_ips_for_exit(reg, cip):
                chain_entries_map[eip] = etitle
        if chain_entries_map:
            chain_entry_ips = set(chain_entries_map.keys())
            desc = ", ".join(f"{t} ({ip})" for ip, t in chain_entries_map.items())
            if skip_chain_entries:
                print(f"[🛡️ 链式首跳保护] 已启用 --skip-chain-entries，将同时跳过潜在链式入口: {desc}")
            elif (allow_chain_entries or allow_self_restart) and not hot_only:
                print(f"[⚠️ 链式首跳放行] 已确认直连出口（--allow-chain-entries），将正常同步潜在链式入口: {desc}")

        filtered_vm_ids = []
        for vid in ordered_vm_ids:
            vinfo = vms[vid]
            v_ip_raw = str(vinfo.get("host") or "").strip()
            try:
                v_ip = _normalize_ip(v_ip_raw) if v_ip_raw else ""
            except ValueError:
                v_ip = v_ip_raw
            v_lbl = vinfo.get("label") or vid[:8]
            if v_ip and (not hot_only) and (not allow_self_restart):
                try:
                    ip_ver = ipaddress.ip_address(v_ip).version
                    if ip_ver == 4 and not has_v4:
                        raise RuntimeError(
                            f"[防 AGY 自断联硬熔断] 缺失纯 IPv4 出口探测，无法排除 IPv4 目标节点 {v_lbl} ({v_ip}) 为当前双栈出口！"
                        )
                    if ip_ver == 6 and not has_v6:
                        raise RuntimeError(
                            f"[防 AGY 自断联硬熔断] 缺失 IPv6 出口探测，无法排除 IPv6 目标节点 {v_lbl} ({v_ip}) 为当前双栈出口！"
                        )
                except ValueError:
                    pass
            if v_ip and v_ip in active_egress_ips and not allow_self_restart:
                if skip_active:
                    print(f"[⚠️ 防断联跳过] 已跳过当前 AGY 活跃出口节点 {v_lbl} ({v_ip})；待代理切走后再单独同步。")
                    continue
                if not hot_only:
                    guard_against_self_disconnect(v_ip, label=v_lbl, active_egress_ip=v_ip, allow_self_restart=False)
            if v_ip and v_ip in chain_entry_ips and not allow_self_restart:
                if skip_chain_entries:
                    print(f"[⚠️ 链式首跳跳过] 已跳过潜在链式前置入口节点 {v_lbl} ({v_ip})。")
                    continue
                if (not hot_only) and (not allow_chain_entries):
                    raise RuntimeError(
                        f"[防 AGY 自断联硬熔断 · 链式首跳保护] 目标节点 {v_lbl} ({v_ip}) 是当前出口 ({', '.join(active_egress_ips)}) 的潜在链式前置入口！\n"
                        "为防当前走跨洲中转时重启首跳触发断联，默认拒绝执行。\n"
                        "💡 仅更新门户请用 `--portal-only`；仅热更新上报脚本/密钥（零重启）请用 `--hot-only`；"
                        "确需改服务端配置请追加 `--skip-chain-entries`，或确认当前走直连出口后追加 `--allow-chain-entries`。"
                    )
            filtered_vm_ids.append(vid)
        ordered_vm_ids = filtered_vm_ids

    # 通过前置熔断后再原子落盘注册表，杜绝熔断中止时污染本地状态或覆盖并发写入
    reg = _mutate_registry_locked(_prep_reg)
    vms = reg.get("vms") or {}

    print("=" * 68)
    if ordered_vm_ids:
        mode_tag = " [⚡ --hot-only 零重启外围热部署]" if hot_only else " [⚡ 差量比对 · 优先热部署零重启]"
        print(f" 👥 一键同步账号与流量上报至 {len(ordered_vm_ids)} 台小鸡{mode_tag}")
    else:
        print(" 👥 所有目标小鸡均已被防断联策略跳过，本次仅热更新 Cloudflare 门户")
    print("=" * 68)

    failed_nodes = []
    cert_updates: dict[str, tuple[str, str]] = {}
    cake_removals: set[str] = set()
    for vid in ordered_vm_ids:
        vinfo = vms[vid]
        init_val = str(vinfo.get("init_system") or vinfo.get("init_sys") or "").lower()
        is_systemd = (
            init_val == "systemd"
            or str(vinfo.get("provider") or "").lower() == "generic-systemd"
        )
        label = vinfo.get("label") or vid[:8]
        host_ip = vinfo.get("host")
        ssh_port = int(vinfo.get("ssh_port") or 22)
        ssh_user = str(vinfo.get("ssh_user") or "root").strip() or "root"
        ssh_key_path = vinfo.get("ssh_key") or None
        hy2_listen_ports_raw = vinfo.get("hy2_listen_ports")
        is_legacy_multi_listen = isinstance(hy2_listen_ports_raw, list) and len(hy2_listen_ports_raw) > 1
        hy2_pwd = vinfo.get("hy2_pwd")
        hy2_sni = str(vinfo.get("hy2_sni") or DEFAULT_HY2_SNI).strip() or DEFAULT_HY2_SNI
        vless_uuid = vinfo.get("vless_uuid") or ""
        fallback_rate = int(vinfo["hy2_rate_limit"]) if vinfo.get("hy2_rate_limit") is not None else 100
        srv_mbps = int(vinfo["up_mbps"]) if vinfo.get("up_mbps") is not None else fallback_rate
        srv_down_mbps = int(vinfo["down_mbps"]) if vinfo.get("down_mbps") is not None else srv_mbps
        cake_mbps = int(vinfo.get("tc_cake_mbps") or 0)
        ram_mb = int(vinfo.get("ram_mb") or 128)
        container_port = int(vinfo.get("container_port") or DEFAULT_CONTAINER_PORT)
        hy2_listen_port = int(vinfo.get("hy2_listen_port") or DEFAULT_HY2_PORT)
        anytls_container_port = int(vinfo.get("anytls_container_port") or DEFAULT_ANYTLS_CONTAINER_PORT)
        need_vless = bool(vless_uuid)
        need_anytls = bool(
            vinfo.get("anytls_port")
            or any(n.get("vm_id") == vid and n.get("type") == "anytls" for n in (reg.get("nodes") or []))
        )
        sni = vinfo.get("vless_sni") or DEFAULT_SNI
        short_id = vinfo.get("vless_sid") or ""
        has_relay = bool(_iter_relay_exits_for_vm(reg, vid))

        print(f"\n[*] 同步实例: {label} ({vid[:8]} | {host_ip}:{ssh_port} | {'systemd' if is_systemd else 'OpenRC'})")
        if is_legacy_multi_listen and not hot_only:
            print(
                f"  -> [!] 检测到 1:1 多端口直监旧版 SSH 节点 ({len(hy2_listen_ports_raw)} 个监听端口)，"
                "为防止被单端口配置覆盖断网，已跳过 config.json 重写；如需仅升级上报器请加 --hot-only，或重跑 deploy-ssh。"
            )
            continue
        try:
            ssh = connect_ssh(host_ip, ssh_port, username=ssh_user, ssh_key_path=ssh_key_path)
            hop_unit_changed = False
            bin_changed = False
            unit_or_env_changed = False
            cert_regenerated = False
            prev_sb_pid = ""
            did_restart = False
            try:
                prev_sb_pid = _read_remote_singbox_pid(ssh)
                is_external_provider = str(vinfo.get("provider") or "narwhal").lower() != "narwhal"
                if is_systemd:
                    sd_info = _install_systemd_singbox_and_reporter(
                        ssh,
                        vm_id=vid,
                        node_label=label,
                        ram_mb=ram_mb,
                        use_15min=has_relay,
                        hy2_listen_port=hy2_listen_port,
                        hy2_ports=vinfo.get("hy2_ports"),
                        report_nic=True,
                        hy2_sni=hy2_sni,
                        hot_only=hot_only,
                        skip_binary_upgrade=skip_binary_upgrade,
                    )
                    hop_unit_changed = bool(sd_info.get("hop_changed"))
                    bin_changed = bool(sd_info.get("bin_changed"))
                    unit_or_env_changed = bool(sd_info.get("sb_unit_changed"))
                    cert_regenerated = bool(sd_info.get("cert_regenerated"))
                    if cert_regenerated and sd_info.get("cert_sha256") and sd_info.get("spki_sha256"):
                        new_csha = sd_info["cert_sha256"]
                        new_spki = sd_info["spki_sha256"]
                        cert_updates[vid] = (new_csha, new_spki)
                else:
                    if not hot_only:
                        harden_ssh_access(ssh)
                    orc_info = _install_singbox_lite_and_reporter(
                        ssh,
                        vm_id=vid,
                        node_label=label,
                        ram_mb=ram_mb,
                        use_15min=has_relay,
                        report_nic=True,
                        hy2_sni=hy2_sni,
                        hot_only=hot_only,
                        skip_binary_upgrade=skip_binary_upgrade,
                    ) or {}
                    bin_changed = bool(orc_info.get("bin_changed"))
                    unit_or_env_changed = bool(orc_info.get("init_changed") or orc_info.get("env_changed"))
                    cert_regenerated = bool(orc_info.get("cert_regenerated"))
                    if cert_regenerated and orc_info.get("cert_sha256") and orc_info.get("spki_sha256"):
                        cert_updates[vid] = (orc_info["cert_sha256"], orc_info["spki_sha256"])
                if not hot_only:
                    if cake_mbps > 0:
                        if is_systemd:
                            print(f"  -> [Info] 跳过 OpenRC 版 tc CAKE（systemd 节点 {label} 如需队列整形请配置独立 systemd unit）")
                        else:
                            if not _configure_tc_cake_fair_queue(ssh, cake_mbps):
                                cake_removals.add(vid)
                    elif not is_systemd:
                        _remove_tc_cake_fair_queue(ssh)
                warp_ep, remote_warp_uuid = _read_remote_warp_config(ssh)
                warp_user_uuid = (vinfo.get("vless_warp_uuid") or remote_warp_uuid) if (need_vless and warp_ep) else ""
                priv_key = _read_remote_reality_privkey(ssh) if need_vless else ""
                if need_vless and not priv_key and not hot_only:
                    raise RuntimeError(f"实例 {label} 缺少远端 REALITY 私钥，请改用 deploy-vpn --enable-vless-exit 重部署")

                hy2_users, vless_users, stat_users, relay_routes = _build_vm_users_lists(
                    reg,
                    vm_id=vid,
                    fallback_hy2_pwd=hy2_pwd,
                    fallback_vless_uuid=vless_uuid,
                    warp_user_uuid=warp_user_uuid,
                )
                config = _build_vm_singbox_config(
                    hy2_users=hy2_users,
                    vless_users=vless_users,
                    stat_users=stat_users,
                    srv_mbps=srv_mbps,
                    srv_down_mbps=srv_down_mbps,
                    hy2_sni=hy2_sni,
                    cert_path="/etc/sing-box/hy2_server.crt",
                    key_path="/etc/sing-box/hy2_server.key",
                    need_vless=need_vless,
                    container_port=container_port,
                    vless_sni=sni,
                    vless_priv_key=priv_key,
                    vless_short_id=short_id,
                    warp_ep=warp_ep,
                    warp_user_uuid=warp_user_uuid,
                    relay_routes=relay_routes,
                    hy2_listen_port=hy2_listen_port,
                    need_anytls=need_anytls,
                    anytls_listen_port=anytls_container_port,
                )
                config_unchanged = _is_remote_singbox_config_unchanged(ssh, config)

                if hot_only:
                    if not config_unchanged or unit_or_env_changed:
                        pending_parts = []
                        if not config_unchanged:
                            pending_parts.append("服务端 config.json 有增量差异")
                        if unit_or_env_changed:
                            pending_parts.append("防 OOM 内存气囊配置与现役进程不一致")
                        print(
                            f"  -> [ℹ️ 待择机生效] 实例 {label} 检测到{'、'.join(pending_parts)}；"
                            "因处于 --hot-only 零重启模式，已保持现役 sing-box 进程与配置不动。"
                        )
                    else:
                        print(f"  -> ⚡ [--hot-only · 零重启] 外围上报器/密钥已热同步，现役 sing-box (PID={prev_sb_pid or 'unknown'}) 零触碰")
                else:
                    restart_reasons = []
                    if force_restart:
                        restart_reasons.append("--force-restart")
                    if not prev_sb_pid:
                        restart_reasons.append("sing-box 未运行")
                    if not config_unchanged:
                        restart_reasons.append("config.json 账号/路由变更")
                    if bin_changed:
                        restart_reasons.append("sing-box 内核升级")
                    if unit_or_env_changed:
                        restart_reasons.append("服务单元/GOMEMLIMIT 变更")
                    if cert_regenerated:
                        restart_reasons.append("TLS 证书更新")
                    did_restart = bool(restart_reasons)

                    if did_restart:
                        sftp = ssh.open_sftp()
                        try:
                            with sftp.open("/etc/sing-box/config.json.new", "w") as f:
                                f.write(json.dumps(config, indent=2) + "\n")
                        finally:
                            sftp.close()

                        rc, chk_out, chk_err = _ssh_exec(
                            ssh,
                            "chmod 600 /etc/sing-box/config.json.new && /usr/local/bin/sing-box check -c /etc/sing-box/config.json.new",
                        )
                        if rc != 0:
                            _ssh_exec(ssh, "rm -f /etc/sing-box/config.json.new")
                            raise RuntimeError(f"实例 {label} sing-box check 失败: {chk_out} {chk_err}")

                    if is_systemd:
                        hop_apply_block = (
                            "if [ -f /etc/systemd/system/hy2-port-hop.service ]; then\n"
                            "  systemctl enable hy2-port-hop.service >/dev/null 2>&1 || true\n"
                            + (
                                "  systemctl reload-or-restart hy2-port-hop.service\n"
                                if hop_unit_changed
                                else (
                                    "  if ! ((nft list table inet hy2_hop 2>/dev/null || nft list table ip hy2_hop 2>/dev/null) | grep -q 'redirect to'); then\n"
                                    "    systemctl reload-or-restart hy2-port-hop.service\n"
                                    "  fi\n"
                                )
                            )
                            + "fi\n"
                        )
                        if did_restart:
                            _sd_restart_inner = 'trap "" HUP; sleep 1; systemctl restart sing-box.service'
                            apply_sh = (
                                "set -e\n"
                                + hop_apply_block
                                + "mv -f /etc/sing-box/config.json.new /etc/sing-box/config.json\n"
                                "chmod 700 /etc/sing-box && find /etc/sing-box -maxdepth 1 -type f -exec chmod 600 {} +\n"
                                f"if command -v setsid >/dev/null 2>&1; then setsid /bin/sh -c '{_sd_restart_inner}' </dev/null >/dev/null 2>&1 & "
                                f"else nohup /bin/sh -c '{_sd_restart_inner}' </dev/null >/dev/null 2>&1 & fi\n"
                            )
                        else:
                            apply_sh = (
                                "set -e\n"
                                + hop_apply_block
                                + "rm -f /etc/sing-box/config.json.new\n"
                                "chmod 700 /etc/sing-box && find /etc/sing-box -maxdepth 1 -type f -exec chmod 600 {} +\n"
                            )
                    else:
                        _orc_restart_inner = (
                            'trap "" HUP; sleep 1; '
                            'rc-service sing-box stop >/dev/null 2>&1 || true; '
                            'if pidof sing-box >/dev/null 2>&1 || pgrep -x sing-box >/dev/null 2>&1; then '
                            '  pkill -f "[s]upervise-daemon sing-box" >/dev/null 2>&1 || true; '
                            '  pkill -x sing-box >/dev/null 2>&1 || true; '
                            '  sleep 1; '
                            'fi; '
                            'if ! pidof sing-box >/dev/null 2>&1 && ! pgrep -x sing-box >/dev/null 2>&1; then '
                            '  rc-service sing-box zap >/dev/null 2>&1 || true; '
                            'fi; '
                            'rc-service sing-box start'
                        )
                        _orc_periph_sh = (
                            "touch /var/log/sing-box.log && chmod 600 /var/log/sing-box.log\n"
                            "rm -f /etc/periodic/daily/trim-singbox-log\n"
                            "chmod 700 /etc/sing-box && find /etc/sing-box -maxdepth 1 -type f -exec chmod 600 {} +\n"
                            "rc-update add sing-box default >/dev/null 2>&1 || true\n"
                        )
                        if did_restart:
                            apply_sh = (
                                "set -e\n"
                                "mv -f /etc/sing-box/config.json.new /etc/sing-box/config.json\n"
                                + _orc_periph_sh
                                + f"if command -v setsid >/dev/null 2>&1; then setsid sh -c '{_orc_restart_inner}' >/dev/null 2>&1 </dev/null & "
                                f"else nohup sh -c '{_orc_restart_inner}' >/dev/null 2>&1 </dev/null & fi\n"
                            )
                        else:
                            apply_sh = (
                                "set -e\n"
                                "rm -f /etc/sing-box/config.json.new\n"
                                + _orc_periph_sh
                            )
                    rc_ap, out_ap, err_ap = _ssh_exec(ssh, apply_sh, timeout=30)
                    if rc_ap != 0:
                        raise RuntimeError(f"实例 {label} 应用变更失败 (rc={rc_ap}): {out_ap} {err_ap}")
                    relay_info = f" & {len(relay_routes)} 个服务端转发出口" if relay_routes else ""
                    if did_restart:
                        print(
                            f"  -> 需重启原因 ({', '.join(restart_reasons)})：已写入 {len(hy2_users)} 个 Hy2 账号"
                            + (f" & {len(vless_users)} 个 VLESS 账号" if need_vless else "")
                            + f"{relay_info}并触发脱离重启"
                        )
                    else:
                        print(
                            f"  -> ⚡ [热部署 · 零重启] 核心 sing-box 配置/内核/证书均无变更 (PID={prev_sb_pid} 持续在线)，仅热更新外围组件，跳过重启！"
                        )
            finally:
                ssh.close()
            if not hot_only:
                _verify_remote_singbox_alive(
                    host_ip,
                    ssh_port,
                    is_systemd=is_systemd,
                    prev_pid=(prev_sb_pid if did_restart else ""),
                    restarted=did_restart,
                )
        except Exception as exc:
            print(f"  -> [ERROR] 实例 {label} ({vid[:8]}) 同步失败（已隔离故障并继续同步其余在线节点）: {exc}", file=sys.stderr)
            failed_nodes.append((label, vid[:8], str(exc)))

    if cert_updates or cake_removals:
        def _apply_post_sync(latest_reg: dict) -> None:
            cur_vms = latest_reg.get("vms") or {}
            for vid_u, (csha, spki) in cert_updates.items():
                if vid_u in cur_vms and isinstance(cur_vms[vid_u], dict):
                    cur_vms[vid_u]["hy2_cert_sha256"] = csha
                    cur_vms[vid_u]["hy2_spki_sha256"] = spki
                for node_item in (latest_reg.get("nodes") or []):
                    if node_item.get("vm_id") == vid_u and node_item.get("type") in ("hysteria2", "anytls"):
                        node_item["cert_sha256"] = csha
                        node_item["spki_sha256"] = spki
                        node_item["insecure"] = False
            for vid_c in cake_removals:
                if vid_c in cur_vms and isinstance(cur_vms[vid_c], dict):
                    cur_vms[vid_c].pop("tc_cake_mbps", None)
            _refresh_relay_portal_nodes(latest_reg)

        reg = _mutate_registry_locked(_apply_post_sync)
    else:
        reg = load_registry()

    print("\n[*] 正在同步最新一人一密凭据与流量看板至 Cloudflare sub-portal Worker...")
    portal_ok = bool(sync_to_portal(reg, save_first=False))
    if failed_nodes:
        print(f"\n⚠️ 以下 {len(failed_nodes)} 台实例同步失败，请稍后排查补发:", file=sys.stderr)
        for lbl, sid, err_m in failed_nodes:
            print(f"  - {lbl} ({sid}): {err_m}", file=sys.stderr)
        return False
    return portal_ok


def _can_parse_ip(addr: str) -> bool:
    try:
        ipaddress.ip_address(str(addr or "").strip())
        return True
    except ValueError:
        return False
