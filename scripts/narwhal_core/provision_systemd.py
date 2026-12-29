"""Generic Debian/Ubuntu systemd provisioning (sing-box-lite, nftables port-hop, timers, SSH hardening)."""
import os
import re
import shlex
import paramiko

from .constants import (
    DEFAULT_HY2_PORT,
    DEFAULT_HY2_SNI,
    DEFAULT_SSH_PUBKEY,
    LOGTRIM_SCRIPT,
    REPORT_TRAFFIC_SCRIPT,
    SINGBOX_LITE_VERSION,
    SSH_HARDENING_CONF,
    V2RAY_API_LISTEN,
    derive_node_report_secret,
    get_secret,
    validate_sni_hostname,
)
from .singbox_config import (
    _calc_gomemlimit_and_gogc,
    _ensure_local_singbox_lite_binary,
    _read_cached_singbox_expected_sha,
)
from .ssh_guard import (
    _detect_cgroup_and_sockbuf_limits as _sg_detect_cgroup_and_sockbuf_limits,
    _is_remote_singbox_gomem_applied as _sg_is_remote_singbox_gomem_applied,
    _read_remote_singbox_gomem_env as _sg_read_remote_singbox_gomem_env,
    _read_remote_text_or_none,
    _sftp_write_atomic,
    _ssh_exec,
    _verify_remote_sshd_hardened,
    _write_remote_if_changed as _sg_write_remote_if_changed,
    inject_ssh_pubkey,
)


def _write_remote_if_changed(ssh: paramiko.SSHClient, remote_path: str, content: str, mode: int = 0o644) -> bool:
    return _sg_write_remote_if_changed(
        ssh, remote_path, content, mode=mode, read_fn=_read_remote_text_or_none, write_fn=_sftp_write_atomic
    )


def _detect_cgroup_and_sockbuf_limits(ssh: paramiko.SSHClient) -> tuple[int, int]:
    return _sg_detect_cgroup_and_sockbuf_limits(ssh, exec_fn=_ssh_exec)


def _read_remote_singbox_gomem_env(ssh: paramiko.SSHClient) -> tuple[bool, dict]:
    return _sg_read_remote_singbox_gomem_env(ssh, exec_fn=_ssh_exec)


def _is_remote_singbox_gomem_applied(ssh: paramiko.SSHClient, gomem_mib: int, gogc_val: int) -> bool:
    return _sg_is_remote_singbox_gomem_applied(ssh, gomem_mib, gogc_val, exec_fn=_ssh_exec)


def _install_systemd_singbox_and_reporter(
    ssh: paramiko.SSHClient,
    vm_id: str,
    node_label: str,
    ram_mb: int,
    use_15min: bool = False,
    hy2_listen_port: int = DEFAULT_HY2_PORT,
    hy2_ports: list = None,
    report_nic: bool = True,
    hy2_sni: str = DEFAULT_HY2_SNI,
    hot_only: bool = False,
    skip_binary_upgrade: bool = False,
) -> dict:
    """在远端 Debian/systemd 容器同步瘦身版 sing-box、WAL 上报脚本、原子 nftables 跳跃与重载联动、原生 timer（上报+日志）及 SSH 安全基线（支持 hot_only 纯外围热更新）。"""
    eff_hy2_sni = validate_sni_hostname(hy2_sni or DEFAULT_HY2_SNI, "hy2_sni")
    report_secret = get_secret("PORTAL_REPORT_SECRET")
    if not report_secret:
        raise RuntimeError("缺少 PORTAL_REPORT_SECRET，请检查 .env")
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().strip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()
    strict_cg_mb, max_sbuf = _detect_cgroup_and_sockbuf_limits(ssh)
    gomem_mib, gogc_val = _calc_gomemlimit_and_gogc(
        ram_mb, strict_cgroup_mb=strict_cg_mb, max_sock_buf_bytes=max_sbuf
    )
    on_calendar = "*:00/15:00" if use_15min else "*:00,30:00"
    freq_label = "15 分钟" if use_15min else "30 分钟"
    short_id = vm_id[:8]
    node_report_secret = derive_node_report_secret(report_secret, short_id)
    env_body = (
        f"REPORT_URL={shlex.quote(f'https://{portal_host}/api/metrics')}\n"
        f"NODE_ID={shlex.quote(short_id)}\n"
        f"NODE_LABEL={shlex.quote(node_label)}\n"
        f"REPORT_SECRET={shlex.quote(node_report_secret)}\n"
        f"REPORT_NIC={'1' if report_nic else '0'}\n"
    )
    rep_svc = (
        "[Unit]\n"
        f"Description=sing-box {freq_label} traffic delta reporter\n"
        "After=network-online.target sing-box.service\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/bin/report-traffic.sh --quiet\n"
    )
    rep_timer = (
        "[Unit]\n"
        f"Description=Run sing-box traffic delta reporter ({on_calendar})\n\n"
        "[Timer]\n"
        f"OnCalendar={on_calendar}\n"
        "AccuracySec=5s\n"
        "Persistent=false\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    logtrim_svc = (
        "[Unit]\n"
        "Description=Trim sing-box log file safely (copytruncate with ENOSPC fallback)\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/sbin/sing-box-logtrim.sh\n"
    )
    logtrim_timer = (
        "[Unit]\n"
        "Description=Run sing-box hourly log trim\n\n"
        "[Timer]\n"
        "OnCalendar=hourly\n"
        "AccuracySec=1m\n"
        "Persistent=false\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    if hot_only:
        rc_prep, out_prep, err_prep = _ssh_exec(
            ssh,
            "mkdir -p /usr/local/bin /usr/local/sbin /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending && "
            "chmod 700 /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending",
            timeout=20,
        )
        if rc_prep != 0:
            raise RuntimeError(f"systemd 热更新目录校验失败 (rc={rc_prep}): {out_prep} {err_prep}")
        rep_sh_chg = _write_remote_if_changed(ssh, "/usr/local/bin/report-traffic.sh", REPORT_TRAFFIC_SCRIPT, mode=0o755)
        _write_remote_if_changed(ssh, "/etc/sing-box/report.env", env_body, mode=0o600)
        u_rep_svc = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-traffic.service", rep_svc, mode=0o644)
        u_rep_tmr = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-traffic.timer", rep_timer, mode=0o644)
        lt_sh_chg = _write_remote_if_changed(ssh, "/usr/local/sbin/sing-box-logtrim.sh", LOGTRIM_SCRIPT, mode=0o755)
        u_lt_svc = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-logtrim.service", logtrim_svc, mode=0o644)
        u_lt_tmr = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-logtrim.timer", logtrim_timer, mode=0o644)
        units_changed = u_rep_svc or u_rep_tmr or u_lt_svc or u_lt_tmr
        hot_cmds = ["set -e"]
        if rep_sh_chg:
            hot_cmds.append("sh -n /usr/local/bin/report-traffic.sh")
        if lt_sh_chg:
            hot_cmds.append("sh -n /usr/local/sbin/sing-box-logtrim.sh")
        hot_cmds.append("rm -f /etc/cron.d/sing-box-traffic /etc/cron.daily/sing-box-logtrim /etc/cron.hourly/sing-box-logtrim")
        if units_changed:
            hot_cmds.append("systemctl daemon-reload")
            hot_cmds.append("systemctl enable --now sing-box-traffic.timer sing-box-logtrim.timer")
        else:
            hot_cmds.append(
                "if ! (systemctl is-active --quiet sing-box-traffic.timer && systemctl is-active --quiet sing-box-logtrim.timer "
                "&& systemctl is-enabled --quiet sing-box-traffic.timer && systemctl is-enabled --quiet sing-box-logtrim.timer); then "
                "systemctl enable --now sing-box-traffic.timer sing-box-logtrim.timer; fi"
            )
        rc_h, out_h, err_h = _ssh_exec(ssh, "\n".join(hot_cmds) + "\n", timeout=25)
        if rc_h != 0:
            raise RuntimeError(f"systemd 热更新上报器与 timer 失败 (rc={rc_h}): {out_h} {err_h}")
        alive_env, live_env_map = _read_remote_singbox_gomem_env(ssh)
        env_drift = bool(alive_env and (live_env_map.get("GOMEMLIMIT") != f"{gomem_mib}MiB" or live_env_map.get("GOGC") != str(gogc_val)))
        if env_drift:
            print(
                f"  -> ⚠️ [待重启生效] 现役 sing-box 内存气囊为 "
                f"GOMEMLIMIT={live_env_map.get('GOMEMLIMIT') or 'unset'}/GOGC={live_env_map.get('GOGC') or 'unset'}，"
                f"与目标 ({gomem_mib}MiB/{gogc_val}) 不一致，请择机重启该节点生效"
            )
        print(f"  -> 已热更新 {freq_label} WAL 上报器、按机派生密钥与原生日志 timer（零重启）")
        return {
            "hop_changed": False,
            "cert_regenerated": False,
            "cert_sha256": "",
            "spki_sha256": "",
            "bin_changed": False,
            "sb_unit_changed": env_drift,
        }

    inject_ssh_pubkey(ssh, pubkey_path=DEFAULT_SSH_PUBKEY)
    # 先校验是否具备 CAP_NET_ADMIN（非所有 Debian 容器都允许操作 nftables）
    cap_rc, cap_out, _ = _ssh_exec(ssh, "awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || true", timeout=10)
    has_net_admin = True
    cap_hex = (cap_out or "").strip().splitlines()[0].strip() if (cap_out or "").strip() else ""
    if cap_rc == 0 and cap_hex:
        try:
            has_net_admin = bool(int(cap_hex, 16) & (1 << 12))
        except ValueError:
            has_net_admin = True

    listen_p = int(hy2_listen_port or DEFAULT_HY2_PORT)
    redirect_ports = sorted({int(p) for p in (hy2_ports or []) if int(p) != listen_p})
    want_nft_hop = bool(redirect_ports and has_net_admin)
    if redirect_ports and not has_net_admin:
        print("  -> [Warning] 容器无 CAP_NET_ADMIN 权限，跳过 nftables UDP 跳跃规则挂载（假定由宿主机 NAT 转发）")

    nft_pkg_chk = 'command -v nft >/dev/null 2>&1 || NEED_APT="$NEED_APT nftables"; ' if want_nft_hop else ""
    rc_prep, out_prep, err_prep = _ssh_exec(
        ssh,
        "set -e; "
        "NEED_APT=''; "
        "command -v curl >/dev/null 2>&1 || NEED_APT=\"$NEED_APT curl\"; "
        "command -v openssl >/dev/null 2>&1 || NEED_APT=\"$NEED_APT openssl\"; "
        f"{nft_pkg_chk}"
        "if [ -n \"$NEED_APT\" ]; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $NEED_APT; fi; "
        "mkdir -p /usr/local/bin /usr/local/sbin /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending /etc/systemd/system/nftables.service.d; "
        "chmod 700 /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending; "
        "[ -f /root/.ssh/authorized_keys ] && chmod 600 /root/.ssh/authorized_keys || true",
        timeout=90,
    )
    if rc_prep != 0:
        raise RuntimeError(f"systemd 节点依赖检查与目录初始化失败 (rc={rc_prep}): {out_prep} {err_prep}")

    # 1. 核验并按需推送瘦身版 sing-box 二进制
    bin_changed = False
    _, arch_out, _ = _ssh_exec(ssh, "uname -m 2>/dev/null || echo x86_64", timeout=10)
    _raw_arch = (arch_out or "").strip().lower()
    remote_arch = "arm64" if _raw_arch in ("aarch64", "arm64") else "amd64"
    cached_expected_sha = (
        _read_cached_singbox_expected_sha()
        if remote_arch == "amd64"
        else _read_cached_singbox_expected_sha(arch=remote_arch)
    )
    _, remote_sha_out, _ = _ssh_exec(ssh, "sha256sum /usr/local/bin/sing-box 2>/dev/null | awk '{print $1}' || true")
    remote_sha = remote_sha_out.strip().lower()
    if skip_binary_upgrade and remote_sha:
        print(f"  -> 已按 --skip-binary-upgrade 保持远端现役 sing-box 内核 ({remote_sha[:12]}...)，跳过升级校验")
    elif cached_expected_sha and remote_sha == cached_expected_sha:
        print(f"  -> 远端 /usr/local/bin/sing-box 已是目标校验版本 ({cached_expected_sha[:12]}...)，跳过上传")
    else:
        local_bin, expected_sha = (
            _ensure_local_singbox_lite_binary()
            if remote_arch == "amd64"
            else _ensure_local_singbox_lite_binary(arch=remote_arch)
        )
        if remote_sha != expected_sha:
            print(f"  -> 上传瘦身版 sing-box {SINGBOX_LITE_VERSION} ({os.path.getsize(local_bin)/1048576:.1f} MB) 至 /usr/local/bin/sing-box ...")
            sftp_b = ssh.open_sftp()
            try:
                sftp_b.put(local_bin, "/usr/local/bin/sing-box.new")
            finally:
                sftp_b.close()
            verify_sh = (
                f"set -e; chmod 755 /usr/local/bin/sing-box.new; "
                f"ACTUAL=$(sha256sum /usr/local/bin/sing-box.new | awk '{{print $1}}'); "
                f"[ \"$ACTUAL\" = \"{expected_sha}\" ] || {{ rm -f /usr/local/bin/sing-box.new; echo 'SHA256 mismatch'; exit 1; }}; "
                f"/usr/local/bin/sing-box.new version | grep -q 'with_v2ray_api' || {{ rm -f /usr/local/bin/sing-box.new; echo 'missing with_v2ray_api'; exit 1; }}; "
                f"mv -f /usr/local/bin/sing-box.new /usr/local/bin/sing-box"
            )
            rc_v, out_v, err_v = _ssh_exec(ssh, verify_sh, timeout=30)
            if rc_v != 0:
                raise RuntimeError(f"远端瘦身 sing-box 校验失败: {out_v} {err_v}")
            bin_changed = True
            print(f"  -> 已原子安装校验通过: {SINGBOX_LITE_VERSION}")

    # 2. 原子写入 WAL 上报脚本、report.env、单事务原子 nftables 跳跃脚本 + nftables.service drop-in 联动、systemd service/timer

    hy2_hop_unit = None
    hy2_hop_script = None
    nft_dropin = None
    if want_nft_hop:
        is_contiguous = len(redirect_ports) >= 2 and (redirect_ports[-1] - redirect_ports[0] + 1 == len(redirect_ports))
        if is_contiguous:
            dport_desc = f"{redirect_ports[0]}-{redirect_ports[-1]}"
            dport_nft = dport_desc
        elif len(redirect_ports) == 1:
            dport_desc = str(redirect_ports[0])
            dport_nft = dport_desc
        else:
            dport_desc = ",".join(str(p) for p in redirect_ports)
            dport_nft = "{ " + ", ".join(str(p) for p in redirect_ports) + " }"
        # 单事务原子替换双栈 table inet hy2_hop（若宿主机内核缺 inet nat 模块则平滑回退 table ip hy2_hop），同时挂到 nftables.service drop-in 防止 flush ruleset 冲掉跳跃规则
        hy2_hop_script = (
            "#!/bin/sh\n"
            "set -eu\n"
            "if nft -f - << 'NFTEOF' 2>/dev/null; then\n"
            "table inet hy2_hop\n"
            "flush table inet hy2_hop\n"
            "table inet hy2_hop {\n"
            "    chain prerouting {\n"
            "        type nat hook prerouting priority dstnat; policy accept;\n"
            f"        udp dport {dport_nft} redirect to :{listen_p}\n"
            "    }\n"
            "}\n"
            "NFTEOF\n"
            "    nft delete table ip hy2_hop 2>/dev/null || true\n"
            "else\n"
            "    nft -f - << 'NFTEOF'\n"
            "table ip hy2_hop\n"
            "flush table ip hy2_hop\n"
            "table ip hy2_hop {\n"
            "    chain prerouting {\n"
            "        type nat hook prerouting priority dstnat; policy accept;\n"
            f"        udp dport {dport_nft} redirect to :{listen_p}\n"
            "    }\n"
            "}\n"
            "NFTEOF\n"
            "fi\n"
        )
        hy2_hop_unit = (
            "[Unit]\n"
            f"Description=Hysteria2 UDP Port Hopping ({dport_desc} -> {listen_p})\n"
            "After=network-online.target nftables.service\n"
            "Wants=network-online.target\n"
            "Before=sing-box.service\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            "ExecStart=/usr/local/sbin/apply-hy2-hop.sh\n"
            "ExecReload=/usr/local/sbin/apply-hy2-hop.sh\n"
            "ExecStop=/bin/sh -c 'nft delete table inet hy2_hop 2>/dev/null || true; nft delete table ip hy2_hop 2>/dev/null || true'\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        nft_dropin = (
            "# Auto-reapply Hysteria2 UDP port hopping immediately whenever nftables.service starts or reloads (survives flush ruleset)\n"
            "[Service]\n"
            "ExecStartPost=/usr/local/sbin/apply-hy2-hop.sh\n"
            "ExecReload=/usr/local/sbin/apply-hy2-hop.sh\n"
        )

    sb_after = "network-online.target hy2-port-hop.service" if hy2_hop_unit else "network-online.target"
    sb_wants = "network-online.target hy2-port-hop.service" if hy2_hop_unit else "network-online.target"
    sb_unit = (
        "[Unit]\n"
        "Description=sing-box lite proxy service\n"
        f"After={sb_after}\n"
        f"Wants={sb_wants}\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"Environment=GOGC={gogc_val}\n"
        f"Environment=GOMEMLIMIT={gomem_mib}MiB\n"
        "ExecStartPre=/usr/local/bin/sing-box check -c /etc/sing-box/config.json\n"
        "ExecStart=/usr/local/bin/sing-box run --disable-color -D /var/lib/sing-box -c /etc/sing-box/config.json\n"
        "ExecStop=/bin/sh -c 'if [ -x /usr/local/bin/report-traffic.sh ]; then /usr/local/bin/report-traffic.sh --quiet --collect-only >/dev/null 2>&1 || true; fi'\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "LimitNOFILE=65535\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )

    rep_sh_chg = _write_remote_if_changed(ssh, "/usr/local/bin/report-traffic.sh", REPORT_TRAFFIC_SCRIPT, mode=0o755)
    _write_remote_if_changed(ssh, "/etc/sing-box/report.env", env_body, mode=0o600)
    hop_sh_chg = False
    hop_unit_chg = False
    nft_dropin_chg = False
    if hy2_hop_unit and hy2_hop_script and nft_dropin:
        hop_sh_chg = _write_remote_if_changed(ssh, "/usr/local/sbin/apply-hy2-hop.sh", hy2_hop_script, mode=0o755)
        hop_unit_chg = _write_remote_if_changed(ssh, "/etc/systemd/system/hy2-port-hop.service", hy2_hop_unit, mode=0o644)
        nft_dropin_chg = _write_remote_if_changed(ssh, "/etc/systemd/system/nftables.service.d/10-hy2-hop.conf", nft_dropin, mode=0o644)
    sb_unit_disk_changed = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box.service", sb_unit, mode=0o644)
    sb_unit_changed = sb_unit_disk_changed or (not _is_remote_singbox_gomem_applied(ssh, gomem_mib, gogc_val))
    u_rep_svc = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-traffic.service", rep_svc, mode=0o644)
    u_rep_tmr = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-traffic.timer", rep_timer, mode=0o644)
    lt_sh_chg = _write_remote_if_changed(ssh, "/usr/local/sbin/sing-box-logtrim.sh", LOGTRIM_SCRIPT, mode=0o755)
    u_lt_svc = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-logtrim.service", logtrim_svc, mode=0o644)
    u_lt_tmr = _write_remote_if_changed(ssh, "/etc/systemd/system/sing-box-logtrim.timer", logtrim_timer, mode=0o644)

    hop_changed = hop_sh_chg or hop_unit_chg
    any_unit_changed = sb_unit_changed or hop_unit_chg or nft_dropin_chg or u_rep_svc or u_rep_tmr or u_lt_svc or u_lt_tmr
    ssh_hardening_expected = SSH_HARDENING_CONF.rstrip() + "\n"
    cur_ssh_hardening = _read_remote_text_or_none(ssh, "/etc/ssh/sshd_config.d/00-00-hardening.conf")
    need_ssh_harden_write = (cur_ssh_hardening is None) or (cur_ssh_hardening.replace("\r\n", "\n") != ssh_hardening_expected)

    hop_unit_cleanup_sh = (
        ""
        if hy2_hop_unit
        else (
            "if [ -f /etc/systemd/system/hy2-port-hop.service ] || [ -f /etc/systemd/system/nftables.service.d/10-hy2-hop.conf ]; then\n"
            "    systemctl disable --now hy2-port-hop.service >/dev/null 2>&1 || true\n"
            "    rm -f /etc/systemd/system/hy2-port-hop.service /etc/systemd/system/hy2-port-hop.service.new /etc/systemd/system/nftables.service.d/10-hy2-hop.conf\n"
            "    NEED_DAEMON_RELOAD=1\n"
            "fi\n"
            "rm -f /usr/local/sbin/apply-hy2-hop.sh /usr/local/sbin/apply-hy2-hop.sh.new\n"
            "if command -v nft >/dev/null 2>&1; then nft delete table inet hy2_hop >/dev/null 2>&1 || true; nft delete table ip hy2_hop >/dev/null 2>&1 || true; fi\n"
        )
    )
    ssh_harden_sh = (
        "if [ -s /root/.ssh/authorized_keys ]; then\n"
        "    mkdir -p /etc/ssh/sshd_config.d\n"
        "    cat << 'SSHEOF' > /etc/ssh/sshd_config.d/00-00-hardening.conf.new\n"
        + ssh_hardening_expected
        + "SSHEOF\n"
        "    chmod 644 /etc/ssh/sshd_config.d/00-00-hardening.conf.new\n"
        "    [ -f /etc/ssh/sshd_config.d/00-00-hardening.conf ] && cp -p /etc/ssh/sshd_config.d/00-00-hardening.conf /etc/ssh/sshd_config.d/00-00-hardening.conf.bak || true\n"
        "    mv -f /etc/ssh/sshd_config.d/00-00-hardening.conf.new /etc/ssh/sshd_config.d/00-00-hardening.conf\n"
        "    if /usr/sbin/sshd -t 2>/dev/null; then\n"
        "        rm -f /etc/ssh/sshd_config.d/00-00-hardening.conf.bak\n"
        "        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true\n"
        "    else\n"
        "        if [ -f /etc/ssh/sshd_config.d/00-00-hardening.conf.bak ]; then\n"
        "            mv -f /etc/ssh/sshd_config.d/00-00-hardening.conf.bak /etc/ssh/sshd_config.d/00-00-hardening.conf\n"
        "        else\n"
        "            rm -f /etc/ssh/sshd_config.d/00-00-hardening.conf\n"
        "        fi\n"
        "        echo 'SSH_HARDEN_ROLLBACK' >&2; exit 1\n"
        "    fi\n"
        "fi\n"
        if need_ssh_harden_write
        else ""
    )

    sni_re = re.escape(eff_hy2_sni)
    san_pattern = f"(^|[,[:space:]])DNS:{sni_re}($|[,[:space:]])"
    setup_sh = (
        "set -e\n"
        f"NEED_DAEMON_RELOAD={'1' if any_unit_changed else '0'}\n"
        "rm -f /etc/cron.daily/sing-box-logtrim /etc/cron.hourly/sing-box-logtrim /etc/cron.d/sing-box-traffic\n"
        "rm -f /usr/local/sbin/apply-hy2-hop.sh.new /etc/systemd/system/hy2-port-hop.service.new /etc/systemd/system/sing-box.service.new\n"
        "touch /var/log/sing-box.log && chmod 600 /var/log/sing-box.log\n"
        "CERT_REGEN=0\n"
        "CERT_TEXT=$(openssl x509 -in /etc/sing-box/hy2_server.crt -noout -text 2>/dev/null || true)\n"
        f"if [ ! -f /etc/sing-box/hy2_server.crt ] || [ ! -f /etc/sing-box/hy2_server.key ] || ! printf '%s' \"$CERT_TEXT\" | grep -q 'id-ecPublicKey' || ! printf '%s' \"$CERT_TEXT\" | grep -Eq {shlex.quote(san_pattern)} || ! openssl x509 -in /etc/sing-box/hy2_server.crt -noout -checkend 2592000 >/dev/null 2>&1; then\n"
        "    openssl ecparam -name prime256v1 -genkey -noout -out /etc/sing-box/hy2_server.key.new\n"
        f"    if ! openssl req -x509 -new -key /etc/sing-box/hy2_server.key.new -out /etc/sing-box/hy2_server.crt.new -subj '/CN={eff_hy2_sni}' -addext 'subjectAltName=DNS:{eff_hy2_sni},DNS:*.{eff_hy2_sni}' -days 3650 2>/dev/null; then\n"
        f"        openssl req -x509 -new -key /etc/sing-box/hy2_server.key.new -out /etc/sing-box/hy2_server.crt.new -subj '/CN={eff_hy2_sni}' -days 3650\n"
        "    fi\n"
        "    chmod 600 /etc/sing-box/hy2_server.key.new /etc/sing-box/hy2_server.crt.new\n"
        "    mv -f /etc/sing-box/hy2_server.key.new /etc/sing-box/hy2_server.key\n"
        "    mv -f /etc/sing-box/hy2_server.crt.new /etc/sing-box/hy2_server.crt\n"
        "    CERT_REGEN=1\n"
        "fi\n"
        "[ \"$CERT_REGEN\" -eq 1 ] && echo 'CERT_REGENERATED' || true\n"
        + ("sh -n /usr/local/bin/report-traffic.sh\n" if rep_sh_chg else "")
        + ("sh -n /usr/local/sbin/sing-box-logtrim.sh\n" if lt_sh_chg else "")
        + ("sh -n /usr/local/sbin/apply-hy2-hop.sh\n" if hop_sh_chg else "")
        + hop_unit_cleanup_sh
        + ssh_harden_sh
        + "if [ \"$NEED_DAEMON_RELOAD\" -eq 1 ]; then systemctl daemon-reload; fi\n"
        "systemctl is-enabled --quiet sing-box.service >/dev/null 2>&1 || systemctl enable sing-box.service >/dev/null 2>&1 || true\n"
        "if [ \"$NEED_DAEMON_RELOAD\" -eq 1 ] || ! (systemctl is-active --quiet sing-box-traffic.timer && systemctl is-active --quiet sing-box-logtrim.timer "
        "&& systemctl is-enabled --quiet sing-box-traffic.timer && systemctl is-enabled --quiet sing-box-logtrim.timer); then\n"
        "    systemctl enable --now sing-box-traffic.timer sing-box-logtrim.timer\n"
        "fi\n"
    )
    rc_s, out_s, err_s = _ssh_exec(ssh, setup_sh, timeout=25)
    if rc_s != 0:
        raise RuntimeError(f"systemd 上报器与 timer 配置失败 (rc={rc_s}): {out_s} {err_s}")
    _verify_remote_sshd_hardened(ssh)

    cert_regen = "CERT_REGENERATED" in (out_s or "")
    new_cert_sha256, new_spki_sha256 = "", ""
    if cert_regen:
        _, fp_raw, _ = _ssh_exec(ssh, "openssl x509 -in /etc/sing-box/hy2_server.crt -noout -fingerprint -sha256")
        new_cert_sha256 = fp_raw.split("=", 1)[-1].replace(":", "").strip().lower() if "=" in fp_raw else ""
        _, spki_raw, _ = _ssh_exec(
            ssh,
            "openssl x509 -in /etc/sing-box/hy2_server.crt -pubkey -noout | "
            "openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64",
        )
        new_spki_sha256 = spki_raw.strip()
        print(f"  -> [Info] 检测到远端重建 Hy2 证书，已提取新指纹回写注册表 (SPKI={new_spki_sha256[:12]}...)")

    hop_msg = f" + 原子 hy2-port-hop + nftables drop-in{(' (将热重载)' if hop_changed else '')}" if hy2_hop_unit else ""
    print(f"  -> 已部署 {freq_label} WAL 上报器与原生日志轮转 timer (GOMEMLIMIT={gomem_mib}MiB, GOGC={gogc_val}{hop_msg})")
    return {
        "hop_changed": hop_changed,
        "cert_regenerated": cert_regen,
        "cert_sha256": new_cert_sha256,
        "spki_sha256": new_spki_sha256,
        "bin_changed": bin_changed,
        "sb_unit_changed": sb_unit_changed,
    }
