"""Alpine OpenRC provisioning, tc CAKE fair-queue management, and deploy_triad_node."""
import json
import os
import random
import re
import secrets
import shlex
import time
import uuid
import paramiko

from .api_client import add_port_forward, fetch_port_forwards, fetch_vm_info, list_remote_vm_ids
from .constants import (
    DEFAULT_ANYTLS_CONTAINER_PORT,
    DEFAULT_ANYTLS_GROUP,
    DEFAULT_CONTAINER_PORT,
    DEFAULT_HY2_PORT,
    DEFAULT_HY2_SNI,
    DEFAULT_SNI,
    HY2_PORT_BANDS,
    LOGTRIM_SCRIPT,
    OPENRC_SINGBOX_INIT,
    REPORT_TRAFFIC_SCRIPT,
    SINGBOX_LITE_VERSION,
    V2RAY_API_LISTEN,
    derive_node_report_secret,
    get_secret,
    validate_sni_hostname,
)
from .registry import (
    _build_vm_users_lists,
    _iter_relay_exits_for_vm,
    _mutate_registry_locked,
    ensure_account_credentials,
    load_registry,
    resolve_vm_id,
    sync_to_portal,
)
from .relay_chain import _refresh_relay_portal_nodes
from .singbox_config import (
    _build_vm_singbox_config,
    _calc_gomemlimit_and_gogc,
    _ensure_local_singbox_lite_binary,
    _format_anytls_backup_title,
    _format_primary_hy2_title,
    _read_cached_singbox_expected_sha,
    _resolve_client_brutal_limits,
)
from .ssh_guard import (
    _detect_cgroup_and_sockbuf_limits as _sg_detect_cgroup_and_sockbuf_limits,
    _is_remote_singbox_config_unchanged,
    _is_remote_singbox_gomem_applied as _sg_is_remote_singbox_gomem_applied,
    _read_remote_reality_privkey,
    _read_remote_singbox_gomem_env as _sg_read_remote_singbox_gomem_env,
    _read_remote_singbox_pid,
    _read_remote_text_or_none,
    _read_remote_warp_config,
    _sftp_write_atomic,
    _ssh_exec,
    _verify_remote_singbox_alive,
    _write_remote_if_changed as _sg_write_remote_if_changed,
    connect_ssh,
    guard_against_self_disconnect,
    harden_ssh_access,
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


def _ensure_remote_hy2_ecdsa_cert(
    ssh: paramiko.SSHClient,
    hy2_sni: str,
    cert_path: str = "/etc/sing-box/hy2_server.crt",
    key_path: str = "/etc/sing-box/hy2_server.key",
) -> tuple[bool, str, str]:
    """确保远端 Hy2 证书为 ECDSA P-256、包含精确 DNS:{hy2_sni} SAN 边界且剩余有效期 >30 天；返回 (cert_regenerated, cert_sha256, spki_sha256)。"""
    eff_sni = validate_sni_hostname(hy2_sni or DEFAULT_HY2_SNI, "hy2_sni")
    sni_re = re.escape(eff_sni)
    san_pattern = f"(^|[,[:space:]])DNS:{sni_re}($|[,[:space:]])"
    cert_sh = (
        "set -e\n"
        "mkdir -p /etc/sing-box\n"
        "chmod 700 /etc/sing-box\n"
        "CERT_REGEN=0\n"
        f"CERT_TEXT=$(openssl x509 -in {shlex.quote(cert_path)} -noout -text 2>/dev/null || true)\n"
        f"if [ ! -f {shlex.quote(cert_path)} ] || [ ! -f {shlex.quote(key_path)} ] || "
        f"! printf '%s' \"$CERT_TEXT\" | grep -q 'id-ecPublicKey' || "
        f"! printf '%s' \"$CERT_TEXT\" | grep -Eq {shlex.quote(san_pattern)} || "
        f"! openssl x509 -in {shlex.quote(cert_path)} -noout -checkend 2592000 >/dev/null 2>&1; then\n"
        f"    openssl ecparam -name prime256v1 -genkey -noout -out {shlex.quote(key_path + '.new')}\n"
        f"    if ! openssl req -x509 -new -key {shlex.quote(key_path + '.new')} -out {shlex.quote(cert_path + '.new')} "
        f"-subj '/CN={eff_sni}' -addext 'subjectAltName=DNS:{eff_sni},DNS:*.{eff_sni}' -days 3650 2>/dev/null; then\n"
        f"        openssl req -x509 -new -key {shlex.quote(key_path + '.new')} -out {shlex.quote(cert_path + '.new')} "
        f"-subj '/CN={eff_sni}' -days 3650\n"
        "    fi\n"
        f"    chmod 600 {shlex.quote(key_path + '.new')} {shlex.quote(cert_path + '.new')}\n"
        f"    mv -f {shlex.quote(key_path + '.new')} {shlex.quote(key_path)}\n"
        f"    mv -f {shlex.quote(cert_path + '.new')} {shlex.quote(cert_path)}\n"
        "    CERT_REGEN=1\n"
        "fi\n"
        "[ \"$CERT_REGEN\" -eq 1 ] && echo 'CERT_REGENERATED' || true\n"
    )
    rc_cert, out_cert, err_cert = _ssh_exec(ssh, cert_sh)
    if rc_cert != 0:
        raise RuntimeError(f"签发/升级 ECDSA 证书失败: {err_cert}")
    cert_regen = "CERT_REGENERATED" in (out_cert or "")
    _, fp_raw, _ = _ssh_exec(ssh, f"openssl x509 -in {shlex.quote(cert_path)} -noout -fingerprint -sha256")
    cert_sha256 = fp_raw.split("=", 1)[-1].replace(":", "").strip().lower() if "=" in fp_raw else ""
    _, spki_raw, _ = _ssh_exec(
        ssh,
        f"openssl x509 -in {shlex.quote(cert_path)} -pubkey -noout | "
        "openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64",
    )
    spki_sha256 = spki_raw.strip()
    return cert_regen, cert_sha256, spki_sha256


def _install_singbox_lite_and_reporter(
    ssh: paramiko.SSHClient,
    vm_id: str,
    node_label: str,
    ram_mb: int,
    use_15min: bool = False,
    report_nic: bool = True,
    hy2_sni: str = DEFAULT_HY2_SNI,
    hot_only: bool = False,
    skip_binary_upgrade: bool = False,
) -> dict:
    """在远端 Alpine 容器部署瘦身版 sing-box (with_v2ray_api)、OpenRC 服务与零常驻空闲跳过流量上报脚本（支持 hot_only 纯外围热更新）。"""
    bin_changed = False
    init_changed = False
    env_changed = False
    cert_regenerated = False
    new_cert_sha256 = ""
    new_spki_sha256 = ""
    logtrim_body = LOGTRIM_SCRIPT.rstrip() + "\n"
    strict_cg_mb, max_sbuf = _detect_cgroup_and_sockbuf_limits(ssh)
    gomem_mib, gogc_val = _calc_gomemlimit_and_gogc(
        ram_mb, strict_cgroup_mb=strict_cg_mb, max_sock_buf_bytes=max_sbuf
    )
    expected_conf = (
        "# /etc/conf.d/sing-box\n"
        f'export GOGC="{gogc_val}"\n'
        f'export GOMEMLIMIT="{gomem_mib}MiB"\n'
        f'supervise_daemon_args="-e GOGC={gogc_val} -e GOMEMLIMIT={gomem_mib}MiB"\n'
    )
    sock_tag = f", cgroup硬墙={strict_cg_mb}MB/大缓冲={max_sbuf // 1048576}MB 收紧防OOM" if (0 < strict_cg_mb <= 160 and max_sbuf >= 16 * 1024 * 1024) else ""
    if hot_only:
        rc_prep, out_prep, err_prep = _ssh_exec(
            ssh,
            "mkdir -p /usr/local/bin /etc/sing-box /etc/conf.d /var/lib/sing-box /var/lib/sing-box/pending /etc/periodic/hourly && "
            "chmod 700 /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending",
            timeout=20,
        )
        if rc_prep != 0:
            raise RuntimeError(f"Alpine 热更新目录校验失败 (rc={rc_prep}): {out_prep} {err_prep}")
        _write_remote_if_changed(ssh, "/usr/local/bin/report-traffic.sh", REPORT_TRAFFIC_SCRIPT, mode=0o755)
        _write_remote_if_changed(ssh, "/etc/periodic/hourly/trim-singbox-log", logtrim_body, mode=0o755)
        if _write_remote_if_changed(ssh, "/etc/conf.d/sing-box", expected_conf, mode=0o644):
            print(f"  -> [热预写] 已落盘新防 OOM 气囊 /etc/conf.d/sing-box: GOMEMLIMIT={gomem_mib}MiB, GOGC={gogc_val}{sock_tag}（现役进程零重启，下次重启生效）")
        alive_env, live_env_map = _read_remote_singbox_gomem_env(ssh)
        if alive_env and (live_env_map.get("GOMEMLIMIT") != f"{gomem_mib}MiB" or live_env_map.get("GOGC") != str(gogc_val)):
            env_changed = True
            print(
                f"  -> ⚠️ [待重启生效] 现役 sing-box 内存气囊为 "
                f"GOMEMLIMIT={live_env_map.get('GOMEMLIMIT') or 'unset'}/GOGC={live_env_map.get('GOGC') or 'unset'}，"
                f"与磁盘目标 ({gomem_mib}MiB/{gogc_val}) 不一致，请择机重启该节点生效"
            )
    else:
        # 1. 仅在缺少依赖或残留官方大包时才触发 apk update/add，降低 96MB 容器内存峰值与外网依赖
        prep_sh = """
set -e
NEED_APK=0
for b in curl openssl; do
    command -v "$b" >/dev/null 2>&1 || NEED_APK=1
done
[ -f /etc/ssl/certs/ca-certificates.crt ] || NEED_APK=1
for pkg in vim vim-common xxd jq wget sing-box sing-box-openrc; do
    apk info -e --no-network "$pkg" >/dev/null 2>&1 && NEED_APK=1
done
if [ "$NEED_APK" -eq 1 ]; then
    apk update >/dev/null
    apk del vim vim-common xxd jq wget sing-box sing-box-openrc >/dev/null 2>&1 || true
    apk add curl openssl ca-certificates >/dev/null
    rm -rf /var/cache/apk/*
fi
mkdir -p /usr/local/bin /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending /etc/periodic/15min /etc/periodic/hourly /etc/periodic/daily
chmod 700 /etc/sing-box /var/lib/sing-box /var/lib/sing-box/pending
"""
        rc_prep, out_prep, err_prep = _ssh_exec(ssh, prep_sh, timeout=90)
        if rc_prep != 0:
            raise RuntimeError(f"Alpine 基础依赖整理失败 (rc={rc_prep}): {out_prep} {err_prep}")

        # 2. 先比对 169B SHA256SUMS.txt 与远端二进制 SHA-256，仅不一致时才加载/下载二进制并推送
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
            print(f"  -> 远端 /usr/local/bin/sing-box 已是目标校验版本 ({cached_expected_sha[:12]}...)，跳过加载与上传")
        else:
            local_bin, expected_sha = (
                _ensure_local_singbox_lite_binary()
                if remote_arch == "amd64"
                else _ensure_local_singbox_lite_binary(arch=remote_arch)
            )
            if remote_sha != expected_sha:
                print(f"  -> 上传瘦身版 sing-box {SINGBOX_LITE_VERSION} ({os.path.getsize(local_bin)/1048576:.1f} MB) 至 /usr/local/bin/sing-box ...")
                sftp = ssh.open_sftp()
                try:
                    sftp.put(local_bin, "/usr/local/bin/sing-box.new")
                finally:
                    sftp.close()
                verify_sh = (
                    f"set -e; chmod 755 /usr/local/bin/sing-box.new; "
                    f"ACTUAL=$(sha256sum /usr/local/bin/sing-box.new | awk '{{print $1}}'); "
                    f"[ \"$ACTUAL\" = \"{expected_sha}\" ] || {{ rm -f /usr/local/bin/sing-box.new; echo 'SHA256 mismatch'; exit 1; }}; "
                    f"/usr/local/bin/sing-box.new version | grep -q 'with_v2ray_api' || {{ rm -f /usr/local/bin/sing-box.new; echo 'missing with_v2ray_api'; exit 1; }}; "
                    f"mv /usr/local/bin/sing-box.new /usr/local/bin/sing-box; "
                    f"/usr/local/bin/sing-box version | head -n 1"
                )
                rc_v, out_v, err_v = _ssh_exec(ssh, verify_sh, timeout=30)
                if rc_v != 0:
                    raise RuntimeError(f"远端瘦身 sing-box 校验失败: {out_v} {err_v}")
                bin_changed = True
                print(f"  -> 已原子安装校验通过: {out_v}")
            else:
                print(f"  -> 远端 /usr/local/bin/sing-box 已是目标校验版本 ({expected_sha[:12]}...)，跳过上传")

        # 3. 原子写入自维护 OpenRC init 脚本、上报器、日志轮转与无感 GOMEMLIMIT 配置（仅内容差异或进程未生效时触发变更）
        init_changed = _write_remote_if_changed(ssh, "/etc/init.d/sing-box", OPENRC_SINGBOX_INIT, mode=0o755)
        _write_remote_if_changed(ssh, "/usr/local/bin/report-traffic.sh", REPORT_TRAFFIC_SCRIPT, mode=0o755)
        _write_remote_if_changed(ssh, "/etc/periodic/hourly/trim-singbox-log", logtrim_body, mode=0o755)
        conf_disk_changed = _write_remote_if_changed(ssh, "/etc/conf.d/sing-box", expected_conf, mode=0o644)
        env_changed = conf_disk_changed or (not _is_remote_singbox_gomem_applied(ssh, gomem_mib, gogc_val))
        print(f"  -> 已核验防 OOM 软气囊: GOMEMLIMIT={gomem_mib}MiB, GOGC={gogc_val} (容器规格 {ram_mb}MB{sock_tag})")
        if hy2_sni:
            cert_regenerated, new_cert_sha256, new_spki_sha256 = _ensure_remote_hy2_ecdsa_cert(ssh, hy2_sni)
            if cert_regenerated and new_spki_sha256:
                print(f"  -> [Info] 检测到远端重建 Hy2 证书，已提取新指纹回写注册表 (SPKI={new_spki_sha256[:12]}...)")

    # 4. 原子写入 600 权限独立单向上报凭据 (/etc/sing-box/report.env) 与 crond 定时任务
    report_secret = get_secret("PORTAL_REPORT_SECRET")
    if not report_secret:
        raise RuntimeError("缺少 PORTAL_REPORT_SECRET，请检查 .env")
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().strip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()
    short_id = vm_id[:8]
    node_report_secret = derive_node_report_secret(report_secret, short_id)
    env_body = (
        f"REPORT_URL={shlex.quote(f'https://{portal_host}/api/metrics')}\n"
        f"NODE_ID={shlex.quote(short_id)}\n"
        f"NODE_LABEL={shlex.quote(node_label)}\n"
        f"REPORT_SECRET={shlex.quote(node_report_secret)}\n"
        f"REPORT_NIC={'1' if report_nic else '0'}\n"
    )
    cron_expr = "*/15 * * * *" if use_15min else "0,30 * * * *"
    cron_line = f"{cron_expr}\t/usr/local/bin/report-traffic.sh --quiet"
    freq_label = "15 分钟" if use_15min else "30 分钟"
    _write_remote_if_changed(ssh, "/etc/sing-box/report.env", env_body, mode=0o600)

    cur_cron_raw = _read_remote_text_or_none(ssh, "/etc/crontabs/root")
    cur_cron_lines = [ln for ln in (cur_cron_raw or "").replace("\r\n", "\n").splitlines() if ln.strip()]
    kept_cron_lines = [ln for ln in cur_cron_lines if "/usr/local/bin/report-traffic.sh" not in ln]
    if not any("/etc/periodic/hourly" in ln for ln in kept_cron_lines):
        kept_cron_lines.append("0\t*\t*\t*\t*\trun-parts /etc/periodic/hourly")
    kept_cron_lines.append(cron_line)
    desired_cron_text = "\n".join(kept_cron_lines) + "\n"
    cron_changed = _write_remote_if_changed(ssh, "/etc/crontabs/root", desired_cron_text, mode=0o600)

    cron_setup_cmd = (
        ("printf 'root\\n' > /etc/crontabs/cron.update && " if cron_changed else "")
        + "[ -f /etc/init.d/sing-box ] && chmod 755 /etc/init.d/sing-box || true; "
        "chmod 755 /usr/local/bin/report-traffic.sh && "
        "chmod 600 /etc/sing-box/report.env && "
        "rm -f /etc/periodic/hourly/report-traffic /etc/periodic/15min/report-traffic /etc/periodic/daily/trim-singbox-log && "
        "sh -n /usr/local/bin/report-traffic.sh"
    )
    rc_fin, out_fin, err_fin = _ssh_exec(ssh, cron_setup_cmd)
    if rc_fin != 0:
        raise RuntimeError(f"安装上报脚本或权限设置失败: {out_fin} {err_fin}")
    _ensure_alpine_crond(ssh)
    print(f"  -> 已部署 {freq_label} 零常驻流量上报器 (/etc/crontabs/root `{cron_expr}`，空闲自动跳过)")
    return {
        "bin_changed": bin_changed,
        "init_changed": init_changed,
        "env_changed": env_changed,
        "cert_regenerated": cert_regenerated,
        "cert_sha256": new_cert_sha256,
        "spki_sha256": new_spki_sha256,
    }


def _ensure_alpine_crond(ssh: paramiko.SSHClient) -> None:
    """确保 Alpine 容器内 crond 存活且具备开机持久化自启（兼容无 /etc/init.d/crond 或缺 syslog/hostname 依赖的 Podman Alpine）。"""
    cmd = r"""
if ! pidof crond >/dev/null 2>&1; then
    if [ -x /etc/local.d/20-crond.start ]; then
        rc-update add local default >/dev/null 2>&1 || true
        /etc/local.d/20-crond.start
        sleep 1
    elif [ -x /etc/init.d/crond ]; then
        rc-update add crond default >/dev/null 2>&1 || true
        rc-service crond start >/dev/null 2>&1 || true
    fi
fi
if ! pidof crond >/dev/null 2>&1; then
    rc-update del crond default >/dev/null 2>&1 || true
    mkdir -p /etc/local.d
    cat << 'EOF' > /etc/local.d/20-crond.start
#!/bin/sh
if ! pidof crond >/dev/null 2>&1; then
    /usr/sbin/crond -b -L /dev/null
fi
EOF
    chmod 755 /etc/local.d/20-crond.start
    rc-update add local default >/dev/null 2>&1 || true
    /etc/local.d/20-crond.start
    sleep 1
fi
# 即使 crond 已存活，也校验开机持久化挂接（防止手动起过 crond 但重启后丢失）
if [ -x /etc/local.d/20-crond.start ]; then
    rc-update add local default >/dev/null 2>&1 || true
elif [ -x /etc/init.d/crond ]; then
    rc-update add crond default >/dev/null 2>&1 || true
else
    mkdir -p /etc/local.d
    cat << 'EOF' > /etc/local.d/20-crond.start
#!/bin/sh
if ! pidof crond >/dev/null 2>&1; then
    /usr/sbin/crond -b -L /dev/null
fi
EOF
    chmod 755 /etc/local.d/20-crond.start
    rc-update add local default >/dev/null 2>&1 || true
fi
pidof crond >/dev/null 2>&1 && echo "CROND_OK:$(pidof crond)" || echo "CROND_MISSING"
"""
    _, out, _ = _ssh_exec(ssh, cmd, timeout=20)
    if "CROND_OK:" in out:
        print(f"  -> crond 定时上报守护已就绪 ({out.splitlines()[-1].strip()})")
    else:
        print(f"  -> [Warning] 未能确认 crond 进程存活: {out}")


def _configure_singbox_gomemlimit(ssh: paramiko.SSHClient, ram_mb: int) -> int:
    """按容器内存规格、cgroup 硬墙与宿主机最大套接字缓冲差量原子写入防 OOM 软气囊 GOMEMLIMIT 与匹配 GOGC。"""
    strict_cg_mb, max_sbuf = _detect_cgroup_and_sockbuf_limits(ssh)
    gomem_mib, gogc_val = _calc_gomemlimit_and_gogc(
        ram_mb, strict_cgroup_mb=strict_cg_mb, max_sock_buf_bytes=max_sbuf
    )
    conf_content = (
        "# /etc/conf.d/sing-box\n"
        f'export GOGC="{gogc_val}"\n'
        f'export GOMEMLIMIT="{gomem_mib}MiB"\n'
        f'supervise_daemon_args="-e GOGC={gogc_val} -e GOMEMLIMIT={gomem_mib}MiB"\n'
    )
    _write_remote_if_changed(ssh, "/etc/conf.d/sing-box", conf_content, mode=0o644)
    print(f"  -> 已配置防 OOM 软气囊: GOMEMLIMIT={gomem_mib}MiB, GOGC={gogc_val} (容器规格 {ram_mb}MB)")
    return gomem_mib


def _remove_tc_cake_fair_queue(ssh: paramiko.SSHClient, iface: str = None) -> None:
    """卸载旧的 tc CAKE 公平队列脚本并尝试恢复默认 qdisc（带宽升级或取消限速时调用）。"""
    if iface and not re.match(r"^[a-zA-Z0-9_.:-]+$", str(iface)):
        raise ValueError(f"非法网卡名: {iface!r}")
    eff_expr = shlex.quote(iface) if iface else "$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}')"
    _ssh_exec(
        ssh,
        f"rm -f /etc/local.d/10-tc-cake.start; "
        f"if command -v tc >/dev/null 2>&1; then "
        f"_dev={eff_expr}; [ -n \"$_dev\" ] || _dev=eth0; "
        f"tc qdisc show dev \"$_dev\" 2>/dev/null | grep -q 'qdisc cake' && tc qdisc del dev \"$_dev\" root 2>/dev/null || true; "
        f"fi",
        timeout=15,
    )


def _configure_tc_cake_fair_queue(ssh: paramiko.SSHClient, cake_mbps: int, iface: str = None, memlimit: str = "2m") -> bool:
    """为小水管容器在默认出口网卡挂载内核级 CAKE 公平队列并写入 OpenRC local 开机持久化（先验 CAP_NET_ADMIN 防无谓装包）。"""
    if int(cake_mbps or 0) <= 0:
        return False
    mbps = int(cake_mbps)
    if iface is not None and not re.match(r"^[a-zA-Z0-9_.:-]+$", str(iface)):
        raise ValueError(f"非法网卡名: {iface!r}")
    if not re.match(r"^\d+[kKmMgG]?[bB]?$", str(memlimit or "")):
        raise ValueError(f"非法 CAKE memlimit 参数: {memlimit!r}")
    # 先校验 CAP_NET_ADMIN (bit 12 in CapEff) 与默认出口网卡，避免在 Podman 无权限容器无谓安装 iproute2-tc
    cap_rc, cap_out, _ = _ssh_exec(
        ssh,
        "awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null; "
        "ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}'",
        timeout=10,
    )
    cap_lines = [ln.strip() for ln in (cap_out or "").splitlines() if ln.strip()]
    if cap_rc == 0 and cap_lines:
        try:
            cap_eff = int(cap_lines[0], 16)
            if not (cap_eff & (1 << 12)):
                print("  -> [Info] 容器无 CAP_NET_ADMIN 权限，跳过 tc CAKE 配置（不安装多余 iproute2-tc）")
                _ssh_exec(ssh, "rm -f /etc/local.d/10-tc-cake.start")
                return False
        except ValueError:
            pass
    eff_iface = iface or (cap_lines[1] if len(cap_lines) >= 2 and re.match(r"^[a-zA-Z0-9_.:-]+$", cap_lines[1]) else "eth0")

    install_sh = (
        "if ! command -v tc >/dev/null 2>&1; then "
        "apk update >/dev/null && apk add iproute2-tc >/dev/null && rm -rf /var/cache/apk/*; "
        "fi"
    )
    rc_i, out_i, err_i = _ssh_exec(ssh, install_sh, timeout=90)
    if rc_i != 0:
        print(f"  -> [Warning] 安装 iproute2-tc 失败，跳过 CAKE 队列配置: {out_i} {err_i}")
        return False

    boot_script = (
        "#!/bin/sh\n"
        "# Kernel-level CAKE fair-queuing QoS for small-pipe NAT container (0 daemon RAM, sparse-flow priority)\n"
        f"if command -v tc >/dev/null 2>&1 && ip link show dev {eff_iface} >/dev/null 2>&1; then\n"
        f"    tc qdisc replace dev {eff_iface} root cake bandwidth {mbps}mbit dual-dsthost memlimit {memlimit}\n"
        "fi\n"
    )
    _sftp_write_atomic(ssh, "/etc/local.d/10-tc-cake.start", boot_script, mode=0o755)

    apply_sh = (
        "set -e; "
        "(rc-update add local default >/dev/null 2>&1 || true); "
        "/etc/local.d/10-tc-cake.start; "
        f"tc qdisc show dev {eff_iface}"
    )
    rc_a, out_a, err_a = _ssh_exec(ssh, apply_sh, timeout=30)
    if rc_a == 0 and "qdisc cake" in out_a and f"{mbps}Mbit".lower() in out_a.lower():
        first_line = next((ln.strip() for ln in out_a.splitlines() if "qdisc cake" in ln), out_a.splitlines()[0] if out_a else "")
        print(f"  -> 已激活并持久化内核 CAKE 公平队列 (/etc/local.d/10-tc-cake.start, {eff_iface}): {first_line}")
        return True
    _ssh_exec(ssh, "rm -f /etc/local.d/10-tc-cake.start")
    print(f"  -> [Warning] 容器网卡 {eff_iface} 未能激活 {mbps}Mbit CAKE 队列（已清理无效启动脚本）: {out_a} {err_a}")
    return False


def _detect_small_udp_buffer(ssh: paramiko.SSHClient) -> int:
    """读取容器内核 net.core.rmem_max / wmem_max，若存在小缓冲限制 (<512KB) 则返回字节数；Runman 容器不暴露该 sysctl 时返回 0 属正常。"""
    _, out, _ = _ssh_exec(ssh, "cat /proc/sys/net/core/rmem_max /proc/sys/net/core/wmem_max 2>/dev/null || true")
    vals = []
    for line in out.splitlines():
        line = line.strip()
        if line.isdigit():
            vals.append(int(line))
    return min(vals) if vals else 0


def _ensure_hy2_udp_ports(vm_id: str, existing_pfs: list, api_key: str, guest_port: int = DEFAULT_HY2_PORT) -> list:
    target_guest = int(guest_port or DEFAULT_HY2_PORT)
    udp_ports = sorted({int(p["host_port"]) for p in existing_pfs if str(p.get("protocol") or "").lower() == "udp" and p.get("guest_port") == target_guest})
    for pref, lo, hi in HY2_PORT_BANDS:
        if len(udp_ports) >= 10:
            break
        if any(lo <= p <= hi for p in udp_ports):
            continue
        candidates = [pref] + [random.randint(lo, hi) for _ in range(8)]
        for cand in candidates:
            if cand in udp_ports:
                continue
            res = add_port_forward(vm_id, "udp", cand, target_guest, f"hy2-hop-{cand}", api_key)
            if res.get("code") == 0:
                udp_ports.append(cand)
                print(f"  -> 新增 UDP 跳跃端口成功: {cand} -> {target_guest}")
                break
    udp_ports.sort()
    return udp_ports


def deploy_triad_node(vm_id: str, api_key: str = None, password: str = None, sni: str = None, label: str = None,
                      container_port: int = DEFAULT_CONTAINER_PORT, hy2_rate_limit: int = None,
                      srv_up_mbps: int = None, srv_down_mbps_arg: int = None,
                      client_up_limit: int = None, client_down_limit: int = None, include_tcp_direct: bool = False,
                      enable_vless_exit: bool = False, enable_anytls: bool = False, rotate_keys: bool = False,
                      allow_self_restart: bool = False, allow_chain_entries: bool = False,
                      force_restart: bool = False) -> bool:
    """
    一键部署节点并同步至 Cloudflare Worker 门户：
    - 默认仅部署纯 Hysteria 2 (UDP 10 端口跳跃 + 顶层原生 QUIC BBR 0/0)，不申请已被大陆封禁的 NAT TCP；
    - 自动探测容器内存与内核 UDP 缓冲区，按统一公式配置防 OOM 软气囊 GOMEMLIMIT/GOGC 与小缓冲区速率收敛；
    - 仅当指定 --enable-vless-exit（或该实例已在注册表中作为海外链式中转落地机）时，部署无 flow 限制的 vless-in，并自动保留 Zero Trust WARP endpoint 与 warp-user 分流规则；
    - 自动升级非 ECDSA 证书至 ECDSA P-256 (含 SAN)，收紧 /etc/sing-box 为 700 权限；
    - 脱离 SSH 会话异步重启后独立重连核验新 PID 存活，并自动同步依赖该实例的 chain-* 链式节点参数。
    """
    sni = validate_sni_hostname(sni or DEFAULT_SNI, "vless_sni")
    reg = load_registry()
    matched_vid, existing_vm_meta = resolve_vm_id(vm_id, reg=reg)
    ext_provider = str(existing_vm_meta.get("provider") or "narwhal").lower()
    ext_init = str(existing_vm_meta.get("init_system") or "").lower()
    if existing_vm_meta and (ext_provider != "narwhal" or ext_init == "systemd"):
        raise RuntimeError(
            f"实例 {existing_vm_meta.get('label') or matched_vid[:8]} (provider={ext_provider}, init={ext_init or 'systemd'}) "
            "属于外部联管节点，不支持调用独角鲸云 API 执行 OpenRC deploy-vpn；日常同步/热更新请使用: narwhal_cli.py sync-users [--hot-only]"
        )
    api_key = api_key or get_secret("NARWHAL_API_KEY")
    if not api_key:
        raise RuntimeError("缺少 NARWHAL_API_KEY，请在环境变量或 .env 中配置")
    if not existing_vm_meta:
        matched_vid, _ = resolve_vm_id(
            matched_vid,
            reg=reg,
            remote_vms_fetcher=lambda: list_remote_vm_ids(api_key),
        )
    vm_id = matched_vid
    referenced_by_chain = any(
        n.get("vm_id") == vm_id and n.get("detour") and n.get("type", "vless") == "vless"
        for n in reg.get("nodes", [])
    )
    need_vless_exit = bool(enable_vless_exit or include_tcp_direct or referenced_by_chain)
    anytls_container_port = int(existing_vm_meta.get("anytls_container_port") or DEFAULT_ANYTLS_CONTAINER_PORT)
    has_existing_anytls = bool(
        existing_vm_meta.get("anytls_port")
        or any(n.get("vm_id") == vm_id and n.get("type") == "anytls" for n in reg.get("nodes", []))
    )
    need_anytls = bool(enable_anytls or has_existing_anytls)

    print("=" * 65)
    mode_parts = ["Hysteria 2 (10端口跳跃)"]
    if need_anytls:
        mode_parts.append("AnyTLS (TLS1.3+ML-KEM TCP备用)")
    if need_vless_exit:
        mode_parts.append("海外链式落地 VLESS")
    mode_desc = " + ".join(mode_parts) if len(mode_parts) > 1 else "纯 Hysteria 2 (10端口跳跃 · 免TCP)"
    print(f" 🚀 独角鲸云节点自动化部署 [{mode_desc}]: {vm_id}")
    print("=" * 65)

    print("[1/6] 获取 VM 规格与网络配置...")
    vm = fetch_vm_info(vm_id, api_key)
    host_ip = vm.get("machine_entry_host")
    if not host_ip:
        raise RuntimeError("无法获取母机出口 IP (machine_entry_host 为空)")
    node_label = label or existing_vm_meta.get("label") or vm.get("machine_name", "节点")
    guard_against_self_disconnect(
        host_ip,
        label=node_label,
        allow_self_restart=allow_self_restart,
        allow_chain_entries=allow_chain_entries,
    )
    ssh_pass = password or vm.get("credentials", {}).get("password")
    ram_mb = int(vm.get("ram_mb") or 128)
    explicit_rate_limit = int(hy2_rate_limit) if hy2_rate_limit is not None else None
    stored_rate_limit = explicit_rate_limit if explicit_rate_limit is not None else int(existing_vm_meta.get("hy2_rate_limit") or 100)
    raw_bw_mbps = int(vm.get("bandwidth_mbps") or 0)
    prev_bw_mbps = int(existing_vm_meta.get("bandwidth_mbps") or 0)
    bw_mbps = raw_bw_mbps if raw_bw_mbps > 0 else (prev_bw_mbps if prev_bw_mbps > 0 else stored_rate_limit)

    print("[2/6] 检查端口映射规则...")
    pfs = fetch_port_forwards(vm_id, api_key)
    ssh_host_port = None
    vpn_host_port = None
    anytls_host_port = None
    used_tcp_host_ports = set()
    for pf in pfs:
        gport = pf.get("guest_port")
        proto = pf.get("protocol", "").lower()
        hport = pf.get("host_port")
        if proto == "tcp" and hport:
            used_tcp_host_ports.add(int(hport))
        if gport == 22 and proto == "tcp":
            ssh_host_port = hport
        elif gport == container_port and proto == "tcp" and vpn_host_port is None:
            vpn_host_port = hport
        elif gport == anytls_container_port and proto == "tcp" and anytls_host_port is None:
            anytls_host_port = hport

    if not ssh_host_port:
        raise RuntimeError("未找到映射到容器 22 端口的 SSH 端口转发规则！")

    if need_vless_exit and not vpn_host_port:
        for _ in range(8):
            cand = random.randint(45000, 59000)
            if cand in used_tcp_host_ports:
                continue
            res = add_port_forward(vm_id, "tcp", cand, container_port, "vless-exit", api_key)
            if res.get("code") == 0:
                vpn_host_port = cand
                used_tcp_host_ports.add(cand)
                print(f"  -> 自动申请海外链式落地 TCP 端口: {cand} -> {container_port}")
                break
        if not vpn_host_port:
            raise RuntimeError("自动申请链式落地 TCP 443 端口映射失败")

    if need_anytls and not anytls_host_port:
        for _ in range(10):
            cand = random.randint(33000, 58800)
            if cand in used_tcp_host_ports:
                continue
            res = add_port_forward(vm_id, "tcp", cand, anytls_container_port, "anytls-tcp", api_key)
            if res.get("code") == 0:
                anytls_host_port = cand
                used_tcp_host_ports.add(cand)
                print(f"  -> 自动申请 AnyTLS TCP 备用端口: {cand} -> {anytls_container_port}")
                break
        if not anytls_host_port:
            raise RuntimeError(f"自动申请 AnyTLS TCP ({anytls_container_port}) 端口映射失败")

    hy2_listen_port = int(existing_vm_meta.get("hy2_listen_port") or DEFAULT_HY2_PORT)
    hy2_ports = _ensure_hy2_udp_ports(vm_id, pfs, api_key, guest_port=hy2_listen_port)
    if not hy2_ports:
        raise RuntimeError("未能分配 Hysteria 2 UDP 端口映射")
    prev_main_port = existing_vm_meta.get("hy2_main_port")
    if prev_main_port in hy2_ports:
        hy2_main_port = prev_main_port
    elif 43891 in hy2_ports:
        hy2_main_port = 43891
    else:
        hy2_main_port = hy2_ports[1] if len(hy2_ports) > 1 else hy2_ports[0]

    print(f"[3/6] 连接 SSH ({host_ip}:{ssh_host_port}) 并执行公钥、防回退与无感防 OOM 加固...")
    ssh = connect_ssh(host_ip, ssh_host_port, fallback_password=ssh_pass)
    try:
        harden_ssh_access(ssh)

        min_udp_buf = _detect_small_udp_buffer(ssh)
        effective_rate_cap = stored_rate_limit
        if 0 < min_udp_buf < 524288 and effective_rate_cap > 60:
            effective_rate_cap = 60
            print(f"  -> 检测到容器内核小 UDP 缓冲区 ({min_udp_buf // 1024}KB)，自动收敛 Hy2 速率上限至 60 Mbps 防丢包")

        # 仅当平台明确返回物理带宽 (0 < raw_bw_mbps <= 100) 时才自动挂载 tc CAKE，防止 bandwidth_mbps=0 误套 95M 限速
        cake_mbps = max(10, int(raw_bw_mbps * 0.95)) if 0 < raw_bw_mbps <= 100 else 0
        if cake_mbps > 0:
            # 小水管 (<=100Mbps)：内核 CAKE 卡在 95% 物理带宽抢回排队权，服务端护栏设在 70% 以免旧 Brutal 1.25x 撞穿 CAKE
            default_srv_mbps = min(effective_rate_cap, max(10, min(int(cake_mbps * 0.72), int(raw_bw_mbps * 0.70))))
        else:
            default_srv_mbps = min(effective_rate_cap, max(10, int(bw_mbps * 0.95)))
        if explicit_rate_limit is not None:
            # 尊重显式 --hy2-rate-limit（仅应用小 UDP 缓冲护栏），若超出小水管 CAKE 建议安全线则告警而不静默截断
            srv_mbps = max(1, min(effective_rate_cap, explicit_rate_limit))
            srv_down_mbps = srv_mbps
            if cake_mbps > 0 and srv_mbps > int(cake_mbps * 0.72):
                print(
                    f"  -> [Warning] 显式指定 --hy2-rate-limit={explicit_rate_limit}M 高于 {cake_mbps}M CAKE 建议护栏 ({int(cake_mbps * 0.72)}M)，"
                    "旧 Brutal 客户端可能触发 1.25x 撞墙丢包"
                )
        else:
            srv_mbps = min(effective_rate_cap, int(existing_vm_meta["up_mbps"])) if existing_vm_meta.get("up_mbps") is not None else default_srv_mbps
            srv_down_mbps = min(effective_rate_cap, int(existing_vm_meta["down_mbps"])) if existing_vm_meta.get("down_mbps") is not None else srv_mbps
        if srv_up_mbps is not None:
            srv_mbps = max(1, int(srv_up_mbps))
        if srv_down_mbps_arg is not None:
            srv_down_mbps = max(1, int(srv_down_mbps_arg))
        hy2_listen_port = int(existing_vm_meta.get("hy2_listen_port") or DEFAULT_HY2_PORT)
        client_up_mbps, client_down_mbps, brutal_notes = _resolve_client_brutal_limits(
            srv_up_mbps=srv_mbps,
            srv_down_mbps=srv_down_mbps,
            client_up_limit=client_up_limit,
            client_down_limit=client_down_limit,
            existing_client_up=existing_vm_meta.get("client_up_mbps"),
            existing_client_down=existing_vm_meta.get("client_down_mbps"),
        )
        for _bn in brutal_notes:
            print(f"  -> [Info] {_bn}")

        hy2_pwd = existing_vm_meta.get("hy2_pwd") if (not rotate_keys and existing_vm_meta.get("hy2_pwd")) else secrets.token_urlsafe(18)
        hy2_sni = validate_sni_hostname(existing_vm_meta.get("hy2_sni") or DEFAULT_HY2_SNI, "hy2_sni")

        print("[4/6] 部署瘦身版 sing-box (with_v2ray_api)、流量上报脚本与统一 ECDSA P-256 证书...")
        install_info = _install_singbox_lite_and_reporter(
            ssh,
            vm_id=vm_id,
            node_label=node_label,
            ram_mb=ram_mb,
            use_15min=bool(_iter_relay_exits_for_vm(reg, vm_id)),
            hy2_sni=hy2_sni,
        ) or {}
        cake_active = False
        if cake_mbps > 0:
            cake_active = _configure_tc_cake_fair_queue(ssh, cake_mbps)
        elif existing_vm_meta.get("tc_cake_mbps"):
            _remove_tc_cake_fair_queue(ssh)
            print("  -> 已清理不再需要的旧 tc CAKE 公平队列配置")

        user_uuid, priv_key, pub_key, short_id = "", "", "", ""
        if need_vless_exit:
            remote_priv = "" if rotate_keys else _read_remote_reality_privkey(ssh)
            if not rotate_keys and remote_priv and existing_vm_meta.get("vless_uuid") and existing_vm_meta.get("vless_pbk") and existing_vm_meta.get("vless_sid"):
                priv_key = remote_priv
                pub_key = existing_vm_meta["vless_pbk"]
                user_uuid = existing_vm_meta["vless_uuid"]
                short_id = existing_vm_meta["vless_sid"]
                print("  -> 已平滑复用现有 VLESS REALITY 落地密钥对（零断链）")
            else:
                _, kp_out, err = _ssh_exec(ssh, "/usr/local/bin/sing-box generate reality-keypair")
                for line in kp_out.splitlines():
                    if "PrivateKey:" in line:
                        priv_key = line.split("PrivateKey:")[1].strip()
                    elif "PublicKey:" in line:
                        pub_key = line.split("PublicKey:")[1].strip()
                if not priv_key or not pub_key:
                    raise RuntimeError(f"生成 REALITY 密钥失败: {kp_out} {err}")
                user_uuid = str(uuid.uuid4())
                short_id = secrets.token_hex(4)

        cert_path = "/etc/sing-box/hy2_server.crt"
        key_path = "/etc/sing-box/hy2_server.key"
        hy2_cert_sha256 = install_info.get("cert_sha256") or ""
        hy2_spki_sha256 = install_info.get("spki_sha256") or ""
        cert_regenerated = bool(install_info.get("cert_regenerated"))
        if not (hy2_cert_sha256 and hy2_spki_sha256):
            cert_regen_fb, hy2_cert_sha256, hy2_spki_sha256 = _ensure_remote_hy2_ecdsa_cert(
                ssh, hy2_sni, cert_path=cert_path, key_path=key_path
            )
            cert_regenerated = cert_regenerated or cert_regen_fb
        if hy2_cert_sha256 and hy2_spki_sha256:
            print(f"  -> 已提取 Hy2 证书钉扎指纹 (SPKI={hy2_spki_sha256[:12]}... / SHA256={hy2_cert_sha256[:12]}...)")

        print("[5/6] 写入服务端配置 (含纯 IPv4 出站解析策略与 Zero Trust WARP 保护) 并校验重启...")
        warp_ep, remote_warp_uuid = _read_remote_warp_config(ssh)
        old_warp_uuid = existing_vm_meta.get("vless_warp_uuid") or remote_warp_uuid
        warp_user_uuid = ""
        if need_vless_exit and warp_ep:
            warp_user_uuid = (str(uuid.uuid4()) if rotate_keys else (old_warp_uuid or str(uuid.uuid4())))
            print("  -> 检测到 Zero Trust WARP 隧道配置，自动保留 warp-ep 端点与 warp-user 分流规则（零覆写丢失）")

        # 预先同步注册表内本 VM 的默认凭据，以便 ensure_account_credentials 为全部账号派生独立凭据
        reg.setdefault("vms", {}).setdefault(vm_id, {})["hy2_pwd"] = hy2_pwd
        if need_vless_exit and user_uuid:
            reg["vms"][vm_id]["vless_uuid"] = user_uuid
        ensure_account_credentials(reg, rotate_all_vm=(vm_id if rotate_keys else None))
        hy2_users, vless_users, stat_users, relay_routes = _build_vm_users_lists(
            reg,
            vm_id=vm_id,
            fallback_hy2_pwd=hy2_pwd,
            fallback_vless_uuid=(user_uuid if need_vless_exit else ""),
            warp_user_uuid=(warp_user_uuid if (need_vless_exit and warp_ep) else ""),
        )
        config = _build_vm_singbox_config(
            hy2_users=hy2_users,
            vless_users=vless_users,
            stat_users=stat_users,
            srv_mbps=srv_mbps,
            srv_down_mbps=srv_down_mbps,
            hy2_sni=hy2_sni,
            cert_path=cert_path,
            key_path=key_path,
            need_vless=need_vless_exit,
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

        sftp = ssh.open_sftp()
        try:
            with sftp.open("/etc/sing-box/config.json.new", "w") as f:
                f.write(json.dumps(config, indent=2) + "\n")
        finally:
            sftp.close()

        rc, chk_out, chk_err = _ssh_exec(ssh, "chmod 600 /etc/sing-box/config.json.new && /usr/local/bin/sing-box check -c /etc/sing-box/config.json.new")
        if rc != 0:
            _ssh_exec(ssh, "rm -f /etc/sing-box/config.json.new")
            raise RuntimeError(f"服务端 sing-box check 失败: {chk_out} {chk_err}")

        prev_sb_pid = _read_remote_singbox_pid(ssh)
        config_unchanged = _is_remote_singbox_config_unchanged(ssh, config)
        restart_reasons = []
        if force_restart:
            restart_reasons.append("--force-restart")
        if rotate_keys:
            restart_reasons.append("--rotate-keys")
        if not prev_sb_pid:
            restart_reasons.append("sing-box 未运行")
        if not config_unchanged:
            restart_reasons.append("config.json 变更")
        if install_info.get("bin_changed"):
            restart_reasons.append("sing-box 内核升级")
        if install_info.get("init_changed") or install_info.get("env_changed"):
            restart_reasons.append("OpenRC 服务/GOMEMLIMIT 变更")
        if cert_regenerated:
            restart_reasons.append("TLS 证书签发/更新")
        did_restart = bool(restart_reasons)

        _openrc_restart_inner = (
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
        peripheral_sh = (
            "rm -f /etc/sing-box/hy2.crt /etc/sing-box/hy2.key\n"
            "touch /var/log/sing-box.log && chmod 600 /var/log/sing-box.log\n"
            "rm -f /etc/periodic/daily/trim-singbox-log\n"
            "chmod 700 /etc/sing-box && find /etc/sing-box -maxdepth 1 -type f -exec chmod 600 {} +\n"
            "rc-update add sing-box default >/dev/null 2>&1 || true\n"
        )
        if did_restart:
            print(f"  -> 需重启 sing-box 原因: {', '.join(restart_reasons)}")
            restart_sh = (
                "set -e\n"
                "mv -f /etc/sing-box/config.json.new /etc/sing-box/config.json\n"
                + peripheral_sh
                + f"if command -v setsid >/dev/null 2>&1; then setsid sh -c '{_openrc_restart_inner}' >/dev/null 2>&1 </dev/null & "
                f"else nohup sh -c '{_openrc_restart_inner}' >/dev/null 2>&1 </dev/null & fi\n"
            )
        else:
            print(f"  -> ⚡ [热部署 · 零重启] 服务端 sing-box 配置/内核/证书均无变更 (PID={prev_sb_pid} 持续在线)，仅热更新外围组件，跳过重启！")
            restart_sh = (
                "set -e\n"
                "rm -f /etc/sing-box/config.json.new\n"
                + peripheral_sh
            )
        rc_rs, out_rs, err_rs = _ssh_exec(ssh, restart_sh, timeout=30)
        if rc_rs != 0:
            raise RuntimeError(f"应用配置失败 (rc={rc_rs}): {out_rs} {err_rs}")
    finally:
        ssh.close()
    _verify_remote_singbox_alive(
        host_ip,
        ssh_host_port,
        fallback_password=ssh_pass,
        is_systemd=False,
        prev_pid=(prev_sb_pid if did_restart else ""),
        restarted=did_restart,
    )

    print("[6/6] 原子合并本地注册表（保留并发修改并同步关联备用及链式节点）并推送至 Cloudflare 门户...")
    short_id_prefix = vm_id[:8]

    def _apply_deploy_to_reg(latest_reg: dict) -> None:
        cur_vm_meta = (latest_reg.get("vms") or {}).get(vm_id) or existing_vm_meta
        vm_record = dict(cur_vm_meta)
        vm_record.update({
            "label": node_label,
            "region": vm.get("machine_region", ""),
            "host": host_ip,
            "ssh_port": ssh_host_port,
            "ram_mb": ram_mb,
            "bandwidth_mbps": bw_mbps,
            "container_port": container_port,
            "hy2_rate_limit": max(srv_mbps, srv_down_mbps),
            "hy2_main_port": hy2_main_port,
            "hy2_ports": hy2_ports,
            "hy2_pwd": hy2_pwd,
            "hy2_sni": hy2_sni,
            "hy2_cert_sha256": hy2_cert_sha256,
            "hy2_spki_sha256": hy2_spki_sha256,
            "up_mbps": srv_mbps,
            "down_mbps": srv_down_mbps,
            "client_up_mbps": client_up_mbps,
            "client_down_mbps": client_down_mbps,
        })
        if hy2_listen_port != DEFAULT_HY2_PORT:
            vm_record["hy2_listen_port"] = hy2_listen_port
        else:
            vm_record.pop("hy2_listen_port", None)
        if cake_active and cake_mbps > 0:
            vm_record["tc_cake_mbps"] = cake_mbps
        else:
            vm_record.pop("tc_cake_mbps", None)
        if need_vless_exit:
            vm_record.update({
                "vless_port": vpn_host_port,
                "vless_uuid": user_uuid,
                "vless_pbk": pub_key,
                "vless_sid": short_id,
                "vless_sni": sni,
            })
            if warp_user_uuid:
                vm_record["vless_warp_uuid"] = warp_user_uuid
            else:
                vm_record.pop("vless_warp_uuid", None)
        else:
            for _vk in ("vless_port", "vless_uuid", "vless_pbk", "vless_sid", "vless_sni", "vless_warp_uuid"):
                vm_record.pop(_vk, None)
        if need_anytls and anytls_host_port:
            vm_record["anytls_port"] = anytls_host_port
            if anytls_container_port != DEFAULT_ANYTLS_CONTAINER_PORT:
                vm_record["anytls_container_port"] = anytls_container_port
            else:
                vm_record.pop("anytls_container_port", None)
        else:
            vm_record.pop("anytls_port", None)
            vm_record.pop("anytls_container_port", None)

        existing_hy2_node = next(
            (n for n in latest_reg.get("nodes", []) if n.get("id") == f"{short_id_prefix}-hy2"),
            None,
        )
        hy2_hop_interval = str(
            cur_vm_meta.get("hy2_hop_interval")
            or (existing_hy2_node or {}).get("hop_interval")
            or "60s"
        )
        vm_record["hy2_hop_interval"] = hy2_hop_interval
        latest_reg.setdefault("vms", {})[vm_id] = vm_record

        if label:
            new_hy2_title = _format_primary_hy2_title(node_label)
        else:
            new_hy2_title = (existing_hy2_node or {}).get("title") or _format_primary_hy2_title(node_label)
        old_hy2_titles = {
            n.get("title")
            for n in latest_reg.get("nodes", [])
            if n.get("id") == f"{short_id_prefix}-hy2" and n.get("title")
        }
        dup_conflict = next(
            (
                n for n in latest_reg.get("nodes", [])
                if n.get("id") != f"{short_id_prefix}-hy2" and str(n.get("title") or "").strip() == new_hy2_title.strip()
            ),
            None,
        )
        if dup_conflict:
            raise RuntimeError(
                f"节点标题冲突：'{new_hy2_title}' 已被节点 {dup_conflict.get('id')} 占用，请换用唯一 --label 后重试！"
            )

        hy2_node_obj = {
            "id": f"{short_id_prefix}-hy2",
            "vm_id": vm_id,
            "title": new_hy2_title,
            "type": "hysteria2",
            "server": host_ip,
            "port": hy2_main_port,
            "ports": ",".join(str(p) for p in hy2_ports),
            "singbox_ports": [f"{p}:{p}" for p in hy2_ports],
            "hop_interval": hy2_hop_interval,
            "up_mbps": client_up_mbps,
            "down_mbps": client_down_mbps,
            "password": hy2_pwd,
            "sni": hy2_sni,
            "cert_sha256": hy2_cert_sha256,
            "spki_sha256": hy2_spki_sha256,
            "insecure": not bool(hy2_spki_sha256),
        }
        if existing_hy2_node:
            for _keep_k in ("disabled", "disabled_reason", "admin_only", "group"):
                if _keep_k in existing_hy2_node:
                    hy2_node_obj[_keep_k] = existing_hy2_node[_keep_k]

        existing_anytls_node = next(
            (n for n in latest_reg.get("nodes", []) if n.get("id") == f"{short_id_prefix}-anytls"),
            None,
        )
        anytls_node_obj = None
        if need_anytls and anytls_host_port:
            anytls_title = (
                _format_anytls_backup_title(node_label)
                if label
                else ((existing_anytls_node or {}).get("title") or _format_anytls_backup_title(node_label))
            )
            anytls_node_obj = {
                "id": f"{short_id_prefix}-anytls",
                "vm_id": vm_id,
                "title": anytls_title,
                "group": (existing_anytls_node or {}).get("group") or DEFAULT_ANYTLS_GROUP,
                "type": "anytls",
                "server": host_ip,
                "port": anytls_host_port,
                "password": hy2_pwd,
                "sni": hy2_sni,
                "cert_sha256": hy2_cert_sha256,
                "spki_sha256": hy2_spki_sha256,
                "insecure": not bool(hy2_spki_sha256),
            }
            if existing_anytls_node:
                for _keep_k in ("disabled", "disabled_reason", "admin_only"):
                    if _keep_k in existing_anytls_node:
                        anytls_node_obj[_keep_k] = existing_anytls_node[_keep_k]

        updated_nodes = []
        inserted_hy2 = False
        inserted_anytls = False
        for n in latest_reg.get("nodes", []):
            nid = n.get("id")
            if nid == f"{short_id_prefix}-hy2":
                updated_nodes.append(hy2_node_obj)
                inserted_hy2 = True
                continue
            if nid == f"{short_id_prefix}-anytls":
                if anytls_node_obj is not None:
                    updated_nodes.append(anytls_node_obj)
                    inserted_anytls = True
                continue
            if nid == f"{short_id_prefix}-vless":
                continue
            if n.get("vm_id") == vm_id and not n.get("detour") and not n.get("pool") and n.get("type") == "hysteria2":
                n = dict(n)
                n["server"] = host_ip
                n["port"] = hy2_main_port
                n["ports"] = ",".join(str(p) for p in hy2_ports)
                n["singbox_ports"] = [f"{p}:{p}" for p in hy2_ports]
                n["hop_interval"] = hy2_hop_interval
                n["password"] = hy2_pwd
                n["sni"] = hy2_sni
                n["cert_sha256"] = hy2_cert_sha256
                n["spki_sha256"] = hy2_spki_sha256
                n["insecure"] = not bool(hy2_spki_sha256)
                b_up = int(n.get("up_mbps") or 0)
                b_dn = int(n.get("down_mbps") or 0)
                if (b_up > srv_down_mbps) or (b_dn > srv_mbps):
                    print(
                        f"  -> [Warning] 备用节点 {n.get('title')} 客户端 Brutal ({b_up}/{b_dn}M) 超出本机服务端护栏"
                        f" (入站 {srv_down_mbps}M / 出站 {srv_mbps}M)，建议核查调整"
                    )
            elif n.get("vm_id") == vm_id and n.get("detour"):
                if n.get("type") == "hysteria2":
                    n = dict(n)
                    n["server"] = host_ip
                    n["port"] = hy2_main_port
                    n["password"] = hy2_pwd
                    n["sni"] = hy2_sni
                    n["cert_sha256"] = hy2_cert_sha256
                    n["spki_sha256"] = hy2_spki_sha256
                    n["insecure"] = not bool(hy2_spki_sha256)
                elif need_vless_exit:
                    n = dict(n)
                    is_warp_node = (
                        "warp" in str(n.get("id", "")).lower()
                        or "warp" in str(n.get("title", "")).lower()
                        or (old_warp_uuid and n.get("uuid") == old_warp_uuid)
                    )
                    n["server"] = host_ip
                    n["port"] = vpn_host_port
                    n["uuid"] = (warp_user_uuid if (is_warp_node and warp_user_uuid) else user_uuid)
                    n["pbk"] = pub_key
                    n["sid"] = short_id
                    n["sni"] = sni
            if n.get("detour") in old_hy2_titles:
                n = dict(n)
                n["detour"] = new_hy2_title
            updated_nodes.append(n)

        if not inserted_hy2:
            updated_nodes.append(hy2_node_obj)
        if anytls_node_obj is not None and not inserted_anytls:
            updated_nodes.append(anytls_node_obj)

        if include_tcp_direct and need_vless_exit:
            updated_nodes.append({
                "id": f"{short_id_prefix}-vless",
                "vm_id": vm_id,
                "title": f"{node_label} (VLESS Reality)",
                "type": "vless",
                "server": host_ip,
                "port": vpn_host_port,
                "uuid": user_uuid,
                "network": "tcp",
                "tls": True,
                "reality": True,
                "pbk": pub_key,
                "sid": short_id,
                "sni": sni,
            })

        latest_reg["nodes"] = updated_nodes
        # 严格一对一同步步骤 [5/6] 已实际写入远端 sing-box 的凭据（严禁二次调用 rotate_all_vm 生成不匹配的新随机密码），
        # 并同时复制 <vm_id>:<exit_key> 服务端转发凭据，最后再刷新 relay-* 门户节点与并发新增白名单账号！
        latest_accounts = latest_reg.setdefault("accounts", {})
        latest_wl = latest_reg.get("whitelist") or {}
        relay_cred_prefix = f"{vm_id}:"
        for tk_k, acc_v in (reg.get("accounts") or {}).items():
            if tk_k not in latest_wl:
                continue
            dst_acc = latest_accounts.setdefault(
                tk_k,
                {"uid": acc_v.get("uid", ""), "label": latest_wl.get(tk_k, acc_v.get("label", "")), "hy2_pwds": {}, "vless_uuids": {}},
            )
            if acc_v.get("uid") and not dst_acc.get("uid"):
                dst_acc["uid"] = acc_v["uid"]
            src_hy2 = acc_v.get("hy2_pwds") or {}
            dst_hy2 = dst_acc.setdefault("hy2_pwds", {})
            for hk, hv in src_hy2.items():
                if hk == vm_id or str(hk).startswith(relay_cred_prefix):
                    dst_hy2[hk] = hv
            src_vless = acc_v.get("vless_uuids") or {}
            dst_vless = dst_acc.setdefault("vless_uuids", {})
            if vm_id in src_vless:
                dst_vless[vm_id] = src_vless[vm_id]
            elif not need_vless_exit:
                dst_vless.pop(vm_id, None)
        ensure_account_credentials(latest_reg)
        _refresh_relay_portal_nodes(latest_reg, entry_vm_id=vm_id)

    reg = _mutate_registry_locked(_apply_deploy_to_reg)
    ok = bool(sync_to_portal(reg, save_first=False))
    if ok:
        print("🎉 节点部署、链式拓扑自愈校验与门户同步完成！")
    return ok
