"""Read-only/write-guarded asset audit, SSH deep health checks, and per-node NIC snapshots."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import re
import urllib.parse

from .api_client import api_call
from .cf_storage import (
    _cf_d1_load_audit_state,
    _cf_d1_reset_token_access,
    _cf_d1_reset_traffic,
    _cf_d1_storage_flags,
    _cf_d1_upsert_nic_snapshot,
    _cf_d1_upsert_portal_doc,
    _cf_kv_put_json,
    _cf_kv_request,
    _list_portal_kv_keys,
    _list_portal_kv_token_keys,
)
from .constants import (
    CST_TZ,
    REGISTRY_PATH,
    _billing_cycle_start_date_cst,
    _current_cst_month,
    _format_traffic_bytes,
    _mask_kv_token_key,
    _mask_secret,
    _subnet_prefix,
    file_lock,
    get_secret,
    is_proxy_client_ua,
    resolve_token_hash_pepper,
)
from .registry import _is_admin_label, _load_registry_unlocked, _save_registry_unlocked, load_registry
from .ssh_guard import _ssh_exec, connect_ssh

NIC_DELTA_REF_DOC_KEY = "site:nic_delta_ref"
_NIC_DELTA_MIN_SB_BYTES = 10 * 1024 * 1024
_NIC_DELTA_MIN_WINDOW_SEC = 10 * 60
_NIC_DELTA_ROLL_WINDOW_SEC = 24 * 3600
_NIC_DELTA_MAX_AGE_SEC = 7 * 86400


def _parse_iso_epoch_sec(iso_s: str) -> float:
    if not iso_s:
        return 0.0
    try:
        return datetime.fromisoformat(str(iso_s).replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _update_nic_delta_ref_entry(prev_entry, month_key: str, net_total: int, sb_total: int, now_iso: str) -> dict:
    """Pure rolling reference updater mirroring JS d1_adapter.updateNicDeltaRefEntry."""
    n_net = max(0, int(net_total or 0))
    n_sb = max(0, int(sb_total or 0))
    now_sec = _parse_iso_epoch_sec(now_iso) or datetime.now(timezone.utc).timestamp()
    base = {
        "month": str(month_key or ""),
        "prev_net": n_net,
        "prev_sb": n_sb,
        "prev_at": now_iso,
        "cur_net": n_net,
        "cur_sb": n_sb,
        "cur_at": now_iso,
    }
    if not isinstance(prev_entry, dict) or str(prev_entry.get("month") or "") != base["month"]:
        return base
    old_cur_net = max(0, int(prev_entry.get("cur_net") or 0))
    old_cur_sb = max(0, int(prev_entry.get("cur_sb") or 0))
    old_prev_net = max(0, int(prev_entry.get("prev_net") or 0))
    old_prev_sb = max(0, int(prev_entry.get("prev_sb") or 0))
    old_prev_sec = _parse_iso_epoch_sec(prev_entry.get("prev_at") or "")
    old_cur_sec = _parse_iso_epoch_sec(prev_entry.get("cur_at") or "")
    if n_net < old_cur_net or n_sb < old_cur_sb or old_prev_sec <= 0 or now_sec < old_cur_sec:
        return base
    if ((now_sec - old_prev_sec >= _NIC_DELTA_ROLL_WINDOW_SEC) or (now_sec - old_prev_sec > _NIC_DELTA_MAX_AGE_SEC)) and (now_sec - old_cur_sec >= 30 * 60):
        return {
            "month": base["month"],
            "prev_net": old_cur_net,
            "prev_sb": old_cur_sb,
            "prev_at": str(prev_entry.get("cur_at") or now_iso),
            "cur_net": n_net,
            "cur_sb": n_sb,
            "cur_at": now_iso,
        }
    return {
        "month": base["month"],
        "prev_net": old_prev_net,
        "prev_sb": old_prev_sb,
        "prev_at": str(prev_entry.get("prev_at") or now_iso),
        "cur_net": n_net,
        "cur_sb": n_sb,
        "cur_at": now_iso,
    }


def _compute_recent_loss_ratio(entry, month_key: str, cur_net: int, cur_sb: int, cur_iso: str = ""):
    """Return (ratio, window_label, delta_net, delta_sb) or None; mirrors JS computeRecentLossRatio."""
    if not isinstance(entry, dict) or str(entry.get("month") or "") != str(month_key or ""):
        return None
    end_net = max(0, int(cur_net or 0))
    end_sb = max(0, int(cur_sb or 0))
    end_sec = _parse_iso_epoch_sec(cur_iso or entry.get("cur_at") or "")
    prev_sec = _parse_iso_epoch_sec(entry.get("prev_at") or "")
    if end_sec <= 0 or prev_sec <= 0:
        return None
    dt = end_sec - prev_sec
    prev_net = max(0, int(entry.get("prev_net") or 0))
    prev_sb = max(0, int(entry.get("prev_sb") or 0))
    if dt >= _NIC_DELTA_MIN_WINDOW_SEC and dt <= _NIC_DELTA_MAX_AGE_SEC and end_net >= prev_net and (end_sb - prev_sb) >= _NIC_DELTA_MIN_SB_BYTES:
        d_net = end_net - prev_net
        d_sb = end_sb - prev_sb
        mins = max(1, int(round(dt / 60.0)))
        if mins < 60:
            win_lbl = f"{mins}m"
        else:
            hrs = mins / 60.0
            win_lbl = f"{int(round(hrs))}h" if hrs >= 10 else f"{hrs:.1f}".rstrip("0").rstrip(".") + "h"
        return (d_net / (2.0 * d_sb), win_lbl, d_net, d_sb)
    return None


def _collect_ssh_nic_snapshot(host_ip: str, ssh_port: int, ram_total_fallback: int = None) -> dict:
    """只读 SSH 采集节点物理网卡 /proc/net/dev、内存/cgroup anon 与 oom_kill、sing-box 进程与 RSS、WAL .batch/.bad 积压、日志体积、CAKE 丢包/内存及 systemd timers/nftables 状态。"""
    ssh = connect_ssh(host_ip, int(ssh_port or 22))
    via_jump = str(getattr(ssh, "_via_jump_label", "") or "")
    try:
        rc, out, err = _ssh_exec(
            ssh,
            "awk 'NR>2 {gsub(/:/, \" \"); if ($1!=\"\" && $1!~/^(lo|wg|tun|tap|docker|veth|br-|virbr|cni|flannel|tailscale)/) {rx+=$2; tx+=$10}} END {printf \"NET %.0f %.0f\\n\", rx+0, tx+0}' /proc/net/dev; "
            "awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END {printf \"MEM %d %d\\n\", t+0, a+0}' /proc/meminfo; "
            "_BT=$(awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true); "
            "_HZ=$(getconf CLK_TCK 2>/dev/null || echo 100); case \"$_HZ\" in ''|*[!0-9]*|0) _HZ=100 ;; esac; "
            "_TK=$(awk -v hz=\"$_HZ\" '{sub(/^.*\\)[[:space:]]*/, \"\"); if ($20 ~ /^[0-9]+$/ && hz > 0) printf \"%.0f\", int(($20 + 0) / hz); exit}' /proc/1/stat 2>/dev/null || true); "
            "if [ -n \"$_BT\" ] && [ -n \"$_TK\" ] && [ \"$_BT\" -gt 0 ] 2>/dev/null; then _BOOT=$(( _BT + _TK )); "
            "else _UP=$(awk '{print int($1); exit}' /proc/uptime 2>/dev/null || echo 0); _NOW=$(date -u +%s 2>/dev/null || echo 0); "
            "if [ \"$_NOW\" -gt \"$_UP\" ] && [ \"$_UP\" -gt 0 ] 2>/dev/null; then _BOOT=$(( _NOW - _UP )); "
            "else _BOOT=$(stat -c %Y /proc/1 2>/dev/null || echo 0); fi; fi; "
            "printf 'BOOT %s\\n' \"${_BOOT:-0}\"; "
            "BATCH_CNT=$(find /var/lib/sing-box/pending -maxdepth 1 -name '*.batch' 2>/dev/null | wc -l | tr -d ' '); "
            "BAD_CNT=$(find /var/lib/sing-box/pending -maxdepth 1 -name '*.bad' 2>/dev/null | wc -l | tr -d ' '); "
            "printf 'WAL %s %s\\n' \"${BATCH_CNT:-0}\" \"${BAD_CNT:-0}\"; "
            "CG_CUR=$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0); "
            "CG_MAX=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max); "
            "OOM_KILL=$(awk '$1==\"oom_kill\"{print $2}' /sys/fs/cgroup/memory.events 2>/dev/null || echo 0); "
            "SOCK_THR=$(awk '$1==\"sock_throttled\"{print $2}' /sys/fs/cgroup/memory.events 2>/dev/null || echo 0); "
            "CG_MAX_EV=$(awk '$1==\"max\"{print $2}' /sys/fs/cgroup/memory.events 2>/dev/null || echo 0); "
            "CG_ANON=$(awk '$1==\"anon\"{print $2}' /sys/fs/cgroup/memory.stat 2>/dev/null || echo 0); "
            "CG_FILE=$(awk '$1==\"file\"{print $2}' /sys/fs/cgroup/memory.stat 2>/dev/null || echo 0); "
            "SUP_PID=$(pgrep -f '[s]upervise-daemon sing-box' 2>/dev/null | head -n 1 || true); "
            "printf 'CG %s %s %s %s\\n' \"${CG_CUR:-0}\" \"${CG_MAX:-max}\" \"${OOM_KILL:-0}\" \"${CG_ANON:-0}\"; "
            "printf 'CGF %s\\n' \"${CG_FILE:-0}\"; "
            "printf 'CGX %s %s %s\\n' \"${SOCK_THR:-0}\" \"${CG_MAX_EV:-0}\" \"${SUP_PID:-0}\"; "
            "PID=$(pidof sing-box 2>/dev/null | awk '{print $1}'); "
            "[ -n \"$PID\" ] || PID=$(pgrep -x sing-box 2>/dev/null | head -n 1 || true); "
            "if [ -n \"$PID\" ]; then "
            "  RSS=$(awk '/^VmRSS:/{print $2}' \"/proc/$PID/status\" 2>/dev/null || echo 0); "
            "  ANON=$(awk '/^RssAnon:/{print $2}' \"/proc/$PID/status\" 2>/dev/null || echo 0); "
            "  printf 'SB 1 %s %s %s\\n' \"$PID\" \"${RSS:-0}\" \"${ANON:-0}\"; "
            "  if [ -r \"/proc/$PID/environ\" ]; then "
            "    L_GOMEM=$(tr '\\0' '\\n' < \"/proc/$PID/environ\" 2>/dev/null | awk -F= '$1==\"GOMEMLIMIT\"{print $2; exit}'); "
            "    L_GOGC=$(tr '\\0' '\\n' < \"/proc/$PID/environ\" 2>/dev/null | awk -F= '$1==\"GOGC\"{print $2; exit}'); "
            "    printf 'SBENV %s %s\\n' \"${L_GOMEM:-unset}\" \"${L_GOGC:-unset}\"; "
            "  fi; "
            "else printf 'SB 0 0 0 0\\n'; fi; "
            "if [ -f /etc/conf.d/sing-box ]; then "
            "  D_GOMEM=$(sed -n 's/.*GOMEMLIMIT=[\"]\\{0,1\\}\\([0-9A-Za-z]*\\).*/\\1/p' /etc/conf.d/sing-box 2>/dev/null | head -n 1); "
            "  D_GOGC=$(sed -n 's/.*GOGC=[\"]\\{0,1\\}\\([0-9]*\\).*/\\1/p' /etc/conf.d/sing-box 2>/dev/null | head -n 1); "
            "  [ -n \"$D_GOMEM\" ] || [ -n \"$D_GOGC\" ] && printf 'CONFENV %s %s\\n' \"${D_GOMEM:-unset}\" \"${D_GOGC:-unset}\"; "
            "elif [ -f /etc/systemd/system/sing-box.service ]; then "
            "  D_GOMEM=$(sed -n 's/^Environment=GOMEMLIMIT=\\([0-9A-Za-z]*\\).*/\\1/p' /etc/systemd/system/sing-box.service 2>/dev/null | head -n 1); "
            "  D_GOGC=$(sed -n 's/^Environment=GOGC=\\([0-9]*\\).*/\\1/p' /etc/systemd/system/sing-box.service 2>/dev/null | head -n 1); "
            "  [ -n \"$D_GOMEM\" ] || [ -n \"$D_GOGC\" ] && printf 'CONFENV %s %s\\n' \"${D_GOMEM:-unset}\" \"${D_GOGC:-unset}\"; "
            "fi; "
            "LOG_B=$(wc -c < /var/log/sing-box.log 2>/dev/null || echo 0); "
            "printf 'LOG %s\\n' \"${LOG_B:-0}\"; "
            "if [ -f /var/log/sing-box.log ]; then "
            "  LOG_ERR=$(grep -iE ' (ERROR|FATAL|PANIC) ' /var/log/sing-box.log 2>/dev/null | grep -vcF 'canceled by remote with error code 0' || true); "
            "  LOG_NOISE=$(grep -iE ' (ERROR|FATAL|PANIC) ' /var/log/sing-box.log 2>/dev/null | grep -vF 'canceled by remote with error code 0' | grep -cE 'REALITY: processed invalid connection|unknown user password: fallback disabled|first record does not look like a TLS handshake|NXDOMAIN|empty result' || true); "
            "  printf 'LOGERR %s\\n' \"${LOG_ERR:-0}\"; "
            "  printf 'LOGNOISE %s\\n' \"${LOG_NOISE:-0}\"; "
            "fi; "
            "if [ -r /proc/net/snmp ]; then "
            "  SNMP0=$(awk '/^Ip:/{if(!hi){for(i=2;i<=NF;i++)ih[$i]=i; hi=1} else {rf=(\"ReasmFails\" in ih)?$ih[\"ReasmFails\"]:0; rr=(\"ReasmReqds\" in ih)?$ih[\"ReasmReqds\"]:0}} "
            "/^Udp:/{if(!hu){for(i=2;i<=NF;i++)uh[$i]=i; hu=1} else {ur=(\"RcvbufErrors\" in uh)?$uh[\"RcvbufErrors\"]:0; us=(\"SndbufErrors\" in uh)?$uh[\"SndbufErrors\"]:0}} "
            "END{printf \"%.0f %.0f %.0f %.0f\", rf+0, rr+0, ur+0, us+0}' /proc/net/snmp 2>/dev/null || true); "
            "  [ -n \"$SNMP0\" ] && printf 'SNMP %s\\n' \"$SNMP0\"; "
            "fi; "
            "Z_PIDS=$(ps -ef 2>/dev/null | awk '($0 ~ /[[:space:]]nc[[:space:]]+-u([[:space:]]|$)/ || $0 ~ /[[:space:]]nc[[:space:]]+-[A-Za-z]*u[A-Za-z]*[[:space:]]+-w[[:space:]]*0/) && $0 !~ /awk/ && $0 !~ /Z_PIDS/ && $0 !~ /sh -c/ {if(c>0)s=s\",\"; s=s$1; c++} END{if(c>0) printf \"%d %s\", c, s}' || true); "
            "[ -n \"$Z_PIDS\" ] && printf 'ZOMBIE %s\\n' \"$Z_PIDS\" || printf 'ZOMBIE 0\\n'; "
            "_SLEPT1=0; "
            "if command -v tc >/dev/null 2>&1 && tc qdisc show 2>/dev/null | grep -q 'qdisc cake'; then "
            "  CAKE_D0=$(tc -s qdisc show 2>/dev/null | awk '/qdisc cake/{in_c=1; next} /qdisc / && !/qdisc cake/{in_c=0} in_c && /Sent /{for(i=1;i<=NF;i++){if($i==\"(dropped\"){x=$(i+1); gsub(/[^0-9]/, \"\", x); d+=x+0}}} END{printf \"%.0f\", d+0}'); "
            "  sleep 1; _SLEPT1=1; "
            "  tc -s qdisc show 2>/dev/null | awk -v d0=\"${CAKE_D0:-0}\" '"
            "function sz_bytes(s,   n, u) { n=s; gsub(/[^0-9.]/, \"\", n); u=tolower(s); gsub(/[0-9.]/, \"\", u); "
            "if(u~/^g/) return (n+0)*1073741824; if(u~/^m/) return (n+0)*1048576; if(u~/^k/) return (n+0)*1024; return n+0 } "
            "/qdisc cake/{in_c=1; next} "
            "/qdisc / && !/qdisc cake/{in_c=0} "
            "in_c && /Sent /{for(i=1;i<=NF;i++){if($i==\"pkt\")p+=$(i-1)+0; if($i==\"(dropped\"){x=$(i+1); gsub(/[^0-9]/, \"\", x); d+=x+0}}} "
            "in_c && /backlog /{for(i=1;i<=NF;i++){if($i~/^[0-9]+p$/){bp=$i; gsub(/[^0-9]/, \"\", bp); b+=bp+0}}} "
            "in_c && /memory used:/{for(i=1;i<=NF;i++){if($i==\"used:\"){mb=sz_bytes($(i+1)); if(mb>m)m=mb}}} "
            "END{dd=d-(d0+0); if(dd<0)dd=0; printf \"CAKE %.0f %.0f %.0f %.0f %.0f\\n\", p+0, d+0, m+0, dd, b+0}'; "
            "fi; "
            "if [ -n \"${SNMP0:-}\" ] && [ -r /proc/net/snmp ]; then "
            "  [ \"$_SLEPT1\" -eq 0 ] && sleep 1; "
            "  SNMP1=$(awk '/^Ip:/{if(!hi){for(i=2;i<=NF;i++)ih[$i]=i; hi=1} else {rf=(\"ReasmFails\" in ih)?$ih[\"ReasmFails\"]:0; rr=(\"ReasmReqds\" in ih)?$ih[\"ReasmReqds\"]:0}} "
            "/^Udp:/{if(!hu){for(i=2;i<=NF;i++)uh[$i]=i; hu=1} else {ur=(\"RcvbufErrors\" in uh)?$uh[\"RcvbufErrors\"]:0; us=(\"SndbufErrors\" in uh)?$uh[\"SndbufErrors\"]:0}} "
            "END{printf \"%.0f %.0f %.0f %.0f\", rf+0, rr+0, ur+0, us+0}' /proc/net/snmp 2>/dev/null || true); "
            "  if [ -n \"$SNMP1\" ]; then "
            "    awk -v s0=\"$SNMP0\" -v s1=\"$SNMP1\" 'BEGIN{split(s0,a,\" \"); split(s1,b,\" \"); "
            "for(i=1;i<=4;i++){d=b[i]-a[i]; if(d<0)d=0; out[i]=d} "
            "printf \"SNMPD %.0f %.0f %.0f %.0f\\n\", out[1], out[2], out[3], out[4]}'; "
            "  fi; "
            "fi; "
            "if command -v nft >/dev/null 2>&1 && (nft list table inet hy2_hop 2>/dev/null || nft list table ip hy2_hop 2>/dev/null) | grep -q 'redirect to'; then echo 'NFT 1'; fi; "
            "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then "
            "  T1=$(systemctl is-active sing-box-traffic.timer 2>/dev/null | head -n 1 || true); [ -n \"$T1\" ] || T1=unknown; "
            "  T2=$(systemctl is-active sing-box-logtrim.timer 2>/dev/null | head -n 1 || true); [ -n \"$T2\" ] || T2=unknown; "
            "  printf 'TMR %s %s\\n' \"$T1\" \"$T2\"; "
            "else "
            "  pidof crond >/dev/null 2>&1 && echo 'CROND 1' || echo 'CROND 0'; "
            "  if [ -d /etc/local.d ] && find /etc/local.d -maxdepth 1 -name '*.start' -perm -111 2>/dev/null | grep -q .; then "
            "    if [ ! -e /etc/runlevels/default/local ]; then echo 'LOCAL unlinked'; "
            "    elif command -v rc-service >/dev/null 2>&1 && rc-service local status 2>/dev/null | grep -q 'started'; then echo 'LOCAL started'; "
            "    else echo 'LOCAL stopped'; fi; "
            "  fi; "
            "fi; "
            "SBV=$(/usr/local/bin/sing-box version 2>/dev/null | awk 'NR==1{print $3}' || true); "
            "[ -n \"$SBV\" ] && printf 'SBVER %s\\n' \"$SBV\"; "
            "if [ -f /etc/sing-box/hy2_server.crt ] && command -v openssl >/dev/null 2>&1; then "
            "  CEND=$(openssl x509 -in /etc/sing-box/hy2_server.crt -noout -enddate 2>/dev/null | sed 's/^notAfter=//' || true); "
            "  [ -n \"$CEND\" ] && printf 'CERT %s\\n' \"$CEND\"; "
            "fi; "
            "ATPORT=$(awk '/\"type\"[[:space:]]*:[[:space:]]*\"anytls\"/{in_a=1} in_a && /\"listen_port\"[[:space:]]*:/{gsub(/[^0-9]/,\"\",$2); print $2; exit} in_a && /\\}/{in_a=0}' /etc/sing-box/config.json 2>/dev/null || true); "
            "if [ -n \"$ATPORT\" ]; then "
            "  ATHEX=$(printf '%04X' \"$ATPORT\"); "
            "  if awk -v p=\":$ATHEX\" 'NR>1 && $4==\"0A\" && $2~p\"$\"{f=1} END{exit !f}' /proc/net/tcp /proc/net/tcp6 2>/dev/null; then "
            "    printf 'ANYTLS %s 1\\n' \"$ATPORT\"; "
            "  else "
            "    printf 'ANYTLS %s 0\\n' \"$ATPORT\"; "
            "  fi; "
            "fi",
            timeout=15,
        )
        if rc != 0:
            raise RuntimeError(f"rc={rc}: {err or out}")
    finally:
        ssh.close()
    rx_b, tx_b = 0, 0
    mem_tot_kb, mem_avail_kb = 0, 0
    boot_ts = 0
    pending_batch_count = 0
    bad_wal_count = 0
    cg_cur_mb, cg_max_mb, cg_anon_mb, cg_file_mb, oom_kill_count = None, None, None, None, 0
    sock_throttled_count, cg_max_events, sup_pid = 0, 0, 0
    sb_alive, sb_pid, sb_rss_mb, sb_anon_mb = False, "", 0.0, 0.0
    log_size_kb = 0.0
    log_real_err_count = None
    log_noise_count = None
    snmp_reasm_fails, snmp_reasm_reqds, snmp_udp_rcv_err, snmp_udp_snd_err = 0, 0, 0, 0
    snmp_d_reasm_fails, snmp_d_reasm_reqds, snmp_d_udp_rcv_err, snmp_d_udp_snd_err = None, None, None, None
    zombie_nc_count, zombie_nc_pids = 0, ""
    cake_sent_pkts, cake_dropped, cake_mem_kb = None, None, None
    cake_drop_delta, cake_backlog_pkts = None, 0
    nft_hop_ok = False
    traffic_timer_state, logtrim_timer_state = None, None
    crond_alive = None
    openrc_local_state = None
    live_gomem, live_gogc = "", ""
    disk_gomem, disk_gogc = "", ""
    sb_version = ""
    cert_days_left = None
    anytls_port = None
    anytls_listening = None
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[0] == "NET":
            rx_b, tx_b = int(float(parts[1])), int(float(parts[2]))
        elif len(parts) >= 3 and parts[0] == "MEM":
            mem_tot_kb, mem_avail_kb = int(parts[1]), int(parts[2])
        elif len(parts) >= 2 and parts[0] == "BOOT" and parts[1].isdigit():
            boot_ts = int(parts[1])
        elif len(parts) >= 3 and parts[0] == "WAL":
            if parts[1].isdigit():
                pending_batch_count = int(parts[1])
            if parts[2].isdigit():
                bad_wal_count = int(parts[2])
        elif len(parts) >= 4 and parts[0] == "CG":
            if parts[1].isdigit() and int(parts[1]) > 0:
                cg_cur_mb = round(int(parts[1]) / (1024 * 1024), 1)
            if parts[2].isdigit() and int(parts[2]) > 0:
                cg_max_mb = round(int(parts[2]) / (1024 * 1024), 1)
            if parts[3].isdigit():
                oom_kill_count = int(parts[3])
            if len(parts) >= 5 and parts[4].isdigit() and int(parts[4]) > 0:
                cg_anon_mb = round(int(parts[4]) / (1024 * 1024), 1)
        elif len(parts) >= 2 and parts[0] == "CGF" and parts[1].isdigit() and int(parts[1]) > 0:
            cg_file_mb = round(int(parts[1]) / (1024 * 1024), 1)
        elif len(parts) >= 4 and parts[0] == "CGX":
            if parts[1].isdigit():
                sock_throttled_count = int(parts[1])
            if parts[2].isdigit():
                cg_max_events = int(parts[2])
            if parts[3].isdigit():
                sup_pid = int(parts[3])
        elif len(parts) >= 5 and parts[0] == "SB":
            sb_alive = parts[1] == "1"
            sb_pid = parts[2] if sb_alive else ""
            sb_rss_mb = round(int(parts[3]) / 1024.0, 1) if parts[3].isdigit() else 0.0
            sb_anon_mb = round(int(parts[4]) / 1024.0, 1) if parts[4].isdigit() else 0.0
        elif len(parts) >= 2 and parts[0] == "LOG" and parts[1].isdigit():
            log_size_kb = round(int(parts[1]) / 1024.0, 1)
        elif len(parts) >= 2 and parts[0] == "LOGERR" and parts[1].isdigit():
            log_real_err_count = int(parts[1])
        elif len(parts) >= 2 and parts[0] == "LOGNOISE" and parts[1].isdigit():
            log_noise_count = int(parts[1])
        elif len(parts) >= 5 and parts[0] == "SNMP":
            try:
                snmp_reasm_fails = max(0, int(float(parts[1])))
                snmp_reasm_reqds = max(0, int(float(parts[2])))
                snmp_udp_rcv_err = max(0, int(float(parts[3])))
                snmp_udp_snd_err = max(0, int(float(parts[4])))
            except ValueError:
                pass
        elif len(parts) >= 5 and parts[0] == "SNMPD":
            try:
                snmp_d_reasm_fails = max(0, int(float(parts[1])))
                snmp_d_reasm_reqds = max(0, int(float(parts[2])))
                snmp_d_udp_rcv_err = max(0, int(float(parts[3])))
                snmp_d_udp_snd_err = max(0, int(float(parts[4])))
            except ValueError:
                pass
        elif len(parts) >= 2 and parts[0] == "ZOMBIE" and parts[1].isdigit():
            zombie_nc_count = int(parts[1])
            zombie_nc_pids = parts[2] if len(parts) >= 3 else ""
        elif len(parts) >= 3 and parts[0] == "CAKE":
            cake_sent_pkts = int(float(parts[1]))
            cake_dropped = int(float(parts[2]))
            if len(parts) >= 4 and parts[3].isdigit() and int(parts[3]) > 0:
                cake_mem_kb = round(int(parts[3]) / 1024.0, 0)
            if len(parts) >= 5:
                try:
                    cake_drop_delta = max(0, int(float(parts[4])))
                except ValueError:
                    pass
            if len(parts) >= 6:
                try:
                    cake_backlog_pkts = max(0, int(float(parts[5])))
                except ValueError:
                    pass
        elif len(parts) >= 2 and parts[0] == "NFT" and parts[1] == "1":
            nft_hop_ok = True
        elif len(parts) >= 3 and parts[0] == "TMR":
            traffic_timer_state = parts[1]
            logtrim_timer_state = parts[2]
        elif len(parts) >= 2 and parts[0] == "CROND":
            crond_alive = parts[1] == "1"
        elif len(parts) >= 2 and parts[0] == "LOCAL":
            openrc_local_state = parts[1]
        elif len(parts) >= 3 and parts[0] == "SBENV":
            live_gomem, live_gogc = parts[1], parts[2]
        elif len(parts) >= 3 and parts[0] == "CONFENV":
            disk_gomem, disk_gogc = parts[1], parts[2]
        elif len(parts) >= 2 and parts[0] == "SBVER":
            sb_version = parts[1]
        elif line.strip().startswith("CERT "):
            cert_raw = line.strip()[5:].strip()
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                try:
                    dt_end = datetime.strptime(cert_raw, fmt).replace(tzinfo=timezone.utc)
                    cert_days_left = int((dt_end - datetime.now(timezone.utc)).total_seconds() // 86400)
                    break
                except ValueError:
                    continue
        elif len(parts) >= 3 and parts[0] == "ANYTLS" and parts[1].isdigit():
            anytls_port = int(parts[1])
            anytls_listening = parts[2] == "1"
    ram_total = int(round(mem_tot_kb / 1024.0)) if mem_tot_kb > 0 else ram_total_fallback
    ram_used = int(round(max(0, mem_tot_kb - mem_avail_kb) / 1024.0)) if mem_tot_kb > 0 and mem_avail_kb >= 0 else None
    if cg_max_mb is not None and cg_max_mb > 0 and (not ram_total or cg_max_mb < ram_total):
        ram_total = int(round(cg_max_mb))
        eff_cg_used = cg_anon_mb if (cg_anon_mb is not None and cg_anon_mb > 0) else cg_cur_mb
        if eff_cg_used is not None:
            ram_used = min(ram_total, int(round(eff_cg_used)))
    return {
        "net_in_bytes": rx_b,
        "net_out_bytes": tx_b,
        "net_total_bytes": rx_b + tx_b,
        "ram_used_mb": ram_used,
        "ram_total_mb": ram_total,
        "boot_ts": boot_ts,
        "bad_wal_count": bad_wal_count,
        "source": "ssh_proc_net_dev",
        "_health": {
            "pending_batch_count": pending_batch_count,
            "bad_wal_count": bad_wal_count,
            "cg_cur_mb": cg_cur_mb,
            "cg_max_mb": cg_max_mb,
            "cg_anon_mb": cg_anon_mb,
            "cg_file_mb": cg_file_mb,
            "oom_kill_count": oom_kill_count,
            "sock_throttled_count": sock_throttled_count,
            "cg_max_events": cg_max_events,
            "sb_respawned": bool(sup_pid > 0 and sb_pid.isdigit() and int(sb_pid) > sup_pid + 5),
            "sb_alive": sb_alive,
            "sb_pid": sb_pid,
            "sb_rss_mb": sb_rss_mb,
            "sb_anon_mb": sb_anon_mb,
            "log_size_kb": log_size_kb,
            "log_real_err_count": log_real_err_count,
            "log_noise_count": log_noise_count,
            "snmp_reasm_fails": snmp_reasm_fails,
            "snmp_reasm_reqds": snmp_reasm_reqds,
            "snmp_udp_rcv_err": snmp_udp_rcv_err,
            "snmp_udp_snd_err": snmp_udp_snd_err,
            "snmp_d_reasm_fails": snmp_d_reasm_fails,
            "snmp_d_reasm_reqds": snmp_d_reasm_reqds,
            "snmp_d_udp_rcv_err": snmp_d_udp_rcv_err,
            "snmp_d_udp_snd_err": snmp_d_udp_snd_err,
            "zombie_nc_count": zombie_nc_count,
            "zombie_nc_pids": zombie_nc_pids,
            "cake_sent_pkts": cake_sent_pkts,
            "cake_dropped": cake_dropped,
            "cake_mem_kb": cake_mem_kb,
            "cake_drop_delta": cake_drop_delta,
            "cake_backlog_pkts": cake_backlog_pkts,
            "nft_hop_ok": nft_hop_ok,
            "traffic_timer_state": traffic_timer_state,
            "logtrim_timer_state": logtrim_timer_state,
            "crond_alive": crond_alive,
            "openrc_local_state": openrc_local_state,
            "live_gomem": live_gomem,
            "live_gogc": live_gogc,
            "disk_gomem": disk_gomem,
            "disk_gogc": disk_gogc,
            "via_jump": via_jump,
            "sb_version": sb_version,
            "cert_days_left": cert_days_left,
            "anytls_port": anytls_port,
            "anytls_listening": anytls_listening,
        },
    }


def _strip_nic_snap_for_kv(snap: dict) -> dict:
    """Drop internal diagnostic fields (keys starting with '_') before persisting node:nic_snapshot."""
    return {k: v for k, v in snap.items() if not str(k).startswith("_")}


def _parse_iso_ts_safe(iso_str: str) -> float:
    if not iso_str or not isinstance(iso_str, str):
        return 0.0
    try:
        from datetime import datetime
        return datetime.fromisoformat(iso_str.strip().replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _resolve_effective_bad_wal(rec: dict = None, snap_obj: dict = None) -> int:
    """与 Worker admin_page.js 同口径合并节点心跳与网卡快照中的 bad_wal_count（取较新时间戳，防旧快照或无 --check-health 抹除告警）。"""
    rec_has = isinstance(rec, dict) and rec.get("bad_wal_count") is not None
    snap_has = isinstance(snap_obj, dict) and snap_obj.get("bad_wal_count") is not None
    rec_val = max(0, int(rec.get("bad_wal_count") or 0)) if rec_has else 0
    snap_val = max(0, int(snap_obj.get("bad_wal_count") or 0)) if snap_has else 0
    if rec_has and not snap_has:
        return rec_val
    if snap_has and not rec_has:
        return snap_val
    if not rec_has and not snap_has:
        return 0
    rec_ts = _parse_iso_ts_safe(str(rec.get("last_heartbeat_at") or rec.get("updated_at") or ""))
    snap_ts = _parse_iso_ts_safe(str(snap_obj.get("captured_at") or ""))
    if rec_ts > 0 and snap_ts > 0:
        return rec_val if rec_ts >= snap_ts else snap_val
    return max(rec_val, snap_val)


def _merge_nic_snapshot(
    prev_snap: dict,
    current_vm_nic_map: dict,
    node_sb_totals: dict,
    month_key: str,
    now_iso: str,
    active_node_ids: set = None,
    node_records: dict = None,
) -> dict:
    """
    合并并规范化 node:nic_snapshot：
    1. 未传 --with-ssh-nic 时自动保留同月已采集的外部节点快照（不再覆盖丢失）；
    2. 对外部节点 (/proc/net/dev 开机累计) 按月维护 external_month_baselines，自动完成跨月基线扣减与容器重启流量结转；
    3. 为每个新鲜采样的节点绑定同刻 singbox_total_bytes 与 captured_at，杜绝后台静态快照与动态月流量时间错位导致损耗比失真。
    """
    prev_snap = prev_snap if isinstance(prev_snap, dict) else {}
    prev_month = str(prev_snap.get("month") or "")
    prev_nodes = prev_snap.get("nodes") if isinstance(prev_snap.get("nodes"), dict) else {}
    raw_baselines = prev_snap.get("external_month_baselines")
    baselines = {
        str(k): dict(v)
        for k, v in (raw_baselines.items() if isinstance(raw_baselines, dict) else [])
        if isinstance(v, dict)
    }

    # 向下兼容旧版快照：将旧快照中未建 baseline 的外部节点 last_raw 同步入 baselines
    _ext_sources = ("ssh_proc_net_dev", "metrics_proc_net_dev")
    for nid, pnode in prev_nodes.items():
        if not isinstance(pnode, dict) or pnode.get("source") not in _ext_sources:
            continue
        if nid not in baselines and prev_month:
            r_in = int(pnode.get("raw_net_in_bytes") if pnode.get("raw_net_in_bytes") is not None else (pnode.get("net_in_bytes") or 0))
            r_out = int(pnode.get("raw_net_out_bytes") if pnode.get("raw_net_out_bytes") is not None else (pnode.get("net_out_bytes") or 0))
            baselines[nid] = {
                "month": prev_month,
                "base_in": 0,
                "base_out": 0,
                "carry_in": 0,
                "carry_out": 0,
                "last_raw_in": r_in,
                "last_raw_out": r_out,
            }

    merged_nodes = {}
    # 1. 同月先保留未在本轮采样的在役节点快照（如不带 --with-ssh-nic 时的外部节点）
    if prev_month == month_key:
        for nid, pnode in prev_nodes.items():
            if not isinstance(pnode, dict):
                continue
            if active_node_ids is not None and nid not in active_node_ids:
                continue
            if nid not in current_vm_nic_map:
                merged_nodes[nid] = dict(pnode)

    # 2. 合入本轮新采集的节点快照
    for nid, snap in (current_vm_nic_map or {}).items():
        if not isinstance(snap, dict):
            continue
        entry = _strip_nic_snap_for_kv(snap)
        prev_pnode = (prev_nodes.get(nid) if isinstance(prev_nodes.get(nid), dict) else None) if prev_month == month_key else None
        if prev_pnode and not entry.get("expires_at"):
            prev_exp = prev_pnode.get("expires_at")
            if prev_exp:
                entry["expires_at"] = str(prev_exp)
        if "bad_wal_count" not in entry:
            preserved_bad_wal = _resolve_effective_bad_wal((node_records or {}).get(nid), prev_pnode)
            if preserved_bad_wal > 0 or (prev_pnode and "bad_wal_count" in prev_pnode):
                entry["bad_wal_count"] = preserved_bad_wal
        sb_tot = int((node_sb_totals or {}).get(nid) or 0)
        entry["singbox_total_bytes"] = sb_tot
        entry["captured_at"] = now_iso

        if entry.get("source") in _ext_sources:
            raw_in = max(0, int(entry.get("net_in_bytes") or 0))
            raw_out = max(0, int(entry.get("net_out_bytes") or 0))
            raw_tot = raw_in + raw_out
            bl = baselines.get(nid)
            had_prior_baseline = bool(bl)
            if bl and str(bl.get("month") or "") == month_key:
                base_in = max(0, int(bl.get("base_in") or 0))
                base_out = max(0, int(bl.get("base_out") or 0))
                carry_in = max(0, int(bl.get("carry_in") or 0))
                carry_out = max(0, int(bl.get("carry_out") or 0))
                last_raw_in = max(0, int(bl.get("last_raw_in") or 0))
                last_raw_out = max(0, int(bl.get("last_raw_out") or 0))
                prev_boot_ts = int(bl.get("boot_ts") or 0)
                cur_boot_ts = int(entry.get("boot_ts") or 0)
                rebooted = (
                    raw_in < last_raw_in
                    or raw_out < last_raw_out
                    or (prev_boot_ts > 0 and cur_boot_ts > prev_boot_ts + 60)
                )
                if rebooted:
                    # 容器重启导致 /proc/net/dev 归零（含重启后已超上次读数）：结转重启前本月已用增量
                    carry_in += max(0, last_raw_in - base_in)
                    carry_out += max(0, last_raw_out - base_out)
                    base_in, base_out = 0, 0
                eff_in = carry_in + max(0, raw_in - base_in)
                eff_out = carry_out + max(0, raw_out - base_out)
            elif bl:
                # 跨入新月首次采样：以上月最后读数作为本月月初基线（若期间已重启则基线归零；禁止将 NTP 回拨误判为重启）
                prev_raw_in = max(0, int(bl.get("last_raw_in") or 0))
                prev_raw_out = max(0, int(bl.get("last_raw_out") or 0))
                prev_boot_ts = int(bl.get("boot_ts") or 0)
                cur_boot_ts = int(entry.get("boot_ts") or 0)
                rebooted_new_m = (
                    raw_in < prev_raw_in
                    or raw_out < prev_raw_out
                    or (prev_boot_ts > 0 and cur_boot_ts > prev_boot_ts + 60)
                )
                if not rebooted_new_m:
                    base_in, base_out = prev_raw_in, prev_raw_out
                else:
                    base_in, base_out = 0, 0
                carry_in, carry_out = 0, 0
                eff_in = max(0, raw_in - base_in)
                eff_out = max(0, raw_out - base_out)
            else:
                base_in, base_out, carry_in, carry_out = 0, 0, 0, 0
                eff_in, eff_out = raw_in, raw_out

            baselines[nid] = {
                "month": month_key,
                "base_in": base_in,
                "base_out": base_out,
                "carry_in": carry_in,
                "carry_out": carry_out,
                "last_raw_in": raw_in,
                "last_raw_out": raw_out,
                "boot_ts": int(entry.get("boot_ts") or 0),
            }
            entry["net_in_bytes"] = eff_in
            entry["net_out_bytes"] = eff_out
            entry["net_total_bytes"] = eff_in + eff_out
            entry["raw_net_in_bytes"] = raw_in
            entry["raw_net_out_bytes"] = raw_out
            entry["raw_net_total_bytes"] = raw_tot
            entry["month_baselined"] = bool(had_prior_baseline or base_in > 0 or base_out > 0 or carry_in > 0 or carry_out > 0)
        elif entry.get("source") == "narwhal_api":
            api_in = max(0, int(entry.get("net_in_bytes") or 0))
            api_out = max(0, int(entry.get("net_out_bytes") or 0))
            if snap.get("_proc_raw_in") is not None and snap.get("_proc_raw_out") is not None:
                proc_raw_in = max(0, int(snap.get("_proc_raw_in") or 0))
                proc_raw_out = max(0, int(snap.get("_proc_raw_out") or 0))
                proc_boot_ts = max(0, int(snap.get("_proc_boot_ts") or 0))
                baselines[nid] = {
                    "month": month_key,
                    "base_in": proc_raw_in,
                    "base_out": proc_raw_out,
                    "carry_in": api_in,
                    "carry_out": api_out,
                    "last_raw_in": proc_raw_in,
                    "last_raw_out": proc_raw_out,
                    "boot_ts": proc_boot_ts,
                }
                entry["raw_net_in_bytes"] = proc_raw_in
                entry["raw_net_out_bytes"] = proc_raw_out
                entry["raw_net_total_bytes"] = proc_raw_in + proc_raw_out
                entry["boot_ts"] = proc_boot_ts
                entry["month_baselined"] = True
            else:
                cur_bl = baselines.get(nid)
                has_cur_month_bl = bool(cur_bl and str(cur_bl.get("month") or "") == month_key)
                cum_in = snap.get("_cum_in_bytes")
                cum_out = snap.get("_cum_out_bytes")
                # 独角鲸云官方 API monthly_traffic_in/out 本身即为精准月度净流量；
                # 未做 SSH 采样时严禁将宿主机 API 字节数填入 last_raw_in/out（否则容器 /proc/net/dev 略小于宿主机外层计数会误判回绕双倍结转）
                entry["month_baselined"] = True
                if (
                    not has_cur_month_bl
                    and cum_in is not None
                    and cum_out is not None
                    and int(cum_in) == api_in
                    and int(cum_out) == api_out
                    and (api_in > 0 or api_out > 0)
                ):
                    baselines[nid] = {
                        "month": month_key,
                        "base_in": 0,
                        "base_out": 0,
                        "carry_in": 0,
                        "carry_out": 0,
                        "last_raw_in": 0,
                        "last_raw_out": 0,
                        "boot_ts": 0,
                    }

        merged_nodes[nid] = entry

    return {
        "updated_at": now_iso,
        "month": month_key,
        "nodes": merged_nodes,
        "external_month_baselines": baselines,
    }


def _latest_sub_refresh_changelog_ts(site_content: dict) -> tuple[float, str]:
    """与 Worker /admin 同口径提取最新一条『需要刷新订阅』的更新日志时间戳与日期。"""
    from datetime import datetime
    logs = (site_content.get("changelogs") if isinstance(site_content, dict) else None) or []
    for item in logs:
        if not isinstance(item, dict):
            continue
        req_flag = item.get("require_sub_refresh")
        if isinstance(req_flag, bool):
            need_refresh = req_flag
        else:
            tag = str(item.get("tag") or "")
            text = str(item.get("text") or "")
            if re.search(r"公告|维护", tag):
                need_refresh = False
            elif re.search(r"公告|留言|管理会话|看板", text) and not re.search(
                r"订阅|节点|分流|Brutal|BBR|sing-box|Clash|Shadowrocket|IPv6", text, flags=re.I
            ):
                need_refresh = False
            else:
                need_refresh = True
        if not need_refresh:
            continue
        date_str = str(item.get("date") or "")
        created_at = str(item.get("created_at") or "")
        if created_at:
            try:
                return datetime.fromisoformat(created_at.replace("Z", "+00:00")).timestamp(), date_str
            except Exception:
                pass
        if re.match(r"^\d{4}-\d{2}-\d{2}$", date_str):
            try:
                return datetime.fromisoformat(f"{date_str}T00:00:00+08:00").timestamp(), date_str
            except Exception:
                pass
    return 0.0, ""


def _format_cli_ua_hint(raw_ua: str) -> str:
    s = str(raw_ua or "").strip()
    if not s or s == "unknown":
        return ""
    for prefix in ("SFI", "SFW", "SFA", "SFL", "SFM"):
        if re.search(rf"\b{prefix}\b", s, flags=re.I):
            m = re.search(rf"\b{prefix}[/\s]+([0-9]+(?:\.[0-9]+)*)", s, flags=re.I) or re.search(
                rf"\b{prefix}\b[^)]*?sing-box[/\s]+([0-9]+(?:\.[0-9]+)*)", s, flags=re.I
            )
            return f"{prefix} {m.group(1)}" if m else prefix
    m_sr = re.search(r"Shadowrocket[/\s]?([0-9.]+)?", s, flags=re.I)
    if m_sr:
        return f"Shadowrocket {m_sr.group(1)}" if m_sr.group(1) else "Shadowrocket"
    m_sb = re.search(r"sing-box[/\s]?([0-9.]+)?", s, flags=re.I)
    if m_sb:
        return f"sing-box {m_sb.group(1)}" if m_sb.group(1) else "sing-box"
    m_cl = re.search(r"(clash-verge|clash\.meta|mihomo|flclash|clash)[/\s]?v?([0-9.]+)?", s, flags=re.I)
    if m_cl:
        return f"Clash {m_cl.group(2)}" if m_cl.group(2) else "Clash"
    m_v2 = re.search(
        r"(v2rayNG|v2rayN|v2rayA|v2ray|NekoBox|NekoRay|V2Box|Hiddify|Karing|Streisand|HomeProxy|OpenClash|PassWall)[/\s]?v?([0-9.]+)?",
        s,
        flags=re.I,
    )
    if m_v2:
        return f"{m_v2.group(1)} {m_v2.group(2)}" if m_v2.group(2) else m_v2.group(1)
    return s.split(" ")[0][:24]


def _format_cake_health_tag(h: dict) -> str:
    """格式化 tc CAKE 队列体检摘要：仅在 1s 实时丢包增量 > 0 或当前积压队列 >= 64 包时告警，避免开机历史累计丢包与峰值水位长期误报。"""
    if not isinstance(h, dict) or h.get("cake_sent_pkts") is None:
        return ""
    c_sent = max(1, int(h["cake_sent_pkts"]))
    c_drop = int(h.get("cake_dropped") or 0)
    c_rate = (c_drop / (c_sent + c_drop)) * 100.0
    c_mem = h.get("cake_mem_kb")
    c_mem_tag = f", peak {int(c_mem)}KB" if c_mem is not None else ""
    c_delta = h.get("cake_drop_delta")
    c_backlog = int(h.get("cake_backlog_pkts") or 0)
    if c_delta is not None:
        is_congested = (int(c_delta) > 0) or (c_backlog >= 64)
        if is_congested:
            return f"⚠️ CAKE 实时丢包+{int(c_delta)}/s (backlog={c_backlog}p, 累计drop={c_drop:,}/{c_rate:.1f}%{c_mem_tag})"
        return f"CAKE 实时0丢包 (backlog={c_backlog}p, 累计drop={c_drop:,}/{c_rate:.1f}%{c_mem_tag})"
    c_warn = "⚠️ " if c_backlog >= 64 else ""
    return f"{c_warn}CAKE drop={c_drop:,} ({c_rate:.1f}%{c_mem_tag})"


def audit_portal_and_vms(
    api_key: str = None,
    reset_kv_token: str = None,
    reset_traffic: str = None,
    with_ssh_nic: bool = False,
    check_health: bool = False,
    no_write: bool = False,
) -> None:
    """本地一键巡检：独角鲸云余额与实例健康度 + PORTAL_KV 白名单防泄露（含 submeta 订阅刷新预警与孤儿检查）与单账号月流量统计审计。"""
    from datetime import datetime, timezone
    if no_write and (reset_kv_token or reset_traffic):
        raise RuntimeError("--no-write（严格只读模式）禁止与 --reset-kv / --reset-traffic 同时使用")
    key = api_key or get_secret("NARWHAL_API_KEY")
    if not key:
        raise RuntimeError("缺少 NARWHAL_API_KEY，请在环境变量或 .env 中配置")

    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().strip(".")
    portal_host = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip()
    month_key = _current_cst_month()
    storage_mode, d1_primary, d1_write = _cf_d1_storage_flags()
    kv_enabled = storage_mode != "d1_only"
    storage_banner = f"PORTAL_DB (D1 · {storage_mode})" if d1_primary else f"PORTAL_KV ({storage_mode})"

    print("=" * 70)
    print(f" 🛡️ 独角鲸云资产与 Cloudflare {storage_banner} 安全审计" + (" [严格只读]" if no_write else ""))
    print("=" * 70)

    def _safe_api_call(path: str):
        try:
            return api_call(path, "GET", None, key), None
        except Exception as exc:
            return None, exc

    # 并发拉取独角鲸云账户、实例与 PORTAL_KV 节点/token/submeta 键列表（隔离 Narwhal API 异常不中断审计与外部节点巡检）
    with ThreadPoolExecutor(max_workers=5) as pool:
        f_me = pool.submit(_safe_api_call, "/user/me")
        f_vms = pool.submit(_safe_api_call, "/vms")
        f_tkeys = pool.submit(_list_portal_kv_keys, "traffic:node:") if kv_enabled else None
        f_kvkeys = pool.submit(_list_portal_kv_token_keys) if (kv_enabled and not reset_kv_token) else None
        f_subkeys = pool.submit(_list_portal_kv_keys, "submeta:") if (kv_enabled and not reset_kv_token) else None
        me, me_exc = f_me.result()
        vms_res, vms_exc = f_vms.result()
        traffic_keys, t_err = f_tkeys.result() if f_tkeys is not None else ([], None)
        prefetched_kv_keys = f_kvkeys.result() if f_kvkeys is not None else ([], None)
        prefetched_sub_keys = f_subkeys.result() if f_subkeys is not None else ([], None)

    if me_exc or vms_exc or not isinstance(me, dict) or me.get("code") != 0 or not isinstance(vms_res, dict) or vms_res.get("code") != 0:
        print(f"⚠️ 独角鲸云 API 异常（已隔离故障，继续巡检 PORTAL_KV 与外部节点）: me_err={me_exc or me} | vms_err={vms_exc or vms_res}")
    me_data = (me.get("data") or {}) if isinstance(me, dict) else {}
    bal = float(me_data.get("available_balance") or 0)
    vms = ((vms_res.get("data") or {}).get("vms", [])) if (isinstance(vms_res, dict) and vms_res.get("code") == 0) else []
    monthly_cost = sum(float(v.get("price_monthly") or 0) for v in vms)
    months_left = (bal / monthly_cost) if monthly_cost > 0 else 999
    warn = " ⚠️ 余额不足 2 个月，请及时充值！" if months_left < 2 else ""
    totp_ok = bool(me_data.get("two_factor_enabled") or me_data.get("has_totp"))
    totp_str = "🟢 TOTP/2FA 已开启" if totp_ok else "⚠️ 账号未开启 TOTP 2FA"
    print(f"💰 账户余额: ${bal:.2f} USD | 月总账单: ${monthly_cost:.2f}/月 | 预计可续费: {months_left:.1f} 期{warn}")
    print(f"🔐 账号安全: {totp_str}")
    print("-" * 70)

    vm_nic_map = {}
    for v in vms:
        status = (v.get("status") or "unknown").upper()
        icon = "🟢" if status == "RUNNING" else "🔴"
        m_in_raw = v.get("monthly_traffic_in")
        m_out_raw = v.get("monthly_traffic_out")
        in_b = float(m_in_raw) if m_in_raw is not None else float(v.get("traffic_in_bytes") or 0)
        out_b = float(m_out_raw) if m_out_raw is not None else float(v.get("traffic_out_bytes") or 0)
        in_gb = in_b / (1024 ** 3)
        out_gb = out_b / (1024 ** 3)
        used_gb = in_gb + out_gb
        limit_gb = v.get("monthly_traffic_gb") or 0
        ram_used = v.get("ram_used_mb") if v.get("ram_used_mb") is not None else "?"
        exp = datetime.fromtimestamp(v["expires_at"], tz=CST_TZ).strftime("%Y-%m-%d") if v.get("expires_at") else "N/A"
        short_id = str(v.get("id") or "")[:8]
        if short_id:
            vm_nic_map[short_id] = {
                "net_in_bytes": int(in_b),
                "net_out_bytes": int(out_b),
                "net_total_bytes": int(in_b + out_b),
                "ram_used_mb": v.get("ram_used_mb"),
                "ram_total_mb": v.get("ram_mb"),
                "expires_at": exp,
                "source": "narwhal_api",
                "_cum_in_bytes": int(float(v.get("traffic_in_bytes") or 0)),
                "_cum_out_bytes": int(float(v.get("traffic_out_bytes") or 0)),
            }
        print(
            f"  {icon} {v.get('machine_name')} ({short_id}) | {v.get('machine_entry_host')} | "
            f"内存 {ram_used}/{v.get('ram_mb')}MB | 本月网卡 {used_gb:.2f}/{limit_gb}GB (入{in_gb:.2f}/出{out_gb:.2f}G) | 到期 {exp}"
        )

    reg = load_registry()
    whitelist = reg.get("whitelist", {})
    accounts = reg.get("accounts", {})
    vms_meta = {str(fid)[:8]: info.get("label") or str(fid)[:8] for fid, info in (reg.get("vms") or {}).items()}

    ssh_health_results = {}
    readonly_ext_nic_map = {}
    if with_ssh_nic or check_health:
        target_vms = [
            (fid, info)
            for fid, info in (reg.get("vms") or {}).items()
            if info.get("host") and (check_health or str(fid)[:8] not in vm_nic_map)
        ]
        if target_vms:
            def _probe_node_ssh(item):
                fid, info = item
                sid = str(fid)[:8]
                lbl = info.get("label") or sid
                try:
                    snap = _collect_ssh_nic_snapshot(
                        str(info["host"]).strip(),
                        int(info.get("ssh_port") or 22),
                        ram_total_fallback=info.get("ram_mb"),
                    )
                    return sid, lbl, info, snap, None
                except Exception as exc:
                    return sid, lbl, info, None, exc

            with ThreadPoolExecutor(max_workers=min(4, len(target_vms))) as ssh_pool:
                probe_list = list(ssh_pool.map(_probe_node_ssh, target_vms))

            for sid, lbl, info, snap, exc in probe_list:
                is_external = sid not in vm_nic_map
                if exc is not None:
                    print(f"  ⚠️ 节点 {lbl} ({sid}) 只读 SSH 采样失败: {exc}")
                    continue
                health = snap.get("_health") or {}
                ssh_health_results[sid] = (lbl, info, health)
                if sid in vm_nic_map:
                    # 将 --check-health / --with-ssh-nic 采得的 bad_wal_count 与实时 /proc/net/dev 同步并入独角鲸云节点快照，校准 REPORT_NIC=1 月度基线
                    vm_nic_map[sid]["bad_wal_count"] = int(health.get("bad_wal_count") or 0)
                    vm_nic_map[sid]["_proc_raw_in"] = int(snap.get("net_in_bytes") or 0)
                    vm_nic_map[sid]["_proc_raw_out"] = int(snap.get("net_out_bytes") or 0)
                    vm_nic_map[sid]["_proc_boot_ts"] = int(snap.get("boot_ts") or 0)
                if is_external and (with_ssh_nic or check_health):
                    stripped_ext = _strip_nic_snap_for_kv(snap)
                    if with_ssh_nic:
                        vm_nic_map[sid] = stripped_ext
                    else:
                        readonly_ext_nic_map[sid] = stripped_ext
                    in_gb = snap["net_in_bytes"] / (1024 ** 3)
                    out_gb = snap["net_out_bytes"] / (1024 ** 3)
                    tot_gb = snap["net_total_bytes"] / (1024 ** 3)
                    r_used = snap["ram_used_mb"] if snap["ram_used_mb"] is not None else "?"
                    r_tot = snap["ram_total_mb"] if snap["ram_total_mb"] is not None else "?"
                    warns = []
                    if health.get("pending_batch_count"):
                        warns.append(f"积压 {health['pending_batch_count']} 批 WAL")
                    if health.get("bad_wal_count"):
                        warns.append(f"{health['bad_wal_count']} 个 .bad WAL")
                    if health.get("oom_kill_count"):
                        warns.append(f"oom_kill={health['oom_kill_count']}")
                    warn_note = f" | ⚠️ {', '.join(warns)}" if warns else ""
                    jump_note = f", jump:{health['via_jump']}" if health.get("via_jump") else ""
                    print(
                        f"  🟢 {lbl} ({sid}, {info.get('provider') or 'external'}{jump_note}) | {info.get('host')} | "
                        f"内存 {r_used}/{r_tot}MB | 开机累计网卡 {tot_gb:.2f}GB (入{in_gb:.2f}/出{out_gb:.2f}G) [SSH /proc/net/dev]{warn_note}"
                    )

            if check_health and ssh_health_results:
                print("\n  🩺 全节点深层只读健康体检 (--check-health):")
                for sid, (lbl, info, h) in ssh_health_results.items():
                    sb_icon = "🟢" if h.get("sb_alive") else "🔴"
                    sb_ver_tag = f" v{h['sb_version']}" if h.get("sb_version") else ""
                    sb_desc = f"sing-box{sb_ver_tag} PID={h['sb_pid']} (RSS {h['sb_rss_mb']}M / Anon {h['sb_anon_mb']}M)" if h.get("sb_alive") else "sing-box 未运行!"
                    if h.get("cg_anon_mb") is not None and h.get("cg_cur_mb") is not None:
                        cur_str = f"{h['cg_cur_mb']}/{h['cg_max_mb']}M" if h.get("cg_max_mb") is not None else f"{h['cg_cur_mb']}M"
                        if h.get("cg_file_mb") is not None:
                            cg_desc = f"cgroup anon {h['cg_anon_mb']}M / file {h['cg_file_mb']}M (总 {cur_str})"
                        else:
                            cg_desc = f"cgroup anon {h['cg_anon_mb']}M (含缓存 {cur_str})"
                    elif h.get("cg_cur_mb") is not None and h.get("cg_max_mb") is not None:
                        cg_desc = f"cgroup {h['cg_cur_mb']}/{h['cg_max_mb']}M"
                    elif h.get("cg_cur_mb") is not None:
                        cg_desc = f"cgroup {h['cg_cur_mb']}M"
                    else:
                        cg_desc = "cgroup N/A"
                    oom_cnt = int(h.get("oom_kill_count") or 0)
                    sock_thr_cnt = int(h.get("sock_throttled_count") or 0)
                    cg_max_ev = int(h.get("cg_max_events") or 0)
                    respawned = bool(h.get("sb_respawned"))
                    ev_flags = []
                    if oom_cnt > 0:
                        ev_flags.append(f"⚠️ oom_kill={oom_cnt}")
                    else:
                        ev_flags.append("oom_kill=0")
                    if respawned:
                        ev_flags.append("⚠️ 曾重拉起" if oom_cnt == 0 else "曾重拉起")
                    if sock_thr_cnt > 0:
                        ev_flags.append(f"⚠️ sock_throttled={sock_thr_cnt}" if oom_cnt == 0 else f"sock_throttled={sock_thr_cnt}")
                    if cg_max_ev > 0:
                        ev_flags.append(f"max_ev={cg_max_ev}")
                    oom_desc = ", ".join(ev_flags)
                    b_cnt = int(h.get("pending_batch_count") or 0)
                    bad_cnt = int(h.get("bad_wal_count") or 0)
                    wal_desc = f"⚠️ WAL batch={b_cnt}/bad={bad_cnt}" if (b_cnt > 0 or bad_cnt > 0) else "WAL 0积压"
                    log_kb = float(h.get("log_size_kb") or 0)
                    log_err = h.get("log_real_err_count")
                    log_noise = h.get("log_noise_count")
                    if log_err is not None and int(log_err) > 0:
                        if log_noise is not None and int(log_noise) > 0:
                            log_err_tag = f"(err={log_err}, 扫描/DNS={log_noise})"
                        else:
                            log_err_tag = f"(err={log_err})"
                    else:
                        log_err_tag = ""
                    log_desc = f"⚠️ log={log_kb:.0f}KB{log_err_tag}" if log_kb > 1024 else f"log={log_kb:.0f}KB{log_err_tag}"
                    extras = []
                    z_cnt = int(h.get("zombie_nc_count") or 0)
                    if z_cnt > 0:
                        z_pids = str(h.get("zombie_nc_pids") or "").strip()
                        z_suf = f"(PID:{z_pids})" if z_pids else ""
                        extras.append(f"⚠️ 残留nc={z_cnt}{z_suf}")
                    rf = int(h.get("snmp_reasm_fails") or 0)
                    rr = int(h.get("snmp_reasm_reqds") or 0)
                    ur = int(h.get("snmp_udp_rcv_err") or 0)
                    us = int(h.get("snmp_udp_snd_err") or 0)
                    d_rf = h.get("snmp_d_reasm_fails")
                    d_ur = h.get("snmp_d_udp_rcv_err")
                    d_us = h.get("snmp_d_udp_snd_err")
                    snmp_parts = []
                    if rf > 0:
                        pct = (rf * 100.0 / rr) if rr > 0 else 0.0
                        if d_rf is not None:
                            rf_txt = f"reasm_fail={rf}(历史{pct:.0f}%,实时+{int(d_rf)})" if rr > 0 else f"reasm_fail={rf}(历史,实时+{int(d_rf)})"
                            snmp_parts.append(f"⚠️ {rf_txt}" if int(d_rf) > 0 else rf_txt)
                        else:
                            rf_txt = f"reasm_fail={rf}({pct:.0f}%)" if rr > 0 else f"reasm_fail={rf}"
                            snmp_parts.append(f"⚠️ {rf_txt}" if pct >= 5.0 else rf_txt)
                    if ur > 0 or us > 0:
                        if d_ur is not None and d_us is not None:
                            ub_txt = f"udp_buf_err={ur}/{us}(历史,实时+{int(d_ur)}/+{int(d_us)})"
                            snmp_parts.append(f"⚠️ {ub_txt}" if (int(d_ur) > 0 or int(d_us) > 0) else ub_txt)
                        else:
                            snmp_parts.append(f"⚠️ udp_buf_err={ur}/{us}")
                    if snmp_parts:
                        extras.append(" ".join(snmp_parts))
                    if h.get("via_jump"):
                        extras.append(f"jump={h['via_jump']}")
                    l_gm, l_gc = str(h.get("live_gomem") or ""), str(h.get("live_gogc") or "")
                    d_gm, d_gc = str(h.get("disk_gomem") or ""), str(h.get("disk_gogc") or "")
                    if h.get("sb_alive") and (d_gm or d_gc) and (l_gm != d_gm or l_gc != d_gc):
                        extras.append(f"⚠️ 气囊漂移(live={l_gm or '?'}/{l_gc or '?'} != disk={d_gm or '?'}/{d_gc or '?'})")
                    elif l_gm and l_gc and l_gm != "unset":
                        extras.append(f"mem={l_gm}/GC{l_gc}")
                    cake_tag = _format_cake_health_tag(h)
                    if cake_tag:
                        extras.append(cake_tag)
                    if str(info.get("provider") or "").lower() == "generic-systemd" or str(info.get("init_system") or "").lower() == "systemd":
                        extras.append("nft hy2_hop=OK" if h.get("nft_hop_ok") else "⚠️ nft hy2_hop 规则缺失")
                        t_tr = h.get("traffic_timer_state")
                        t_lg = h.get("logtrim_timer_state")
                        if t_tr is not None or t_lg is not None:
                            if t_tr == "active" and t_lg == "active":
                                extras.append("timers=OK")
                            else:
                                extras.append(f"⚠️ timers(traffic={t_tr},logtrim={t_lg})")
                    elif h.get("crond_alive") is not None:
                        extras.append("crond=OK" if h.get("crond_alive") else "⚠️ crond 未运行")
                        local_st = h.get("openrc_local_state")
                        if local_st == "started":
                            extras.append("local=OK")
                        elif local_st == "unlinked":
                            extras.append("⚠️ local未入default")
                        elif local_st:
                            extras.append(f"⚠️ local={local_st}")
                    if h.get("anytls_port"):
                        extras.append(
                            f"AnyTLS:{h['anytls_port']}=OK"
                            if h.get("anytls_listening")
                            else f"⚠️ AnyTLS:{h['anytls_port']} 未监听"
                        )
                    cdays = h.get("cert_days_left")
                    if cdays is not None:
                        extras.append(f"⚠️ cert={cdays}d" if cdays < 30 else f"cert={cdays}d")
                    extra_str = f" | {' | '.join(extras)}" if extras else ""
                    print(f"    {sb_icon} {lbl} ({sid}): {sb_desc} | {cg_desc} ({oom_desc}) | {wal_desc} | {log_desc}{extra_str}")

                # 并发只读拨测 dns-portal 现役 3 个 Cloudflare 直连 IP（零写库、零重启；2 轮防单包抖动误报）
                try:
                    from .portal_ips import (
                        _resolve_portal_hostname,
                        check_portal_direct_ips,
                        detect_egress_trace,
                        is_proxied_egress,
                    )
                    p_host = _resolve_portal_hostname()
                    egress_ip, egress_loc = detect_egress_trace(timeout=3.0)
                    proxied = is_proxied_egress(egress_loc)
                    p_rows = check_portal_direct_ips(hostname=p_host, rounds=2, timeout=3.0)
                    if p_rows:
                        p_parts = []
                        bad_cnt = 0
                        for r in p_rows:
                            codes_list = r.get("codes") or []
                            code_s = str(codes_list[0]) if len(set(codes_list)) == 1 else "/".join(str(c) for c in codes_list)
                            if not r.get("ok"):
                                bad_cnt += 1
                            p_parts.append(f"{r['icon']} {r['ip']}({r['colo']}:{code_s}/{r['avg_ms']}ms)")
                        proxy_note = f" [代理出口 {egress_ip or '?'}/{egress_loc}，仅供参考]" if proxied else ""
                        print(f"    🌐 门户 CF 直连 IP ({p_host}, 2轮): {' | '.join(p_parts)}{proxy_note}")
                        if bad_cnt > 0:
                            if proxied:
                                print("    💡 当前处于代理出口，部分 IP 抖动可能源于代理绕行；请切回国内直连复测后再决定是否 `portal-ips --refresh --apply`")
                            else:
                                print("    💡 检测到门户 Cloudflare 直连 IP 异常，可执行 `narwhal_cli.py portal-ips --refresh --apply` 一键优选更换（零重启）")
                except Exception as p_exc:
                    print(f"    🌐 门户 CF 直连 IP 拨测跳过: {p_exc}")

    admin_key_eff = str(get_secret("PORTAL_ADMIN_KEY") or reg.get("admin_key") or "").strip()
    hash_secret_eff = resolve_token_hash_pepper(admin_key_eff)

    if reset_kv_token:
        print("\n" + "-" * 70)
        if d1_write:
            try:
                _cf_d1_reset_token_access(reset_kv_token, whitelist, hash_secret_eff)
                masked_d1_t = "ALL" if reset_kv_token.lower() == "all" else _mask_secret(reset_kv_token, 4, 2)
                print(f"🧹 已清理 D1 访问审计记录: {masked_d1_t} (保留在役 submeta)")
            except Exception as exc:
                print(f"⚠️ 清理 D1 访问审计记录失败: {exc}")
        if kv_enabled:
            if reset_kv_token.lower() == "all":
                kv_keys, list_err = _list_portal_kv_token_keys()
                if list_err:
                    print(f"⚠️ 读取 PORTAL_KV key 列表失败 ({list_err})，仅清理已知白名单记录")
                    kv_keys = []
                targets = sorted(set(kv_keys or []) | {f"token:{tk}" for tk in whitelist})
                sub_keys, sub_err = _list_portal_kv_keys("submeta:")
                if not sub_err and sub_keys:
                    expected_sub = {f"submeta:{tk}" for tk in whitelist}
                    orphan_subs = sorted(k for k in sub_keys if k not in expected_sub)
                    targets.extend(orphan_subs)
            else:
                targets = [f"token:{reset_kv_token}"]
            for kv_key in targets:
                code, _ = _cf_kv_request(f"values/{urllib.parse.quote(kv_key, safe='')}", method="DELETE")
                masked_kv = _mask_kv_token_key(kv_key)
                if code in (200, 404):
                    print(f"🧹 已清理 KV 访问审计记录: {masked_kv} (HTTP {code})")
                else:
                    print(f"⚠️ 清理 KV 记录异常: {masked_kv} (HTTP {code})")
            prefetched_kv_keys = _list_portal_kv_token_keys()
            prefetched_sub_keys = _list_portal_kv_keys("submeta:")

    relay_pools = reg.get("relay_pools") or {}
    pool_exit_lookup = {}
    for pid, pcfg in relay_pools.items():
        entry_short = str(pcfg.get("entry_vm_id") or "")[:8]
        for ex in (pcfg.get("exits") or []):
            ek = str(ex.get("key") or "")
            if entry_short and ek:
                pool_exit_lookup[(entry_short, ek)] = (pid, ex.get("title") or ek)

    # 读取或重置按节点分键的本月流量统计与 24h 半小时滚动槽 (D1 + traffic:node:*)
    if kv_enabled and t_err:
        print(f"  ⚠️ 列出 PORTAL_KV traffic:node:* 键失败 ({t_err})，仅使用本地注册表节点列表")
    node_ids = sorted(set(vms_meta.keys()) | {k.replace("traffic:node:", "", 1) for k in (traffic_keys or [])})
    if reset_traffic:
        print("\n" + "-" * 70)
        if not no_write and (reset_traffic.lower() == "all" or reset_traffic.startswith("pool:")):
            target_pids = (
                list(relay_pools.keys())
                if reset_traffic.lower() == "all"
                else [reset_traffic.split(":", 1)[1]]
            )
            stale_pids = [
                pid for pid in target_pids
                if isinstance(relay_pools.get(pid), dict)
                and int((relay_pools[pid].get("offset_bytes")) or 0) > 0
                and str(relay_pools[pid].get("offset_month") or "") != month_key
            ]
            if stale_pids:
                with file_lock(f"{REGISTRY_PATH}.lock"):
                    fresh_reg = _load_registry_unlocked()
                    fresh_pools = fresh_reg.get("relay_pools") or {}
                    cleaned_pids = []
                    for pid in stale_pids:
                        p_obj = fresh_pools.get(pid)
                        if isinstance(p_obj, dict) and int(p_obj.get("offset_bytes") or 0) > 0 and str(p_obj.get("offset_month") or "") != month_key:
                            p_obj["offset_bytes"] = 0
                            p_obj["offset_month"] = ""
                            cleaned_pids.append(pid)
                    if cleaned_pids:
                        _save_registry_unlocked(fresh_reg)
                        reg = fresh_reg
                        relay_pools = reg.get("relay_pools") or {}
                        print(f"🧹 已清理本地注册表跨月残留 offset_bytes: {', '.join(cleaned_pids)}")
        if d1_write:
            try:
                _cf_d1_reset_traffic(reset_traffic, month_key, relay_pools)
                print(f"🧹 已清零 D1 ({month_key}) 流量记录 [{reset_traffic}]")
            except Exception as exc:
                print(f"⚠️ 清零 D1 流量记录失败: {exc}")
        if kv_enabled:
            for nid in node_ids:
                kv_key = f"traffic:node:{nid}"
                c, raw = _cf_kv_request(f"values/{urllib.parse.quote(kv_key, safe='')}")
                if c != 200:
                    continue
                try:
                    rec = json.loads(raw)
                except Exception:
                    continue
                if not isinstance(rec, dict):
                    continue
                months_map = rec.get("months") if isinstance(rec.get("months"), dict) else None
                mb = months_map.get(month_key) if (months_map and isinstance(months_map.get(month_key), dict)) else None
                hourly_map = rec.get("hourly") if isinstance(rec.get("hourly"), dict) else None
                daily_map = rec.get("daily") if isinstance(rec.get("daily"), dict) else None
                month_day_prefix = f"{month_key}-"
                has_month = mb is not None
                has_hourly = bool(hourly_map and any(str(hk).startswith(month_day_prefix) for hk in hourly_map))
                has_daily = bool(daily_map and any(str(dk).startswith(month_day_prefix) for dk in daily_map))
                if reset_traffic.startswith("pool:"):
                    pid_target = reset_traffic.split(":", 1)[1]
                    rd_p = max(1, min(31, int(((relay_pools.get(pid_target) or {}).get("reset_day")) or 1)))
                    p_cycle_start = _billing_cycle_start_date_cst(rd_p) if rd_p > 1 else f"{month_key}-01"
                    has_daily = has_daily or bool(daily_map and any(str(dk) >= p_cycle_start for dk in daily_map))
                    has_hourly = has_hourly or bool(hourly_map and any(str(hk)[:10] >= p_cycle_start for hk in hourly_map))
                if not has_month and not has_hourly and not has_daily:
                    continue
                if reset_traffic.lower() == "all":
                    modified_all = False
                    if has_month:
                        rec["months"][month_key] = {}
                        modified_all = True
                    if has_hourly:
                        for hk in [hk for hk in list(hourly_map.keys()) if str(hk).startswith(month_day_prefix)]:
                            del hourly_map[hk]
                            modified_all = True
                    if has_daily:
                        for dk in [dk for dk in list(daily_map.keys()) if str(dk).startswith(month_day_prefix)]:
                            del daily_map[dk]
                            modified_all = True
                    # 同步清理当月活跃跨月共享落地池的上月尾部日/时桶
                    if month_key == _current_cst_month():
                        for pid_a, pcfg_a in (relay_pools or {}).items():
                            if str((pcfg_a or {}).get("entry_vm_id") or "")[:8] != nid:
                                continue
                            rd_a = max(1, min(31, int((pcfg_a or {}).get("reset_day") or 1)))
                            if rd_a <= 1:
                                continue
                            c_start_a = _billing_cycle_start_date_cst(rd_a)
                            if c_start_a >= f"{month_key}-01":
                                continue
                            if daily_map:
                                for dk in [dk for dk in list(daily_map.keys()) if c_start_a <= str(dk) < f"{month_key}-01"]:
                                    db = daily_map.get(dk)
                                    if not isinstance(db, dict):
                                        continue
                                    for k in [k for k in list(db.keys()) if "." in k and pool_exit_lookup.get((nid, k.split(".", 1)[1]), (None,))[0] == pid_a]:
                                        del db[k]
                                        modified_all = True
                                    if not db:
                                        del daily_map[dk]
                            if hourly_map:
                                for hk in [hk for hk in list(hourly_map.keys()) if c_start_a <= str(hk)[:10] < f"{month_key}-01"]:
                                    hb = hourly_map.get(hk)
                                    if not isinstance(hb, dict):
                                        continue
                                    for k in [k for k in list(hb.keys()) if "." in k and pool_exit_lookup.get((nid, k.split(".", 1)[1]), (None,))[0] == pid_a]:
                                        del hb[k]
                                        modified_all = True
                                    if not hb:
                                        del hourly_map[hk]
                    if modified_all:
                        wc, _ = _cf_kv_put_json(kv_key, rec)
                        print(f"🧹 已清零节点 {vms_meta.get(nid, nid)} ({nid}) KV {month_key} 全部流量与滚动槽/日桶 (HTTP {wc})")
                elif reset_traffic.startswith("pool:"):
                    pid_target = reset_traffic.split(":", 1)[1]
                    rd_p = max(1, min(31, int(((relay_pools.get(pid_target) or {}).get("reset_day")) or 1)))
                    p_cycle_start = _billing_cycle_start_date_cst(rd_p) if (rd_p > 1 and month_key == _current_cst_month()) else f"{month_key}-01"
                    p_day_min = p_cycle_start

                    def _is_pool_k(k: str) -> bool:
                        return "." in k and pool_exit_lookup.get((nid, k.split(".", 1)[1]), (None,))[0] == pid_target

                    modified = False
                    del_cnt = 0
                    if has_month and mb is not None and (rd_p <= 1 or p_cycle_start <= f"{month_key}-01"):
                        for k in [k for k in list(mb.keys()) if _is_pool_k(k)]:
                            del mb[k]
                            modified = True
                            del_cnt += 1
                    if daily_map:
                        for dk in [dk for dk in list(daily_map.keys()) if str(dk) >= p_day_min]:
                            db = daily_map.get(dk)
                            if not isinstance(db, dict):
                                continue
                            for k in [k for k in list(db.keys()) if _is_pool_k(k)]:
                                del db[k]
                                modified = True
                            if not db:
                                del daily_map[dk]
                    if hourly_map:
                        for hk in [hk for hk in list(hourly_map.keys()) if str(hk)[:10] >= p_day_min]:
                            hb = hourly_map.get(hk)
                            if not isinstance(hb, dict):
                                continue
                            for k in [k for k in list(hb.keys()) if _is_pool_k(k)]:
                                del hb[k]
                                modified = True
                            if not hb:
                                del hourly_map[hk]
                    if modified:
                        wc, _ = _cf_kv_put_json(kv_key, rec)
                        print(f"🧹 已清零节点 {vms_meta.get(nid, nid)} ({nid}) KV 落地池 [{pid_target}] {del_cnt} 条月记录及关联槽/日桶 (HTTP {wc})")
                else:
                    def _is_uid_k(k: str) -> bool:
                        return k == reset_traffic or k.startswith(f"{reset_traffic}.")
                    modified = False
                    if has_month:
                        for k in [k for k in list(mb.keys()) if _is_uid_k(k)]:
                            del mb[k]
                            modified = True
                    if has_daily:
                        for dk in [dk for dk in list(daily_map.keys()) if str(dk).startswith(month_day_prefix)]:
                            db = daily_map.get(dk)
                            if not isinstance(db, dict):
                                continue
                            for k in [k for k in list(db.keys()) if _is_uid_k(k)]:
                                del db[k]
                                modified = True
                            if not db:
                                del daily_map[dk]
                    if has_hourly:
                        for hk in [hk for hk in list(hourly_map.keys()) if str(hk).startswith(month_day_prefix)]:
                            hb = hourly_map.get(hk)
                            if not isinstance(hb, dict):
                                continue
                            for k in [k for k in list(hb.keys()) if _is_uid_k(k)]:
                                del hb[k]
                                modified = True
                            if not hb:
                                del hourly_map[hk]
                    if modified:
                        wc, _ = _cf_kv_put_json(kv_key, rec)
                        print(f"🧹 已清零节点 {vms_meta.get(nid, nid)} ({nid}) KV 账号 [{reset_traffic}] {month_key} 流量与关联槽/日桶 (HTTP {wc})")

    known_uids = {acc.get("uid") for acc in accounts.values() if acc.get("uid")}
    node_records = {}
    user_traffic = {}
    pool_usage = {pid: {"up": 0, "down": 0, "by_exit": {}} for pid in relay_pools}

    sorted_wl = sorted(
        whitelist.items(),
        key=lambda kv: (0 if _is_admin_label(kv[1]) else 1),
    )

    def _fetch_kv_val(kv_key: str):
        return _cf_kv_request(f"values/{urllib.parse.quote(kv_key, safe='')}")

    pool_cycle_starts = {}
    for pid, pcfg in relay_pools.items():
        rd = max(1, min(31, int(pcfg.get("reset_day") or 1)))
        if rd > 1:
            pool_cycle_starts[pid] = _billing_cycle_start_date_cst(rd)
    earliest_cycle_day = min(pool_cycle_starts.values()) if pool_cycle_starts else ""

    prev_nic_snap = None
    prev_nic_read_ok = False
    pn_code = 200
    per_nic_read_failed: set[str] = set()
    site_content_obj = {}
    nic_delta_ref_obj = None
    display_node_labels = dict(vms_meta)
    d1_orphan_hashes: list[str] = []
    d1_total_token_rows = 0

    if d1_primary:
        d1_state = _cf_d1_load_audit_state(
            month_key=month_key,
            tokens=[tk for tk, _ in sorted_wl],
            hash_secret=hash_secret_eff,
            earliest_cycle_day=earliest_cycle_day,
        )
        node_records = d1_state["node_records"]
        node_ids = sorted(set(node_ids) | set(node_records.keys()))
        prev_nic_snap = d1_state["prev_nic_snap"]
        prev_nic_read_ok = True
        nic_delta_ref_obj = d1_state.get("nic_delta_ref")
        tok_results = d1_state["tok_results"]
        sub_results = d1_state["sub_results"]
        d1_orphan_hashes = d1_state["orphan_hashes"]
        d1_total_token_rows = d1_state["total_token_rows"]
        if isinstance(d1_state.get("site_content"), dict):
            site_content_obj = d1_state["site_content"]
        elif kv_enabled:
            sc_code, sc_raw = _fetch_kv_val("site:content")
            if sc_code == 200:
                try:
                    parsed_sc = json.loads(sc_raw)
                    if isinstance(parsed_sc, dict):
                        site_content_obj = parsed_sc
                except Exception:
                    site_content_obj = {}
        live_kv_keys, kv_list_err = prefetched_kv_keys if kv_enabled else ([], None)
        live_sub_keys, sub_list_err = prefetched_sub_keys if kv_enabled else ([], None)
    else:
        max_workers = max(2, min(10, len(node_ids) * 2 + len(sorted_wl) * 2 + 3))
        per_node_nic_snaps = {}
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            node_futs = {nid: pool.submit(_fetch_kv_val, f"traffic:node:{nid}") for nid in node_ids}
            per_nic_futs = {nid: pool.submit(_fetch_kv_val, f"nic:node:{nid}") for nid in node_ids}
            tok_futs = {tk: pool.submit(_fetch_kv_val, f"token:{tk}") for tk, _ in sorted_wl}
            sub_futs = {tk: pool.submit(_fetch_kv_val, f"submeta:{tk}") for tk, _ in sorted_wl}
            prev_nic_fut = pool.submit(_fetch_kv_val, "node:nic_snapshot")
            site_content_fut = pool.submit(_fetch_kv_val, "site:content")

            for nid in node_ids:
                c, raw = node_futs[nid].result()
                if c != 200:
                    continue
                try:
                    rec = json.loads(raw)
                except Exception:
                    continue
                if isinstance(rec, dict):
                    node_records[nid] = rec

            for nid in node_ids:
                nc, nraw = per_nic_futs[nid].result()
                if nc == 200:
                    try:
                        pobj = json.loads(nraw)
                        if isinstance(pobj, dict):
                            per_node_nic_snaps[nid] = pobj
                        else:
                            per_nic_read_failed.add(nid)
                    except Exception:
                        per_nic_read_failed.add(nid)
                elif nc != 404:
                    per_nic_read_failed.add(nid)

            tok_results = {tk: tok_futs[tk].result() for tk, _ in sorted_wl}
            sub_results = {tk: sub_futs[tk].result() for tk, _ in sorted_wl}
            pn_code, pn_raw = prev_nic_fut.result()
            if pn_code == 200:
                try:
                    parsed_pn = json.loads(pn_raw)
                    if isinstance(parsed_pn, dict):
                        prev_nic_snap = parsed_pn
                        prev_nic_read_ok = True
                except Exception:
                    prev_nic_snap = None
            elif pn_code == 404:
                prev_nic_snap = None
                prev_nic_read_ok = True
            # 将按节点独立存储的 nic:node:<id> 合入 prev_nic_snap（跨月时绝不混入旧月 nodes，仅继承 external_month_baselines）
            if per_node_nic_snaps:
                prev_nic_read_ok = True
                prev_same_month = isinstance(prev_nic_snap, dict) and str(prev_nic_snap.get("month") or "") == month_key
                merged_prev_nodes = dict(prev_nic_snap.get("nodes") or {}) if prev_same_month else {}
                merged_prev_bl = dict((prev_nic_snap or {}).get("external_month_baselines") or {}) if isinstance(prev_nic_snap, dict) else {}
                for nid, pobj in per_node_nic_snaps.items():
                    p_sn = pobj.get("snapshot") if isinstance(pobj.get("snapshot"), dict) else None
                    p_bl = pobj.get("baseline") if isinstance(pobj.get("baseline"), dict) else None
                    if p_sn and str(pobj.get("month") or "") == month_key:
                        old_sn = merged_prev_nodes.get(nid) if isinstance(merged_prev_nodes.get(nid), dict) else None
                        old_ts = str((old_sn or {}).get("captured_at") or "")
                        new_ts = str(p_sn.get("captured_at") or pobj.get("updated_at") or "")
                        if not old_sn or new_ts >= old_ts:
                            merged_prev_nodes[nid] = dict(p_sn)
                    if p_bl:
                        old_bl = merged_prev_bl.get(nid) if isinstance(merged_prev_bl.get(nid), dict) else None
                        if not old_bl or str(p_bl.get("month") or "") >= str(old_bl.get("month") or ""):
                            merged_prev_bl[nid] = dict(p_bl)
                prev_nic_snap = {
                    "month": month_key,
                    "nodes": merged_prev_nodes,
                    "external_month_baselines": merged_prev_bl,
                }
            sc_code, sc_raw = site_content_fut.result()
            if sc_code == 200:
                try:
                    parsed_sc = json.loads(sc_raw)
                    if isinstance(parsed_sc, dict):
                        site_content_obj = parsed_sc
                except Exception:
                    site_content_obj = {}
            live_kv_keys, kv_list_err = prefetched_kv_keys
            live_sub_keys, sub_list_err = prefetched_sub_keys

    # 统一聚合节点月流量与共享池账单周期流量（支持 reset_day > 1 跨自然月按 daily 桶精确计费）
    for nid in node_ids:
        rec = node_records.get(nid)
        if not isinstance(rec, dict):
            continue
        mb = (rec.get("months") or {}).get(month_key) or {}
        for uid_key, uv in mb.items():
            up = int((uv or {}).get("up") or 0)
            dn = int((uv or {}).get("down") or 0)
            base_uid = uid_key
            pool_match = None
            retired_exit = False
            if "." in uid_key:
                cand_base, cand_exit = uid_key.split(".", 1)
                pool_match = pool_exit_lookup.get((nid, cand_exit))
                if pool_match:
                    base_uid = cand_base
                elif cand_base in known_uids:
                    base_uid = cand_base
                    retired_exit = True
            ut = user_traffic.setdefault(base_uid, {"up": 0, "down": 0, "by_node": {}, "by_pool": {}})
            ut["up"] += up
            ut["down"] += dn
            if pool_match:
                pid, exit_title = pool_match
                pu_u, pu_d = ut["by_pool"].get(pid, (0, 0))
                ut["by_pool"][pid] = (pu_u + up, pu_d + dn)
                if pid not in pool_cycle_starts:
                    pool_usage[pid]["up"] += up
                    pool_usage[pid]["down"] += dn
                    ex_u, ex_d = pool_usage[pid]["by_exit"].get(exit_title, (0, 0))
                    pool_usage[pid]["by_exit"][exit_title] = (ex_u + up, ex_d + dn)
            elif retired_exit:
                rk = f"{nid}:retired"
                display_node_labels.setdefault(rk, "已下线落地")
                bn_u, bn_d = ut["by_node"].get(rk, (0, 0))
                ut["by_node"][rk] = (bn_u + up, bn_d + dn)
            else:
                bn_u, bn_d = ut["by_node"].get(nid, (0, 0))
                ut["by_node"][nid] = (bn_u + up, bn_d + dn)

        if pool_cycle_starts:
            d_map = rec.get("daily") if isinstance(rec.get("daily"), dict) else {}
            for dk, d_bucket in d_map.items():
                if not isinstance(d_bucket, dict):
                    continue
                for uid_key, uv in d_bucket.items():
                    if "." not in uid_key:
                        continue
                    _, cand_exit = uid_key.split(".", 1)
                    pool_match = pool_exit_lookup.get((nid, cand_exit))
                    if not pool_match:
                        continue
                    pid, exit_title = pool_match
                    c_start = pool_cycle_starts.get(pid)
                    if not c_start or str(dk) < c_start:
                        continue
                    up = int((uv or {}).get("up") or 0)
                    dn = int((uv or {}).get("down") or 0)
                    pool_usage[pid]["up"] += up
                    pool_usage[pid]["down"] += dn
                    ex_u, ex_d = pool_usage[pid]["by_exit"].get(exit_title, (0, 0))
                    pool_usage[pid]["by_exit"][exit_title] = (ex_u + up, ex_d + dn)

    print("\n" + "=" * 70)
    print(f" 📊 {portal_host} 账号独立流量统计与防泄露审计 (统计月: {month_key})")
    print("=" * 70)
    now_ts = datetime.now(timezone.utc).timestamp()
    latest_cl_ts, latest_cl_date = _latest_sub_refresh_changelog_ts(site_content_obj)
    if node_ids:
        now_utc_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        node_sb_totals = {}
        node_sb_breakdown = {}
        for nid in node_ids:
            rec = node_records.get(nid) or {}
            mb = (rec.get("months") or {}).get(month_key) or {}
            n_up = sum(int(v.get("up") or 0) for v in mb.values())
            n_dn = sum(int(v.get("down") or 0) for v in mb.values())
            node_sb_totals[nid] = n_up + n_dn
            node_sb_breakdown[nid] = (n_up, n_dn, rec)

        display_nic_map = dict(vm_nic_map)
        for ro_nid, ro_snap in readonly_ext_nic_map.items():
            if ro_nid not in display_nic_map:
                display_nic_map[ro_nid] = ro_snap
        snap_payload = _merge_nic_snapshot(
            prev_snap=prev_nic_snap,
            current_vm_nic_map=display_nic_map,
            node_sb_totals=node_sb_totals,
            month_key=month_key,
            now_iso=now_utc_iso,
            active_node_ids=set(vms_meta.keys()) | set(display_nic_map.keys()),
            node_records=node_records,
        )
        merged_nic_nodes = snap_payload.get("nodes") or {}
        if reset_traffic and reset_traffic.lower() == "all":
            # 清零当月全量流量时，同步将保留缓存的外部节点 singbox_total_bytes 归零防损耗比错位
            for nid_k, n_obj in merged_nic_nodes.items():
                if isinstance(n_obj, dict) and nid_k not in display_nic_map:
                    n_obj["singbox_total_bytes"] = 0

        month_start_ts = int(datetime.fromisoformat(f"{month_key}-01T00:00:00+08:00").timestamp())
        for nid in node_ids:
            n_up, n_dn, rec = node_sb_breakdown[nid]
            n_tot = n_up + n_dn
            upd = rec.get("updated_at") or "尚无流量上报"
            hb = rec.get("last_heartbeat_at") or ""
            hb_str = f" | 心跳: {hb}" if (hb and hb != upd) else ""
            hb_ref = hb or rec.get("updated_at") or ""
            hb_warn = ""
            if nid in vms_meta:
                hb_age_h = None
                if hb_ref:
                    try:
                        hb_age_h = max(0.0, (now_ts - datetime.fromisoformat(hb_ref.replace("Z", "+00:00")).timestamp()) / 3600.0)
                    except Exception:
                        hb_age_h = None
                if hb_age_h is None or hb_age_h > 12.0:
                    hb_warn = f" | 🔴 心跳失联({'>12h' if hb_age_h is not None else '无记录'})"
                elif hb_age_h > 7.0:
                    hb_warn = f" | 🟡 心跳偏久({hb_age_h:.1f}h)"
            nic_info = merged_nic_nodes.get(nid)
            nic_str = ""
            bad_wal_warn = ""
            eff_bad_wal = (
                int((nic_info or {}).get("bad_wal_count") or 0)
                if nid in ssh_health_results
                else _resolve_effective_bad_wal(rec, nic_info)
            )
            if eff_bad_wal > 0:
                bad_wal_warn = f" | ⚠️ WAL .bad={eff_bad_wal}"
            if nic_info and nic_info.get("net_total_bytes", 0) > 0:
                net_tot = nic_info["net_total_bytes"]
                is_cached_only = nid not in display_nic_map
                snap_sb = nic_info.get("singbox_total_bytes")
                ratio_den = int(snap_sb) if snap_sb is not None else n_tot
                cache_tag = " [沿用上次快照]" if is_cached_only else (" [仅本轮只读]" if nid in readonly_ext_nic_map else "")
                is_ext_nic = nic_info.get("source") in ("ssh_proc_net_dev", "metrics_proc_net_dev")
                boot_ts_val = int(nic_info.get("boot_ts") or 0)
                needs_baseline = is_ext_nic and (not nic_info.get("month_baselined")) and (boot_ts_val <= 0 or boot_ts_val < month_start_ts)
                if needs_baseline:
                    nic_str = f" | 网卡 {_format_traffic_bytes(net_tot)} · 待基准校准{cache_tag}"
                elif ratio_den >= 10 * 1024 * 1024:
                    ratio = net_tot / (2.0 * ratio_den)
                    r_icon = "🟢" if ratio <= 1.25 else ("🟡" if ratio <= 1.45 else "🔴")
                    d_nodes = (nic_delta_ref_obj or {}).get("nodes") if isinstance(nic_delta_ref_obj, dict) else None
                    recent_info = _compute_recent_loss_ratio(
                        (d_nodes or {}).get(nid) if isinstance(d_nodes, dict) else None,
                        month_key,
                        net_tot,
                        ratio_den,
                        str(nic_info.get("captured_at") or now_utc_iso),
                    )
                    if recent_info:
                        rec_r, win_lbl, _, _ = recent_info
                        rec_icon = "🟢" if rec_r <= 1.25 else ("🟡" if rec_r <= 1.45 else "🔴")
                        nic_str = f" | 网卡 {_format_traffic_bytes(net_tot)} · 月累计 {ratio:.2f}× {r_icon} · 近{win_lbl} {rec_r:.2f}× {rec_icon}{cache_tag}"
                    else:
                        nic_str = f" | 网卡 {_format_traffic_bytes(net_tot)} · 损耗比 {ratio:.2f}× {r_icon}{cache_tag}"
                else:
                    nic_str = f" | 网卡 {_format_traffic_bytes(net_tot)}{cache_tag}"
            print(
                f"  📡 节点 {vms_meta.get(nid, nid)} ({nid}): 本月总计 {_format_traffic_bytes(n_tot)} "
                f"(↑ {_format_traffic_bytes(n_up)} / ↓ {_format_traffic_bytes(n_dn)}){nic_str}{bad_wal_warn}{hb_warn} | 最后上报: {upd}{hb_str}"
            )
        if merged_nic_nodes:
            if no_write:
                print(f"  🔒 严格只读模式 (--no-write): 已跳过写入网卡快照 ({storage_banner})")
            elif not prev_nic_read_ok:
                print(
                    f"  ⚠️ 跳过写入网卡快照: 读取历史快照失败 (HTTP {pn_code})，"
                    "为防止抹除外部节点月度基线已 Fail-Closed 保护。"
                )
            else:
                # 仅按节点独立写入本轮实际采样且读取历史健康的节点，绝不覆盖读取失败或未采样的外部节点
                bl_map = snap_payload.get("external_month_baselines") or {}
                raw_targets = list(merged_nic_nodes.keys()) if (reset_traffic and reset_traffic.lower() == "all") else list(vm_nic_map.keys())
                write_targets = [wnid for wnid in raw_targets if wnid not in per_nic_read_failed]
                skipped_failed = [wnid for wnid in raw_targets if wnid in per_nic_read_failed]
                if skipped_failed:
                    print(f"  ⚠️ 已跳过历史快照读取异常的节点以保护月度基线: {', '.join(skipped_failed)}")
                ok_cnt = 0
                for wnid in write_targets:
                    sn_obj = merged_nic_nodes.get(wnid)
                    if not isinstance(sn_obj, dict):
                        continue
                    node_ok = True
                    if kv_enabled:
                        per_doc = {
                            "month": month_key,
                            "node_id": wnid,
                            "updated_at": now_utc_iso,
                            "snapshot": sn_obj,
                        }
                        if wnid in bl_map:
                            per_doc["baseline"] = bl_map[wnid]
                        wsc, _ = _cf_kv_put_json(f"nic:node:{wnid}", per_doc)
                        if wsc != 200:
                            node_ok = False
                    if d1_write:
                        try:
                            _cf_d1_upsert_nic_snapshot(wnid, month_key, sn_obj, bl_map.get(wnid), now_utc_iso)
                        except Exception as d1_exc:
                            node_ok = False
                            print(f"  ⚠️ 节点 {wnid} D1 网卡快照同步失败: {d1_exc}")
                    if node_ok:
                        ok_cnt += 1
                preserved_cnt = sum(1 for k in merged_nic_nodes if k not in vm_nic_map)
                pres_note = f"（外部节点 {preserved_cnt} 台独立保留，零写冲突）" if preserved_cnt > 0 else ""
                if ok_cnt == len(write_targets) and write_targets:
                    print(f"  🔄 已按节点独立同步 {ok_cnt} 台物理网卡快照 ({storage_banner}){pres_note}")
                elif write_targets:
                    print(f"  ⚠️ 同步物理网卡快照部分失败 ({ok_cnt}/{len(write_targets)} 成功)")
                if d1_write and write_targets:
                    try:
                        ref_nodes = dict((nic_delta_ref_obj or {}).get("nodes") or {}) if isinstance(nic_delta_ref_obj, dict) else {}
                        for wnid in write_targets:
                            sn_obj = merged_nic_nodes.get(wnid)
                            if not isinstance(sn_obj, dict) or int(sn_obj.get("net_total_bytes") or 0) <= 0:
                                continue
                            sb_tot_w = int(sn_obj.get("singbox_total_bytes") or 0)
                            if sb_tot_w <= 0:
                                continue
                            ref_nodes[wnid] = _update_nic_delta_ref_entry(
                                ref_nodes.get(wnid),
                                month_key,
                                int(sn_obj.get("net_total_bytes") or 0),
                                sb_tot_w,
                                str(sn_obj.get("captured_at") or now_utc_iso),
                            )
                        if ref_nodes:
                            _cf_d1_upsert_portal_doc(
                                NIC_DELTA_REF_DOC_KEY,
                                {"nodes": ref_nodes, "updated_at": now_utc_iso},
                                now_utc_iso,
                            )
                    except Exception as ref_exc:
                        print(f"  ℹ️ 近期损耗比参考点更新跳过: {ref_exc}")
        for pid, pcfg in relay_pools.items():
            pu = pool_usage.get(pid) or {"up": 0, "down": 0, "by_exit": {}}
            quota_gb = float(pcfg.get("quota_gb") or 100)
            quota_bytes = quota_gb * (1024 ** 3)
            off_month = str(pcfg.get("offset_month") or "").strip()
            eff_cycle_month = pool_cycle_starts[pid][:7] if pid in pool_cycle_starts else month_key
            eff_offset = int(pcfg.get("offset_bytes") or 0) if (not off_month or off_month == month_key or off_month == eff_cycle_month) else 0
            used_bytes = pu["up"] + pu["down"] + eff_offset
            remain_bytes = max(0.0, quota_bytes - used_bytes)
            exit_parts = [
                f"{et}:{_format_traffic_bytes(eu + ed)}"
                for et, (eu, ed) in pu["by_exit"].items()
                if (eu + ed) > 0
            ]
            exit_str = f" | 分地区: {', '.join(exit_parts)}" if exit_parts else ""
            print(
                f"  🌐 共享池 [{pcfg.get('label', pid)}]: 已用 {_format_traffic_bytes(used_bytes)} / {quota_gb:.0f} GB "
                f"(剩余 {_format_traffic_bytes(remain_bytes)} · 每月{int(pcfg.get('reset_day') or 1)}号重置){exit_str}"
            )
        print("-" * 70)

    stale_sub_alerts = []
    for tk, label in sorted_wl:
        tk_masked = _mask_secret(tk, 4, 2)
        uid = (accounts.get(tk) or {}).get("uid", "")
        uid_tag = f"[{uid}] " if uid else ""
        ut = user_traffic.get(uid) or {"up": 0, "down": 0, "by_node": {}, "by_pool": {}}
        u_total = ut["up"] + ut["down"]
        node_parts = [
            f"{display_node_labels.get(nid, nid)}:{_format_traffic_bytes(u + d)}"
            for nid, (u, d) in sorted(ut["by_node"].items())
            if (u + d) > 0
        ]
        for pid, (pu_u, pu_d) in sorted((ut.get("by_pool") or {}).items()):
            if (pu_u + pu_d) > 0:
                p_lbl = (relay_pools.get(pid) or {}).get("label") or pid
                node_parts.append(f"{p_lbl}:{_format_traffic_bytes(pu_u + pu_d)}")
        node_str = f" | 分项: {', '.join(node_parts)}" if node_parts else ""
        traffic_line = (
            f"      └─ 本月流量: {_format_traffic_bytes(u_total)} "
            f"(↑ {_format_traffic_bytes(ut['up'])} / ↓ {_format_traffic_bytes(ut['down'])}){node_str}"
        )

        sub_code, sub_body = sub_results[tk]
        sub_meta = None
        if sub_code == 200:
            try:
                parsed_sm = json.loads(sub_body)
                if isinstance(parsed_sm, dict):
                    sub_meta = parsed_sm
            except Exception:
                sub_meta = None

        code, body = tok_results[tk]
        stats = None
        if code == 200:
            try:
                parsed_st = json.loads(body)
                if isinstance(parsed_st, dict):
                    stats = parsed_st
            except Exception:
                stats = None

        def _parse_iso_ts(iso_s: str) -> float:
            if not iso_s:
                return 0.0
            try:
                return datetime.fromisoformat(str(iso_s).replace("Z", "+00:00")).timestamp()
            except Exception:
                return 0.0

        raw_sub_iso_a = (sub_meta or {}).get("last_sub_at") or ""
        raw_sub_ua_a = (sub_meta or {}).get("last_sub_ua") or ""
        sub_iso_a = raw_sub_iso_a if (raw_sub_iso_a and (not raw_sub_ua_a or is_proxy_client_ua(raw_sub_ua_a))) else ""
        raw_sub_iso_b = (stats or {}).get("last_sub_at") or ""
        raw_sub_ua_b = (stats or {}).get("last_sub_ua") or ""
        sub_iso_b = raw_sub_iso_b if (raw_sub_iso_b and (not raw_sub_ua_b or is_proxy_client_ua(raw_sub_ua_b))) else ""
        sub_ts_a = _parse_iso_ts(sub_iso_a)
        sub_ts_b = _parse_iso_ts(sub_iso_b)
        last_sub_ts = max(sub_ts_a, sub_ts_b)
        last_sub_iso = sub_iso_a if sub_ts_a >= sub_ts_b else sub_iso_b
        last_sub_ua = raw_sub_ua_a if (sub_iso_a and sub_ts_a >= sub_ts_b) else (raw_sub_ua_b if sub_iso_b else "")
        ua_hint = _format_cli_ua_hint(last_sub_ua)
        ua_keys = list(((stats or {}).get("uas") or {}).keys())
        all_client_uas = bool(ua_keys) and all(is_proxy_client_ua(u) for u in ua_keys)
        client_ip_ts = 0.0
        for ip_info in ((stats or {}).get("ips") or {}).values():
            if isinstance(ip_info, dict) and is_proxy_client_ua(ip_info.get("ua") or ""):
                client_ip_ts = max(client_ip_ts, _parse_iso_ts(ip_info.get("last_seen") or ""))
        last_seen_ts = _parse_iso_ts((stats or {}).get("last_seen") or "")
        if last_sub_ts > 0:
            effective_sub_ts = last_sub_ts
        elif client_ip_ts > 0:
            effective_sub_ts = client_ip_ts
        elif all_client_uas:
            effective_sub_ts = last_seen_ts
        else:
            effective_sub_ts = 0.0
        is_stale_sub = (u_total >= 100 * 1024 * 1024) and (
            not effective_sub_ts or (latest_cl_ts > 0 and effective_sub_ts < latest_cl_ts)
        )
        stale_flag = ""
        if is_stale_sub:
            stale_flag = f" [⚠️ 待刷新订阅{' (早于 ' + latest_cl_date + ')' if (effective_sub_ts and latest_cl_date) else ' (无拉取记录)'}]"
            stale_sub_alerts.append(f"{uid or label} ({_format_traffic_bytes(u_total)})")
        sub_line = (
            f"      └─ 订阅拉取: {last_sub_iso}" + (f" ({ua_hint})" if ua_hint else "")
            if last_sub_iso
            else ""
        )

        if code == 404:
            print(f"🟢 {uid_tag}{label:<14} ({tk_masked}) | 24h: 0 IP/0段 | 累计 0 次 | 未访问/已重置{stale_flag}")
            print(traffic_line)
            if sub_line:
                print(sub_line)
            continue
        if code != 200:
            print(f"⚠️ {uid_tag}{label:<14} ({tk_masked}) | KV 读取失败: HTTP {code}{stale_flag}")
            print(traffic_line)
            if sub_line:
                print(sub_line)
            continue
        if stats is None:
            print(f"⚠️ {uid_tag}{label:<14} ({tk_masked}) | KV 内容非合法 JSON，已跳过{stale_flag}")
            print(traffic_line)
            if sub_line:
                print(sub_line)
            continue
        count = stats.get("count", 0)
        ips = stats.get("ips") or {}
        last_seen = stats.get("last_seen", "N/A")

        parsed_entries = []
        for ip, info in ips.items():
            ts = _parse_iso_ts(info.get("last_seen") or "")
            parsed_entries.append((ts, ip, info))
        parsed_entries.sort(key=lambda x: x[0], reverse=True)

        ips_24h = [x for x in parsed_entries if x[0] > 0 and (now_ts - x[0]) <= 86400]
        ips_7d = [x for x in parsed_entries if x[0] > 0 and (now_ts - x[0]) <= 7 * 86400]
        subnets_24h = len({_subnet_prefix(x[1]) for x in ips_24h})
        non_cn_7d = [
            x for x in ips_7d
            if str(x[2].get("country", "XX")).upper() not in ("", "CN", "XX")
        ]

        if len(ips_24h) >= 8 or subnets_24h >= 6 or len(non_cn_7d) >= 3:
            risk = "🔴 极高危"
        elif len(ips_24h) >= 5 or subnets_24h >= 4 or len(non_cn_7d) >= 1:
            risk = "🟡 重点关注"
        else:
            risk = "🟢 正常自用"

        ip_summary = ", ".join(
            f"{ip}({info.get('country', 'CN')}:{info.get('count', 0)})"
            for _, ip, info in parsed_entries[:5]
        )
        if len(parsed_entries) > 5:
            ip_summary += f" ...共{len(parsed_entries)}个"
        extra_flag = f" [含7d境外IP:{non_cn_7d[0][2].get('country')}]" if non_cn_7d else ""
        print(
            f"{risk} {uid_tag}{label:<12} ({tk_masked}) | 24h: {len(ips_24h)} IP/{subnets_24h}段 | "
            f"7d: {len(ips_7d)} IP | 累计 {count} 次{extra_flag}{stale_flag} | 最后活跃: {last_seen}"
        )
        print(traffic_line)
        if sub_line:
            print(sub_line)
        if ip_summary:
            print(f"      └─ 来源 IP: {ip_summary}")

    if stale_sub_alerts:
        print(f"⚠️ 高流量待刷新订阅预警: {', '.join(stale_sub_alerts)}（建议提醒更新订阅以切至最新 BBR/分流基线）")

    # 巡检 D1 / PORTAL_KV 是否存在已脱离白名单的孤儿访问记录
    if d1_primary and d1_orphan_hashes:
        short_hashes = ", ".join(f"{h[:10]}..." for h in d1_orphan_hashes)
        print(f"⚠️ 检测到 {len(d1_orphan_hashes)} 条 D1 孤儿 token_hash 记录 (不在白名单): {short_hashes}")
        print("   建议执行: python narwhal_cli.py audit --reset-kv all")
    if kv_enabled:
        if kv_list_err or sub_list_err:
            print(f"⚠️ 孤儿 KV 键扫描失败 (token={kv_list_err}, submeta={sub_list_err})")
        else:
            expected_keys = {f"token:{tk}" for tk in whitelist}
            expected_sub_keys = {f"submeta:{tk}" for tk in whitelist}
            orphans = sorted(k for k in (live_kv_keys or []) if k not in expected_keys)
            sub_orphans = sorted(k for k in (live_sub_keys or []) if k not in expected_sub_keys)
            all_orphans = orphans + sub_orphans
            if all_orphans:
                masked_orphans = ", ".join(_mask_kv_token_key(k) for k in all_orphans)
                print(f"⚠️ 检测到 {len(all_orphans)} 条 PORTAL_KV 孤儿记录 (不在白名单): {masked_orphans}")
                print("   建议执行: python narwhal_cli.py audit --reset-kv all")
            elif not d1_orphan_hashes:
                d1_note = f", D1 token_hash {d1_total_token_rows} 条" if d1_primary else ""
                print(
                    f"🟢 存储卫生检查通过 ({storage_banner}): KV token {len(live_kv_keys or [])} 条, "
                    f"submeta {len(live_sub_keys or [])} 条{d1_note}（零孤儿）, 流量节点键 {len(node_ids)} 条"
                )
    elif not d1_orphan_hashes:
        print(f"🟢 D1 存储卫生检查通过: token_hash {d1_total_token_rows} 条（零孤儿）, 流量节点 {len(node_ids)} 台")
    print("=" * 70)
