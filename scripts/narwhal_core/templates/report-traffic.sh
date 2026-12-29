#!/bin/sh
# Zero-daemon 30-min per-user traffic delta reporter for sing-box v2ray_api -> Cloudflare sub-portal (v1.7)
# Kernel flock (8s collect-only wait) + strict Protobuf decode + universal bad_wal + GRPC_OK heartbeat guard + optional external NIC snapshot + 3s replay pacing
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

QUIET=0
FORCE_HB=0
COLLECT_ONLY=0
LOCK_WAIT_STEPS=16
while [ "$#" -gt 0 ]; do
    case "$1" in
        --quiet) QUIET=1 ;;
        --heartbeat) FORCE_HB=1 ;;
        --collect-only) COLLECT_ONLY=1 ;;
        --wait-lock)
            shift
            if [ "$#" -gt 0 ]; then
                case "$1" in
                    ''|*[!0-9]*) ;;
                    *) LOCK_WAIT_STEPS=$(( $1 * 2 )) ;;
                esac
            fi
            ;;
    esac
    shift
done

sleep_half() {
    sleep 0.5 2>/dev/null || sleep 1
}

log_msg() {
    [ "$QUIET" -eq 0 ] && printf '%s\n' "$1" || true
}

ENV_FILE="/etc/sing-box/report.env"
LEGACY_PENDING_FILE="/var/lib/sing-box/traffic_pending.tsv"
PENDING_DIR="/var/lib/sing-box/pending"
HB_FILE="/var/lib/sing-box/last_heartbeat_ts"
HB_INTERVAL=21000
LOCK_FILE="/var/lib/sing-box/.report.lock"
COLLECT_LOCK_FILE="/var/lib/sing-box/.collect.lock"
LOCK_DIR="/tmp/report-traffic.lock"
COLLECT_LOCK_DIR="/tmp/report-traffic-collect.lock"

[ -r "$ENV_FILE" ] || exit 0
# shellcheck disable=SC1090
. "$ENV_FILE"

[ -n "${REPORT_URL:-}" ] && [ -n "${NODE_ID:-}" ] && [ -n "${REPORT_SECRET:-}" ] || exit 0

# 前置依赖校验，杜绝在缺少 od/awk/openssl 时调用 QueryStats(reset=true) 造成清零丢流量
for _bin in curl od awk openssl; do
    if ! command -v "$_bin" >/dev/null 2>&1; then
        log_msg "[WARN] Missing required tool: $_bin"
        exit 0
    fi
done

SB_ALIVE=0
if pidof sing-box >/dev/null 2>&1 || pgrep -x sing-box >/dev/null 2>&1; then
    SB_ALIVE=1
fi
HAS_PRE_PENDING=0
if [ -s "$LEGACY_PENDING_FILE" ]; then
    HAS_PRE_PENDING=1
elif [ -d "$PENDING_DIR" ]; then
    for _bf in "$PENDING_DIR"/*.batch; do
        [ -f "$_bf" ] || continue
        HAS_PRE_PENDING=1
        break
    done
fi
if [ "$COLLECT_ONLY" -eq 1 ]; then
    [ "$SB_ALIVE" -eq 1 ] || exit 0
else
    [ "$SB_ALIVE" -eq 1 ] || [ "$HAS_PRE_PENDING" -eq 1 ] || exit 0
fi

mkdir -p /var/lib/sing-box "$PENDING_DIR"
chmod 700 /var/lib/sing-box "$PENDING_DIR" 2>/dev/null || true

# 双锁解耦：采集锁 (.collect.lock) 仅包裹本地 gRPC QueryStats + WAL .batch 落盘（耗时 <3s），
# 确保 ExecStop / stop_pre (--collect-only) 绝不被慢速外网 30s 重放锁 (.report.lock) 阻塞丢流量！
LOCK_OWNED=0
COLLECT_LOCK_OWNED=0
HAS_FLOCK=0
if command -v flock >/dev/null 2>&1; then
    HAS_FLOCK=1
fi
CLEANED=0
COLLECT_ACQUIRED=0
if [ "$HAS_FLOCK" -eq 1 ]; then
    (umask 077; : >> "$COLLECT_LOCK_FILE")
    exec 8<>"$COLLECT_LOCK_FILE"
    _c_max_wait="$LOCK_WAIT_STEPS"
    [ "$COLLECT_ONLY" -eq 0 ] && _c_max_wait=6
    _waited=0
    while ! flock -n 8; do
        if [ "$_waited" -lt "$_c_max_wait" ]; then
            _waited=$((_waited + 1))
            sleep_half
        else
            break
        fi
    done
    if [ "$_waited" -lt "$_c_max_wait" ] || flock -n 8; then
        COLLECT_ACQUIRED=1
    elif [ "$COLLECT_ONLY" -eq 1 ]; then
        exit 0
    fi
else
    acquire_collect_lock() {
        if mkdir "$COLLECT_LOCK_DIR" 2>/dev/null; then
            printf '%s\n' "$$" > "$COLLECT_LOCK_DIR/pid" 2>/dev/null || true
            COLLECT_LOCK_OWNED=1
            return 0
        fi
        return 1
    }
    _c_max_wait="$LOCK_WAIT_STEPS"
    [ "$COLLECT_ONLY" -eq 0 ] && _c_max_wait=6
    _waited=0
    while ! acquire_collect_lock; do
        now_s=$(date -u +%s)
        lock_m=$(stat -c %Y "$COLLECT_LOCK_DIR" 2>/dev/null || echo "$now_s")
        if [ $((now_s - lock_m)) -gt 60 ]; then
            _c_stale="${COLLECT_LOCK_DIR}.stale.$$"
            if mv "$COLLECT_LOCK_DIR" "$_c_stale" 2>/dev/null; then
                rm -rf "$_c_stale" 2>/dev/null || true
            fi
            acquire_collect_lock && break
        fi
        if [ "$_waited" -lt "$_c_max_wait" ]; then
            _waited=$((_waited + 1))
            sleep_half
        else
            break
        fi
    done
    if [ "$COLLECT_LOCK_OWNED" -eq 1 ]; then
        COLLECT_ACQUIRED=1
    elif [ "$COLLECT_ONLY" -eq 1 ]; then
        exit 0
    fi
fi

release_collect_lock() {
    if [ "$HAS_FLOCK" -eq 1 ]; then
        flock -u 8 2>/dev/null || true
    elif [ "$COLLECT_LOCK_OWNED" -eq 1 ]; then
        rm -f "$COLLECT_LOCK_DIR/pid" 2>/dev/null || true
        rmdir "$COLLECT_LOCK_DIR" 2>/dev/null || true
        COLLECT_LOCK_OWNED=0
    fi
}

TMP_REQ="/tmp/rt_$$.req"
TMP_HDR="/tmp/rt_$$.hdr"
TMP_BIN="/tmp/rt_$$.bin"
TMP_HEX="/tmp/rt_$$.hex"
TMP_TSV="/tmp/rt_$$.tsv"
TMP_OUT="/tmp/rt_$$.out"
ACTIVE_WAL_TMP=""
cleanup() {
    [ "$CLEANED" -eq 1 ] && return 0
    CLEANED=1
    rm -f "$TMP_REQ" "$TMP_HDR" "$TMP_BIN" "$TMP_HEX" "$TMP_TSV" "$TMP_OUT"
    [ -n "$ACTIVE_WAL_TMP" ] && rm -f "$ACTIVE_WAL_TMP" 2>/dev/null || true
    release_collect_lock
    if [ "$LOCK_OWNED" -eq 1 ]; then
        rm -f "$LOCK_DIR/pid" 2>/dev/null || true
        rmdir "$LOCK_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# Migrate legacy traffic_pending.tsv (if any) into WAL batch directory
if [ "$COLLECT_ACQUIRED" -eq 1 ] && [ -s "$LEGACY_PENDING_FILE" ]; then
    LEGACY_JSON=$(awk -F '\t' '
    BEGIN { first = 1 }
    NF >= 3 && $1 ~ /^[A-Za-z0-9_.-]{1,32}$/ && (($2 + 0) > 0 || ($3 + 0) > 0) {
        if (!first) printf ","
        printf "\"%s\":{\"up\":%.0f,\"down\":%.0f}", $1, $2 + 0, $3 + 0
        first = 0
    }
    ' "$LEGACY_PENDING_FILE")
    if [ -n "$LEGACY_JSON" ]; then
        L_RID="${NODE_ID}-$(date -u +%s)-legacy-$$"
        ACTIVE_WAL_TMP="${PENDING_DIR}/${L_RID}.tmp"
        (umask 077; printf '%s\n' "$LEGACY_JSON" > "$ACTIVE_WAL_TMP" && mv "$ACTIVE_WAL_TMP" "${PENDING_DIR}/${L_RID}.batch")
        ACTIVE_WAL_TMP=""
    fi
    rm -f "$LEGACY_PENDING_FILE"
fi

GRPC_OK=0
if [ "$COLLECT_ACQUIRED" -eq 1 ] && [ "$SB_ALIVE" -eq 1 ]; then
    GRPC_TIMEOUT=6
    [ "$COLLECT_ONLY" -eq 1 ] && GRPC_TIMEOUT=3
    # gRPC 5-byte frame header (len=2) + Protobuf QueryStatsRequest { reset: true (tag 0x10, val 0x01) }
    printf '\000\000\000\000\002\020\001' > "$TMP_REQ"

    if curl -sS --max-time "$GRPC_TIMEOUT" --http2-prior-knowledge \
        -D "$TMP_HDR" -o "$TMP_BIN" \
        -H "Content-Type: application/grpc" -H "TE: trailers" \
        --data-binary @"$TMP_REQ" \
        "http://127.0.0.1:10085/v2ray.core.app.stats.command.StatsService/QueryStats"; then
        LAST_GRPC_ST=$(tr -d '\r' < "$TMP_HDR" | awk 'tolower($0) ~ /^grpc-status:/ {val=$0} END {print val}')
        if tr -d '\r' < "$TMP_HDR" | grep -qi "^HTTP/2 200" && \
           ( [ -z "$LAST_GRPC_ST" ] || printf '%s\n' "$LAST_GRPC_ST" | grep -qi "^grpc-status:[[:space:]]*0[[:space:]]*$" ); then
            # Decode gRPC Protobuf QueryStatsResponse via pure POSIX od + awk (explicit exit status check, no pipefail dependency)
            if od -An -v -tx1 "$TMP_BIN" > "$TMP_HEX" && awk '
function hex2dec(h,   i, c, v, res) {
    res = 0
    for (i = 1; i <= length(h); i++) {
        c = substr(h, i, 1)
        v = index("0123456789abcdef", tolower(c)) - 1
        if (v < 0) return -1
        res = res * 16 + v
    }
    return res
}
function read_varint(end_pos,   val, mult, byte_v, steps) {
    val = 0
    mult = 1
    steps = 0
    while (pos <= end_pos && steps < 10) {
        byte_v = b[pos++]
        steps++
        if (steps == 10 && byte_v > 1) return -1
        val += (byte_v % 128) * mult
        if (byte_v < 128) return val
        mult *= 128
    }
    return -1
}
function skip_field(wt, end_pos,   slen) {
    if (wt == 0) {
        if (read_varint(end_pos) < 0) return -1
    } else if (wt == 1) {
        if (pos + 7 > end_pos) return -1
        pos += 8
    } else if (wt == 2) {
        slen = read_varint(end_pos)
        if (slen < 0 || pos + slen - 1 > end_pos) return -1
        pos += slen
    } else if (wt == 5) {
        if (pos + 3 > end_pos) return -1
        pos += 4
    } else {
        return -1
    }
    return 0
}
{
    for (i = 1; i <= NF; i++) {
        hv = hex2dec($i)
        if (hv < 0) exit 1
        n++
        b[n] = hv
    }
}
END {
    if (n < 5) exit 1
    pos = 1
    while (pos <= n) {
        if (pos + 4 > n) exit 1
        comp = b[pos++]
        if (comp != 0) exit 1
        flen = ((b[pos] * 256 + b[pos+1]) * 256 + b[pos+2]) * 256 + b[pos+3]
        pos += 4
        if (flen < 0 || pos + flen - 1 > n) exit 1
        fend = pos + flen - 1
        while (pos <= fend) {
            tag = read_varint(fend)
            if (tag <= 0) exit 1
            fn = int(tag / 8)
            wt = tag % 8
            if (fn == 1 && wt == 2) {
                mlen = read_varint(fend)
                if (mlen < 0 || pos + mlen - 1 > fend) exit 1
                mend = pos + mlen - 1
                sname = ""
                sval = 0
                while (pos <= mend) {
                    stag = read_varint(mend)
                    if (stag <= 0) exit 1
                    sfn = int(stag / 8)
                    swt = stag % 8
                    if (sfn == 1 && swt == 2) {
                        slen = read_varint(mend)
                        if (slen < 0 || pos + slen - 1 > mend) exit 1
                        send = pos + slen - 1
                        while (pos <= send) {
                            sname = sname sprintf("%c", b[pos++])
                        }
                    } else if (sfn == 2 && swt == 0) {
                        sval = read_varint(mend)
                        if (sval < 0) exit 1
                    } else {
                        if (skip_field(swt, mend) < 0) exit 1
                    }
                }
                if (sval > 0 && sval < 1e15 && sname ~ /^user>>>[A-Za-z0-9_.-]+>>>traffic>>>(uplink|downlink)$/) {
                    split(sname, sp, ">>>")
                    uid = sp[2]
                    dir = sp[4]
                    if (length(uid) <= 32) {
                        if (dir == "uplink") up[uid] += sval
                        else if (dir == "downlink") dn[uid] += sval
                        seen[uid] = 1
                    }
                }
            } else {
                if (skip_field(wt, fend) < 0) exit 1
            }
        }
        pos = fend + 1
    }

    for (u in seen) {
        if ((up[u] + 0) > 0 || (dn[u] + 0) > 0) {
            printf "%s\t%.0f\t%.0f\n", u, up[u] + 0, dn[u] + 0
        }
    }
}
' "$TMP_HEX" > "$TMP_TSV"; then
                GRPC_OK=1
            else
                : > "$TMP_TSV"
                log_msg "[WARN] gRPC QueryStats Protobuf decode failed"
            fi
        else
            log_msg "[WARN] gRPC QueryStats non-200 or non-zero grpc-status"
        fi
    else
        log_msg "[WARN] gRPC QueryStats request failed"
    fi
fi

# WAL: persist new delta batch atomically BEFORE network POST so crash/OOM never loses reset stats
if [ -s "$TMP_TSV" ]; then
    USERS_JSON=$(awk -F '\t' '
    BEGIN { first = 1 }
    NF >= 3 && $1 ~ /^[A-Za-z0-9_.-]{1,32}$/ {
        if (!first) printf ","
        printf "\"%s\":{\"up\":%s,\"down\":%s}", $1, $2, $3
        first = 0
    }
    ' "$TMP_TSV")
    if [ -n "$USERS_JSON" ]; then
        RAND_HEX=$(openssl rand -hex 3 2>/dev/null || echo "000000")
        NEW_RID="${NODE_ID}-$(date -u +%s)-$$-${RAND_HEX}"
        ACTIVE_WAL_TMP="${PENDING_DIR}/${NEW_RID}.tmp"
        (umask 077; printf '%s\n' "$USERS_JSON" > "$ACTIVE_WAL_TMP" && mv "$ACTIVE_WAL_TMP" "${PENDING_DIR}/${NEW_RID}.batch")
        ACTIVE_WAL_TMP=""
    fi
fi

# Fast WAL-only mode for ExecStop / stop_pre: flush stats to disk without blocking on network replay
release_collect_lock
if [ "$COLLECT_ONLY" -eq 1 ]; then
    exit 0
fi

# Acquire non-blocking network report/flush lock (.report.lock) so concurrent cron runs never duplicate POSTs
if [ "$HAS_FLOCK" -eq 1 ]; then
    (umask 077; : >> "$LOCK_FILE")
    exec 9<>"$LOCK_FILE"
    flock -n 9 || exit 0
else
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
        LOCK_OWNED=1
    else
        now_s=$(date -u +%s)
        lock_m=$(stat -c %Y "$LOCK_DIR" 2>/dev/null || echo "$now_s")
        lock_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
        pid_alive=0
        case "$lock_pid" in
            ''|*[!0-9]*) pid_alive=0 ;;
            *)
                if kill -0 "$lock_pid" 2>/dev/null; then
                    if [ -r "/proc/${lock_pid}/cmdline" ] && tr '\0' ' ' < "/proc/${lock_pid}/cmdline" 2>/dev/null | grep -q "report-traffic"; then
                        pid_alive=1
                    fi
                fi
                ;;
        esac
        if [ "$pid_alive" -eq 0 ] && [ $((now_s - lock_m)) -gt 300 ]; then
            stale_dir="${LOCK_DIR}.stale.$$"
            if mv "$LOCK_DIR" "$stale_dir" 2>/dev/null; then
                rm -rf "$stale_dir" 2>/dev/null || true
            fi
            if mkdir "$LOCK_DIR" 2>/dev/null; then
                printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
                LOCK_OWNED=1
            else
                exit 0
            fi
        else
            exit 0
        fi
    fi
fi

# Universal .bad WAL quarantine count (reported by ALL nodes so /admin closes the loop for Narwhal & external nodes alike)
collect_bad_wal_count() {
    _bad_cnt=$(find "$PENDING_DIR" -maxdepth 1 -name '*.bad' 2>/dev/null | wc -l | tr -d ' ')
    case "$_bad_cnt" in ''|*[!0-9]*) _bad_cnt=0 ;; esac
    printf '%s' "$_bad_cnt"
}

# Compute immutable container/OS boot epoch from kernel task_struct (/proc/stat btime + /proc/1/stat starttime / CLK_TCK);
# never rely primarily on `stat -c %Y /proc/1` because Linux procfs re-instantiates /proc/1 mtime to current_time() after dcache eviction.
compute_immutable_boot_ts() {
    _bt=$(awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null || true)
    _hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
    case "$_hz" in ''|*[!0-9]*|0) _hz=100 ;; esac
    _tk_sec=$(awk -v hz="$_hz" '{sub(/^.*\)[[:space:]]*/, ""); if ($20 ~ /^[0-9]+$/ && hz > 0) printf "%.0f", int(($20 + 0) / hz); exit}' /proc/1/stat 2>/dev/null || true)
    _b_res=0
    case "${_bt}:${_tk_sec}" in
        ''|*[!0-9:]*) ;;
        *)
            if [ -n "$_bt" ] && [ -n "$_tk_sec" ] && [ "$_bt" -gt 0 ]; then
                _b_res=$(( _bt + _tk_sec ))
            fi
            ;;
    esac
    if [ "$_b_res" -le 0 ]; then
        _up=$(awk '{print int($1); exit}' /proc/uptime 2>/dev/null || true)
        _now_b=$(date -u +%s 2>/dev/null || true)
        case "${_up}:${_now_b}" in
            ''|*[!0-9:]*) ;;
            *)
                if [ -n "$_up" ] && [ -n "$_now_b" ] && [ "$_now_b" -gt "$_up" ]; then
                    _b_res=$(( _now_b - _up ))
                fi
                ;;
        esac
    fi
    if [ "$_b_res" -le 0 ]; then
        _b_res=$(stat -c %Y /proc/1 2>/dev/null || echo 0)
        case "$_b_res" in ''|*[!0-9]*) _b_res=0 ;; esac
    fi
    printf '%s' "$_b_res"
}

# Optional lightweight physical NIC & memory snapshot for non-Narwhal external nodes (REPORT_NIC=1 in report.env)
collect_nic_frag() {
    [ "${REPORT_NIC:-0}" = "1" ] || return 0
    _nic_line=$(awk 'NR>2 {gsub(/:/, " "); if ($1!="" && $1!~/^(lo|wg|tun|tap|docker|veth|br-|virbr|cni|flannel|tailscale)/) {rx+=$2; tx+=$10}} END {printf "%.0f %.0f", rx+0, tx+0}' /proc/net/dev 2>/dev/null || true)
    _rx=$(printf '%s' "$_nic_line" | awk '{print $1}')
    _tx=$(printf '%s' "$_nic_line" | awk '{print $2}')
    case "${_rx}:${_tx}" in
        ''|*[!0-9:]*) return 0 ;;
    esac
    [ -n "$_rx" ] && [ -n "$_tx" ] || return 0
    _boot=$(compute_immutable_boot_ts)
    case "$_boot" in ''|*[!0-9]*) _boot=0 ;; esac
    _mem_line=$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END {tot=int((t+512)/1024); used=(t>=a)?int((t-a+512)/1024):0; printf "%d %d", used, tot}' /proc/meminfo 2>/dev/null || echo "0 0")
    _m_used=$(printf '%s' "$_mem_line" | awk '{print $1}')
    _m_tot=$(printf '%s' "$_mem_line" | awk '{print $2}')
    if [ -r /sys/fs/cgroup/memory.max ] && [ -r /sys/fs/cgroup/memory.current ]; then
        _cg_max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max)
        _cg_cur=$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0)
        _cg_anon=$(awk '$1=="anon"{print $2}' /sys/fs/cgroup/memory.stat 2>/dev/null || echo "")
        case "${_cg_max}:${_cg_cur}" in
            ''|*[!0-9:]*) ;;
            *)
                _cg_tot=$(( (_cg_max + 524288) / 1048576 ))
                _cg_used=$(( (_cg_cur + 524288) / 1048576 ))
                case "$_cg_anon" in
                    ''|*[!0-9]*) ;;
                    *)
                        if [ "$_cg_anon" -gt 0 ]; then
                            _cg_used=$(( (_cg_anon + 524288) / 1048576 ))
                        fi
                        ;;
                esac
                if [ "$_cg_tot" -gt 0 ] && { [ "$_m_tot" -eq 0 ] || [ "$_cg_tot" -lt "$_m_tot" ]; }; then
                    _m_tot="$_cg_tot"
                    _m_used="$_cg_used"
                fi
                ;;
        esac
    fi
    case "${_m_used}:${_m_tot}" in ''|*[!0-9:]*) _m_used=0; _m_tot=0 ;; esac
    _bad_cnt=$(collect_bad_wal_count)
    printf ',"nic":{"rx":%s,"tx":%s,"boot_ts":%s,"ram_used_mb":%s,"ram_total_mb":%s,"bad_wal":%s}' "$_rx" "$_tx" "$_boot" "$_m_used" "$_m_tot" "$_bad_cnt"
}

# Idle skip: no pending batches -> zero network/KV overhead unless 6h heartbeat due (requires GRPC_OK=1!)
TOTAL_BATCHES=0
if [ -d "$PENDING_DIR" ]; then
    for bf in "$PENDING_DIR"/*.batch; do
        [ -f "$bf" ] || continue
        TOTAL_BATCHES=$((TOTAL_BATCHES + 1))
    done
fi
if [ "$TOTAL_BATCHES" -eq 0 ]; then
    if [ "$SB_ALIVE" -ne 1 ] || [ "$GRPC_OK" -ne 1 ]; then
        log_msg "[SKIP] sing-box not running or gRPC unavailable; skipping idle heartbeat"
        exit 0
    fi
    NOW_EPOCH=$(date -u +%s)
    LAST_HB=$(cat "$HB_FILE" 2>/dev/null || echo 0)
    case "$LAST_HB" in ''|*[!0-9]*) LAST_HB=0 ;; esac
    if [ "$FORCE_HB" -eq 1 ] || [ $((NOW_EPOCH - LAST_HB)) -ge "$HB_INTERVAL" ]; then
        TS="$NOW_EPOCH"
        HB_RAND=$(openssl rand -hex 3 2>/dev/null || echo "000000")
        HB_RID="${NODE_ID}-${TS}-hb-${HB_RAND}"
        BAD_WAL_CNT=$(collect_bad_wal_count)
        NIC_FRAG=$(collect_nic_frag)
        PAYLOAD="{\"node_id\":\"${NODE_ID}\",\"report_id\":\"${HB_RID}\",\"heartbeat\":true,\"ts\":${TS},\"bad_wal\":${BAD_WAL_CNT},\"users\":{}${NIC_FRAG}}"
        SIG=$(printf '%s.%s.%s' "$NODE_ID" "$TS" "$PAYLOAD" | openssl dgst -sha256 -hmac "$REPORT_SECRET" | awk '{print $NF}')
        HTTP_CODE=$(curl -sS --max-time 15 -o "$TMP_OUT" -w "%{http_code}" \
            -A "Narwhal-Metrics/1.7" \
            -X POST \
            -H "Content-Type: application/json" \
            -H "X-Node-Id: ${NODE_ID}" \
            -H "X-Timestamp: ${TS}" \
            -H "X-Signature: ${SIG}" \
            --data-binary "$PAYLOAD" \
            "$REPORT_URL" 2>/dev/null || true)
        HTTP_CODE=$(printf '%s' "$HTTP_CODE" | tr -cd '0-9' | tail -c 3)
        [ -n "$HTTP_CODE" ] || HTTP_CODE="000"
        if [ "$HTTP_CODE" = "200" ] && grep -Eq '"ok":[[:space:]]*true' "$TMP_OUT" 2>/dev/null; then
            (umask 077; printf '%s\n' "$NOW_EPOCH" > "$HB_FILE")
            log_msg "[HB] Idle heartbeat reported (HTTP 200)"
        else
            log_msg "[WARN] Idle heartbeat failed (HTTP ${HTTP_CODE})"
        fi
    else
        log_msg "[SKIP] Idle (zero traffic delta)"
    fi
    exit 0
fi

# Flush pending batches sequentially with stable report_id, paced 3s apart to stay safely below CF KV 1 write/sec limit
FLUSHED_CNT=0
SEEN_IDX=0
MAX_FLUSH_PER_RUN=10
for bf in "$PENDING_DIR"/*.batch; do
    [ -f "$bf" ] || continue
    SEEN_IDX=$((SEEN_IDX + 1))
    if [ "$FLUSHED_CNT" -ge "$MAX_FLUSH_PER_RUN" ]; then
        log_msg "[INFO] Reached per-run flush cap (${MAX_FLUSH_PER_RUN}), remaining batches deferred to next run"
        break
    fi
    BATCH_USERS=$(cat "$bf" 2>/dev/null || true)
    if [ -z "$BATCH_USERS" ]; then
        rm -f "$bf"
        continue
    fi
    [ "$FLUSHED_CNT" -gt 0 ] && sleep 3
    RID=$(basename "$bf" .batch)
    TS=$(date -u +%s)
    # Extract original collection epoch from WAL filename (<NODE_ID>-<EPOCH>-...) for accurate offline replay bucketing
    RID_REST="${RID#${NODE_ID}-}"
    COLLECTED_TS="${RID_REST%%-*}"
    case "$COLLECTED_TS" in ''|*[!0-9]*) COLLECTED_TS=$(stat -c %Y "$bf" 2>/dev/null || echo "$TS") ;; esac
    case "$COLLECTED_TS" in ''|*[!0-9]*) COLLECTED_TS="$TS" ;; esac
    BAD_WAL_CNT=$(collect_bad_wal_count)
    NIC_FRAG=""
    # Attach NIC snapshot only on the final batch when backlog clears in this run so singbox_total_bytes aligns at same instant
    if [ "$TOTAL_BATCHES" -le "$MAX_FLUSH_PER_RUN" ] && [ "$SEEN_IDX" -eq "$TOTAL_BATCHES" ]; then
        NIC_FRAG=$(collect_nic_frag)
    fi
    SB_ALIVE_FRAG=""
    [ "$SB_ALIVE" -eq 0 ] && SB_ALIVE_FRAG=',"sb_alive":false'
    PAYLOAD="{\"node_id\":\"${NODE_ID}\",\"report_id\":\"${RID}\",\"ts\":${TS},\"collected_at\":${COLLECTED_TS}${SB_ALIVE_FRAG},\"bad_wal\":${BAD_WAL_CNT},\"users\":{${BATCH_USERS}}${NIC_FRAG}}"
    SIG=$(printf '%s.%s.%s' "$NODE_ID" "$TS" "$PAYLOAD" | openssl dgst -sha256 -hmac "$REPORT_SECRET" | awk '{print $NF}')

    HTTP_CODE=$(curl -sS --max-time 15 -o "$TMP_OUT" -w "%{http_code}" \
        -A "Narwhal-Metrics/1.7" \
        -X POST \
        -H "Content-Type: application/json" \
        -H "X-Node-Id: ${NODE_ID}" \
        -H "X-Timestamp: ${TS}" \
        -H "X-Signature: ${SIG}" \
        --data-binary "$PAYLOAD" \
        "$REPORT_URL" 2>/dev/null || true)
    HTTP_CODE=$(printf '%s' "$HTTP_CODE" | tr -cd '0-9' | tail -c 3)
    [ -n "$HTTP_CODE" ] || HTTP_CODE="000"

    if [ "$HTTP_CODE" = "200" ] && grep -Eq '"ok":[[:space:]]*true' "$TMP_OUT" 2>/dev/null; then
        rm -f "$bf"
        FLUSHED_CNT=$((FLUSHED_CNT + 1))
        if [ "$SB_ALIVE" -eq 1 ] && [ "$GRPC_OK" -eq 1 ]; then
            (umask 077; printf '%s\n' "$TS" > "$HB_FILE")
        fi
        log_msg "[OK] Reported traffic batch (HTTP 200): $PAYLOAD"
    elif [ "$HTTP_CODE" = "400" ] && grep -Eq '"ok":[[:space:]]*false' "$TMP_OUT" 2>/dev/null; then
        mv -f "$bf" "${bf}.bad" 2>/dev/null || rm -f "$bf"
        FLUSHED_CNT=$((FLUSHED_CNT + 1))
        log_msg "[WARN] Permanent Worker HTTP 400 on WAL batch ${RID}, quarantined to .bad to prevent head-of-line blocking"
    else
        log_msg "[WARN] Report failed (HTTP ${HTTP_CODE}), retained WAL batch ${RID} in $PENDING_DIR for next 30m"
        break
    fi
done
