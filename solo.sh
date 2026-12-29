#!/bin/sh
# ==============================================================================
# Sharizilla-NatNet Solo — 极简无依赖单机一键脚本 (POSIX sh)
# 适用: Alpine (BusyBox ash) / Debian / Ubuntu / CentOS (amd64 & arm64)
# 定位: 免域名 / 免 Cloudflare / 免 Python，30 秒单机体验 Hysteria2 / VLESS-Reality / AnyTLS
#       需要「换机不换订阅 + 一人一密 + 跨国链式 + CF 私有门户」请使用完整版 natnet.py
# 用法:
#   curl -fsSL https://raw.githubusercontent.com/Sharizilla/Sharizilla-NatNet/main/solo.sh -o /tmp/solo.sh && sh /tmp/solo.sh
#   装完后可随时输入 `natnet-solo` 唤出管理菜单
# ==============================================================================

set -eu

REPO="${NATNET_SOLO_REPO:-Sharizilla/Sharizilla-NatNet}"
DEFAULT_VER="${NATNET_SOLO_VERSION:-v1.14.12}"
INSTALL_BIN="/usr/local/bin/sing-box-solo"
SELF_CMD="/usr/local/bin/natnet-solo"
CFG_DIR="/etc/natnet-solo"
CFG_FILE="${CFG_DIR}/config.json"
META_FILE="${CFG_DIR}/meta.env"
CERT_FILE="${CFG_DIR}/cert.pem"
KEY_FILE="${CFG_DIR}/key.pem"
LOG_FILE="/var/log/natnet-solo.log"
PID_FILE="/var/run/natnet-solo.pid"
OPENRC_FILE="/etc/init.d/natnet-solo"
SYSTEMD_FILE="/etc/systemd/system/natnet-solo.service"
WORK_DIR="/var/lib/natnet-solo"

say() { printf '%s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die() { printf '[Error] %s\n' "$*" >&2; exit 1; }

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        die "请使用 root 权限运行本脚本（如 sudo sh solo.sh）。"
    fi
}

read_tty() {
    _prompt="$1"
    _default="${2:-}"
    if [ -n "$_default" ]; then
        printf '%s [%s]: ' "$_prompt" "$_default" >&2
    else
        printf '%s: ' "$_prompt" >&2
    fi
    if [ -t 0 ]; then
        IFS= read -r _ans || _ans=""
    elif ( : < /dev/tty ) 2>/dev/null; then
        IFS= read -r _ans < /dev/tty || _ans=""
    else
        IFS= read -r _ans || _ans=""
    fi
    _ans="$(printf '%s' "$_ans" | tr -d '\r')"
    if [ -z "$_ans" ]; then
        printf '%s' "$_default"
    else
        printf '%s' "$_ans"
    fi
}

pause_tty() {
    printf '\n按回车键返回菜单...' >&2
    if [ -t 0 ]; then
        IFS= read -r _ || true
    elif ( : < /dev/tty ) 2>/dev/null; then
        IFS= read -r _ < /dev/tty || true
    fi
}

detect_arch() {
    _m="$(uname -m)"
    case "$_m" in
        x86_64|amd64) printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        *) die "暂不支持的 CPU 架构: $_m（仅支持 amd64 / arm64）" ;;
    esac
}

detect_init() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        printf 'systemd'
    elif command -v rc-service >/dev/null 2>&1 && [ -d /etc/init.d ]; then
        printf 'openrc'
    else
        printf 'nohup'
    fi
}

http_get_stdout() {
    _url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 6 --max-time 15 "$_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- -T 15 "$_url"
    else
        return 1
    fi
}

http_download() {
    _url="$1"
    _dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --progress-bar --connect-timeout 10 --max-time 180 -o "$_dst" "$_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 180 -O "$_dst" "$_url"
    else
        die "未检测到 curl 或 wget，请先安装其中之一。"
    fi
}

ensure_deps() {
    _need_pkgs=""
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || _need_pkgs="${_need_pkgs} curl"
    command -v openssl >/dev/null 2>&1 || _need_pkgs="${_need_pkgs} openssl"
    command -v tar >/dev/null 2>&1 || _need_pkgs="${_need_pkgs} tar"
    [ -d /etc/ssl/certs ] || _need_pkgs="${_need_pkgs} ca-certificates"
    if [ -n "$_need_pkgs" ]; then
        if command -v apk >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            apk add --no-cache $_need_pkgs >/dev/null
        elif command -v apt-get >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            apt-get update -qq && apt-get install -y -qq $_need_pkgs >/dev/null
        elif command -v yum >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            yum install -y -q $_need_pkgs >/dev/null
        fi
    fi
    command -v openssl >/dev/null 2>&1 || die "缺少 openssl，请手动安装后再试。"
    command -v tar >/dev/null 2>&1 || die "缺少 tar，请手动安装后再试。"
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        die "缺少 curl 或 wget，请手动安装后再试。"
    fi
}

calc_sha256() {
    _f="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$_f" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$_f" | awk '{print tolower($NF)}'
    else
        die "缺少 sha256sum 或 openssl，无法校验内核完整性。"
    fi
}

rand_hex() {
    _bytes="${1:-12}"
    openssl rand -hex "$_bytes"
}

rand_uuid() {
    if [ -r /proc/sys/kernel/random/uuid ]; then
        cat /proc/sys/kernel/random/uuid
    else
        "$INSTALL_BIN" generate uuid
    fi
}

detect_public_ip() {
    _ip=""
    for _u in "https://api.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
        _ip="$(http_get_stdout "$_u" 2>/dev/null | tr -d ' \r\n' || true)"
        case "$_ip" in
            *.*.*.*) printf '%s' "$_ip"; return 0 ;;
        esac
    done
    printf ''
}

calc_gomemlimit() {
    _mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || printf '131072')"
    _mem_mb="$(( _mem_kb / 1024 ))"
    if [ "$_mem_mb" -le 100 ]; then
        _lim=48; _gc=50
    elif [ "$_mem_mb" -le 160 ]; then
        _lim=64; _gc=60
    elif [ "$_mem_mb" -le 320 ]; then
        _lim=160; _gc=80
    else
        _lim=256; _gc=100
    fi
    printf '%s %s' "$_lim" "$_gc"
}

is_valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

is_valid_host() {
    printf '%s' "$1" | grep -Eq '^[]A-Za-z0-9._:[-]+$'
}

is_valid_hop() {
    _hval="$1"
    printf '%s' "$_hval" | grep -Eq '^[0-9]+(-[0-9]+|,[0-9]+)*$' || return 1
    _old_ifs="$IFS"
    IFS=','
    for _tok in $_hval; do
        case "$_tok" in
            *-*)
                _a="${_tok%-*}"
                _b="${_tok#*-}"
                case "$_a" in ''|*[!0-9]*) IFS="$_old_ifs"; return 1 ;; esac
                case "$_b" in ''|*[!0-9]*) IFS="$_old_ifs"; return 1 ;; esac
                [ "$_a" -ge 1 ] && [ "$_a" -le 65535 ] && [ "$_b" -ge 1 ] && [ "$_b" -le 65535 ] && [ "$_a" -lt "$_b" ] || { IFS="$_old_ifs"; return 1; }
                ;;
            *)
                [ "$_tok" -ge 1 ] && [ "$_tok" -le 65535 ] || { IFS="$_old_ifs"; return 1; }
                ;;
        esac
    done
    IFS="$_old_ifs"
    return 0
}

format_uri_host() {
    case "$1" in
        \[*\]) printf '%s' "$1" ;;
        *:*) printf '[%s]' "$1" ;;
        *) printf '%s' "$1" ;;
    esac
}

is_valid_hostname() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
}

install_self_shortcut() {
    if [ -f "$0" ] && [ "$0" != "$SELF_CMD" ]; then
        case "$0" in
            /dev/*) ;;
            *)
                cp "$0" "$SELF_CMD" 2>/dev/null || true
                chmod 700 "$SELF_CMD" 2>/dev/null || true
                ;;
        esac
    fi
}

install_singbox_lite() {
    _ver="${1:-$DEFAULT_VER}"
    _force="${2:-0}"
    if [ "$_force" -eq 0 ] && [ -x "$INSTALL_BIN" ]; then
        _cur="$("$INSTALL_BIN" version 2>/dev/null | head -n 1 || true)"
        case "$_cur" in
            *"version ${_ver#v} "*|*"version ${_ver#v}")
                say "[=] 已安装 sing-box-lite ($_cur)，跳过下载。"
                return 0
                ;;
        esac
    fi

    _arch="$(detect_arch)"
    _tar_name="sing-box-linux-${_arch}.tar.gz"
    _bin_name="sing-box-linux-${_arch}"
    _base="https://github.com/${REPO}/releases/download/${_ver}"
    _tmp="$(mktemp -d /tmp/natnet-solo.XXXXXX)"
    trap 'rm -rf "$_tmp"' EXIT INT TERM

    say "[+] 下载 sing-box-lite ${_ver} (${_arch})..."
    http_download "${_base}/SHA256SUMS.txt" "${_tmp}/SHA256SUMS.txt"
    http_download "${_base}/${_tar_name}" "${_tmp}/${_tar_name}"

    _exp_tar="$(awk -v f="$_tar_name" '$2==f || $2=="*"f {print tolower($1)}' "${_tmp}/SHA256SUMS.txt")"
    [ -n "$_exp_tar" ] || die "SHA256SUMS.txt 中未找到 ${_tar_name} 的校验值。"
    _act_tar="$(calc_sha256 "${_tmp}/${_tar_name}")"
    [ "$_act_tar" = "$_exp_tar" ] || die "压缩包 SHA256 校验失败！预期: $_exp_tar 实际: $_act_tar"

    tar -C "$_tmp" -xzf "${_tmp}/${_tar_name}"
    [ -f "${_tmp}/sing-box" ] || die "压缩包内未找到 sing-box 二进制。"

    _exp_bin="$(awk -v f="$_bin_name" '$2==f || $2=="*"f {print tolower($1)}' "${_tmp}/SHA256SUMS.txt")"
    if [ -n "$_exp_bin" ]; then
        _act_bin="$(calc_sha256 "${_tmp}/sing-box")"
        [ "$_act_bin" = "$_exp_bin" ] || die "二进制 SHA256 校验失败！"
    fi

    chmod 755 "${_tmp}/sing-box"
    mv "${_tmp}/sing-box" "${INSTALL_BIN}.tmp"
    mv "${INSTALL_BIN}.tmp" "$INSTALL_BIN"
    rm -rf "$_tmp"
    trap - EXIT INT TERM
    say "[+] 内核安装成功 (SHA256 已校验): $("$INSTALL_BIN" version | head -n 1)"
}

gen_self_signed_cert() {
    _sni="$1"
    mkdir -p "$CFG_DIR"
    openssl ecparam -name prime256v1 -genkey -noout -out "$KEY_FILE"
    openssl req -x509 -new -key "$KEY_FILE" -out "$CERT_FILE" -subj "/CN=${_sni}" -days 3650 >/dev/null 2>&1
    chmod 600 "$KEY_FILE"
    chmod 644 "$CERT_FILE"
    openssl x509 -in "$CERT_FILE" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr 'A-F' 'a-f'
}

write_service_and_start() {
    mkdir -p "$WORK_DIR" "$(dirname "$LOG_FILE")"
    "$INSTALL_BIN" check -c "$CFG_FILE" || die "生成的配置未通过 sing-box check 校验。"

    set -- $(calc_gomemlimit)
    _gomem="$1"
    _gogc="$2"
    _init="$(detect_init)"

    if [ "$_init" = "systemd" ]; then
        cat > "$SYSTEMD_FILE" <<EOF
[Unit]
Description=Sharizilla-NatNet Solo (sing-box-lite)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=GOMEMLIMIT=${_gomem}MiB
Environment=GOGC=${_gogc}
ExecStart=${INSTALL_BIN} run --disable-color -D ${WORK_DIR} -c ${CFG_FILE}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable natnet-solo >/dev/null 2>&1 || true
        systemctl restart natnet-solo
        say "[+] 已通过 systemd 启动 natnet-solo (GOMEMLIMIT=${_gomem}MiB, GOGC=${_gogc})"
    elif [ "$_init" = "openrc" ]; then
        cat > "$OPENRC_FILE" <<EOF
#!/sbin/openrc-run
name=\$RC_SVCNAME
description="Sharizilla-NatNet Solo (sing-box-lite)"
supervisor="supervise-daemon"
command="${INSTALL_BIN}"
command_args="run --disable-color -D ${WORK_DIR} -c ${CFG_FILE}"
export GOMEMLIMIT="${_gomem}MiB"
export GOGC="${_gogc}"
depend() {
    after net dns
}
EOF
        chmod 755 "$OPENRC_FILE"
        rc-update add natnet-solo default >/dev/null 2>&1 || true
        rc-service natnet-solo restart || rc-service natnet-solo start
        say "[+] 已通过 OpenRC 启动 natnet-solo (GOMEMLIMIT=${_gomem}MiB, GOGC=${_gogc})"
    else
        svc_stop_nohup
        GOMEMLIMIT="${_gomem}MiB" GOGC="$_gogc" nohup "$INSTALL_BIN" run --disable-color -D "$WORK_DIR" -c "$CFG_FILE" >>"$LOG_FILE" 2>&1 &
        echo "$!" > "$PID_FILE"
        say "[+] 未检测到 systemd/OpenRC，已通过 nohup 后台启动 (PID=$!, GOMEMLIMIT=${_gomem}MiB)"
    fi
}

svc_stop_nohup() {
    if [ -f "$PID_FILE" ]; then
        _pid="$(cat "$PID_FILE" 2>/dev/null || true)"
        if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
            kill "$_pid" 2>/dev/null || true
            sleep 1
            kill -9 "$_pid" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
}

svc_control() {
    _act="$1"
    _init="$(detect_init)"
    if [ "$_init" = "systemd" ] && [ -f "$SYSTEMD_FILE" ]; then
        systemctl "$_act" natnet-solo
    elif [ "$_init" = "openrc" ] && [ -f "$OPENRC_FILE" ]; then
        rc-service natnet-solo "$_act"
    else
        case "$_act" in
            start|restart) write_service_and_start ;;
            stop) svc_stop_nohup; say "[+] 已停止 natnet-solo。" ;;
            status)
                if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE" 2>/dev/null || echo 0)" 2>/dev/null; then
                    say "[运行中] PID=$(cat "$PID_FILE")"
                else
                    say "[未运行]"
                fi
                ;;
        esac
    fi
}

try_setup_hy2_hop_iptables() {
    _listen_port="$1"
    _hop_range="$2"
    [ -n "$_hop_range" ] || return 0
    case "$_hop_range" in
        *,*)
            warn "离散逗号端口 (${_hop_range}) 默认按宿主机 DNAT 透传处理，跳过本机 iptables REDIRECT。"
            return 0
            ;;
    esac
    _ipt_range="$(printf '%s' "$_hop_range" | tr '-' ':')"
    if command -v iptables >/dev/null 2>&1; then
        if iptables -t nat -C PREROUTING -p udp --dport "$_ipt_range" -j REDIRECT --to-ports "$_listen_port" >/dev/null 2>&1; then
            say "[=] iptables UDP 跳跃规则已存在 (${_hop_range} -> ${_listen_port})。"
        elif iptables -t nat -A PREROUTING -p udp --dport "$_ipt_range" -j REDIRECT --to-ports "$_listen_port" >/dev/null 2>&1; then
            say "[+] 已添加 iptables UDP 跳跃重定向 (${_hop_range} -> ${_listen_port})。"
            say "    提示: 若服务器重启，请按发行版保存 iptables 规则或重新运行 natnet-solo。"
        else
            warn "当前容器无权写 iptables（纯 NAT 小鸡常见）；若宿主机已把 ${_hop_range} DNAT 到 ${_listen_port} 则无需处理。"
        fi
    else
        warn "未检测到 iptables；若宿主机已做多对一 DNAT 则客户端 mport 跳跃可直接生效。"
    fi
}

show_node_info() {
    [ -f "$META_FILE" ] || { warn "尚未部署任何节点，请先在菜单选择 1 / 2 / 3。"; return 0; }
    # shellcheck disable=SC1090
    . "$META_FILE"
    _ext_port="${EXT_PORT:-$PORT}"
    _mtype="${MACHINE_TYPE:-vps}"
    say ""
    say "=================================================================="
    say " 🎉 当前单机节点信息 (${MODE})"
    say "=================================================================="
    say " 地址    : ${HOST}"
    if [ "$_ext_port" != "$PORT" ]; then
        say " 外网端口: ${_ext_port}  (客户端连接用)"
        say " 监听端口: ${PORT}  (容器内监听)"
    else
        say " 端口    : ${PORT}"
    fi
    _uri_host="$(format_uri_host "$HOST")"
    if [ "$MODE" = "hysteria2" ]; then
        say " SNI     : ${SNI}"
        say " 密码    : ${SECRET}"
        [ -n "${MPORT:-}" ] && say " 跳跃    : ${MPORT}"
        [ -n "${PIN:-}" ] && say " 证书指纹: ${PIN}"
        _q="sni=${SNI}&insecure=0"
        if [ -n "${PIN:-}" ]; then
            _q="${_q}&pinSHA256=${PIN}"
        else
            _q="sni=${SNI}&insecure=1"
        fi
        [ -n "${MPORT:-}" ] && _q="${_q}&mport=${MPORT}"
        say ""
        say " 🔗 通用分享链接 (v2rayN / Shadowrocket / NekoBox / Mihomo):"
        say " hysteria2://${SECRET}@${_uri_host}:${_ext_port}?${_q}#NatNet-Solo-Hy2"
        say ""
        say " 提示: 若旧客户端不支持 pinSHA256，可将链接中的 insecure=0 改为 insecure=1。"
    elif [ "$MODE" = "vless-reality" ]; then
        say " SNI     : ${SNI}"
        say " UUID    : ${SECRET}"
        say " PBK     : ${PBK}"
        say " SID     : ${SID}"
        say ""
        say " 🔗 通用分享链接 (v2rayN / Shadowrocket / NekoBox / Mihomo):"
        say " vless://${SECRET}@${_uri_host}:${_ext_port}?encryption=none&security=reality&sni=${SNI}&fp=chrome&pbk=${PBK}&sid=${SID}&type=tcp&flow=xtls-rprx-vision#NatNet-Solo-Reality"
    elif [ "$MODE" = "anytls" ]; then
        say " SNI     : ${SNI}"
        say " 密码    : ${SECRET}"
        [ -n "${PIN:-}" ] && say " 证书指纹: ${PIN}"
        _aq="sni=${SNI}&fp=chrome"
        if [ -n "${PIN:-}" ]; then
            _aq="${_aq}&insecure=0&pinSHA256=${PIN}"
        else
            _aq="${_aq}&insecure=1"
        fi
        say ""
        say " 🔗 通用分享链接 (sing-box / Mihomo / Shadowrocket):"
        say " anytls://${SECRET}@${_uri_host}:${_ext_port}?${_aq}#NatNet-Solo-AnyTLS"
    fi
    say ""
    if [ "$_mtype" = "nat" ]; then
        say " 🩺 连不上？NAT 小鸡 3 秒自查:"
        say "   1. 核对面板「端口映射表」里 ${_ext_port} 是否已转发至容器内 ${PORT}"
        say "   2. 核对协议是否选对 (Hy2 必须是 UDP；Reality / AnyTLS 必须是 TCP)"
        say "   3. 核对上方地址是否为面板显示的「入向公网 IP」(部分 NAT 出站≠入站)"
    else
        say " 🩺 连不上？3 秒自查:"
        say "   1. 若开启了 ufw / firewalld / 云安全组，请放行端口 ${_ext_port}"
        say "   2. Hy2 请放行 UDP（含跳跃端口段）；Reality / AnyTLS 请放行 TCP"
    fi
    say ""
    say " 快捷管理命令: natnet-solo"
    say " 新手端口与选机指南: https://github.com/${REPO}/blob/main/docs/BUYING_GUIDE.md"
    say " 想要「换机不换订阅 + 一人一密 + 跨国链式 + CF 私有门户」?"
    say " 项目主页: https://github.com/${REPO}"
    say "=================================================================="
}

prompt_machine_type() {
    say "" >&2
    say " 请先选择你的机器类型（影响端口填法）:" >&2
    say "   1. 独立公网 IP VPS（全端口开放，默认用 8443/443/8444 最省心）" >&2
    say "   2. 共享 IP NAT 小鸡（仅面板分配端口可用，支持 1:1 或异端口转发）" >&2
    _mt="$(read_tty "请输入编号 (1/2)" "1")"
    if [ "$_mt" = "2" ]; then
        printf 'nat'
    else
        printf 'vps'
    fi
}

prompt_host() {
    _mtype="${1:-vps}"
    _guess="$(detect_public_ip)"
    if [ "$_mtype" = "nat" ]; then
        say " [提示] 部分 NAT 机出站 IP 与面板入口 IP 不同，请务必以商家面板显示的公网连接 IP 为准。" >&2
        _h="$(read_tty "面板显示的对外入口 IP / 域名" "$_guess")"
    else
        _h="$(read_tty "对外连接公网 IP / 域名" "$_guess")"
    fi
    [ -n "$_h" ] || die "公网地址不能为空。"
    is_valid_host "$_h" || die "非法公网地址: $_h"
    printf '%s' "$_h"
}

prompt_ports() {
    _mtype="$1"
    _proto_name="$2"
    _proto_l4="$3"
    _vps_default="$4"
    if [ "$_mtype" = "nat" ]; then
        say "" >&2
        say " [NAT 端口提示] 请打开商家面板「端口映射 / 转发」查看可用的 ${_proto_l4} 端口:" >&2
        say "   • 1:1 同端口（如 41001 -> 41001）：外网与内网都填 41001" >&2
        say "   • 异端口转发（如 外网 35704 -> 内网 8443）：外网填 35704，监听填 8443" >&2
        _ext="$(read_tty "${_proto_name} 外网可用 ${_proto_l4} 端口 (必填，客户端连接用)" "")"
        is_valid_port "$_ext" || die "NAT 模式下必须填写有效的外网 ${_proto_l4} 端口 (1-65535)。"
        _in="$(read_tty "${_proto_name} 容器内监听端口 (1:1 同端口直接回车)" "$_ext")"
        is_valid_port "$_in" || die "非法监听端口: $_in"
        printf '%s %s' "$_ext" "$_in"
    else
        _p="$(read_tty "${_proto_name} 监听 ${_proto_l4} 端口 (防火墙/安全组需放行)" "$_vps_default")"
        is_valid_port "$_p" || die "非法端口: $_p"
        printf '%s %s' "$_p" "$_p"
    fi
}

deploy_hy2() {
    ensure_deps
    install_singbox_lite "$DEFAULT_VER" 0
    _mtype="$(prompt_machine_type)"
    _host="$(prompt_host "$_mtype")"
    _ports="$(prompt_ports "$_mtype" "Hysteria2" "UDP" "8443")"
    set -- $_ports
    [ "$#" -eq 2 ] || die "端口参数解析失败，请重新运行。"
    _ext_port="$1"
    _port="$2"
    if [ "$_mtype" = "nat" ]; then
        say ""
        say " [提示] 端口跳跃前提：你已在面板把多个外网 UDP 端口都转发到容器内 ${_port}。"
        say "        若只有 1 个可用 UDP 端口，或不确定是否支持多对一转发，直接回车留空最稳！"
        _hop="$(read_tty "可选：外网 UDP 跳跃端口范围 (如 41001,41002 或 41001-41010，留空=单端口)" "")"
    else
        _hop="$(read_tty "可选：端口跳跃范围 (如 30000-30500，将自动尝试 iptables 转发，留空=单端口)" "")"
    fi
    if [ -n "$_hop" ]; then
        is_valid_hop "$_hop" || die "非法端口跳跃格式: $_hop"
    fi
    _sni="$(read_tty "TLS 伪装 SNI 域名" "bing.com")"
    is_valid_hostname "$_sni" || die "非法 SNI 域名: $_sni"
    _pw="$(rand_hex 12)"

    _pin="$(gen_self_signed_cert "$_sni")"
    mkdir -p "$CFG_DIR"
    cat > "$CFG_FILE" <<EOF
{
  "log": {"level": "warn", "timestamp": true, "output": "${LOG_FILE}"},
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "::",
      "listen_port": ${_port},
      "users": [{"name": "solo", "password": "${_pw}"}],
      "tls": {
        "enabled": true,
        "server_name": "${_sni}",
        "certificate_path": "${CERT_FILE}",
        "key_path": "${KEY_FILE}"
      },
      "masquerade": "https://${_sni}"
    }
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [
      {"ip_is_private": true, "action": "reject"},
      {"action": "sniff", "timeout": "300ms"},
      {"protocol": "bittorrent", "action": "reject"}
    ]
  }
}
EOF
    chmod 600 "$CFG_FILE"
    cat > "$META_FILE" <<EOF
MODE="hysteria2"
MACHINE_TYPE="${_mtype}"
HOST="${_host}"
EXT_PORT="${_ext_port}"
PORT="${_port}"
SNI="${_sni}"
SECRET="${_pw}"
PIN="${_pin}"
MPORT="${_hop}"
EOF
    chmod 600 "$META_FILE"
    write_service_and_start
    [ -n "$_hop" ] && try_setup_hy2_hop_iptables "$_port" "$_hop"
    install_self_shortcut
    show_node_info
}

deploy_reality() {
    ensure_deps
    install_singbox_lite "$DEFAULT_VER" 0
    _mtype="$(prompt_machine_type)"
    _host="$(prompt_host "$_mtype")"
    _ports="$(prompt_ports "$_mtype" "VLESS-Reality" "TCP" "443")"
    set -- $_ports
    [ "$#" -eq 2 ] || die "端口参数解析失败，请重新运行。"
    _ext_port="$1"
    _port="$2"
    _sni="$(read_tty "Reality 伪装 SNI 域名" "itunes.apple.com")"
    is_valid_hostname "$_sni" || die "非法 SNI 域名: $_sni"

    _uuid="$(rand_uuid)"
    _sid="$(rand_hex 8)"
    _kp="$("$INSTALL_BIN" generate reality-keypair)"
    _priv="$(printf '%s\n' "$_kp" | awk '/PrivateKey:/ {print $2}')"
    _pbk="$(printf '%s\n' "$_kp" | awk '/PublicKey:/ {print $2}')"
    [ -n "$_priv" ] && [ -n "$_pbk" ] || die "生成 Reality 密钥对失败。"

    mkdir -p "$CFG_DIR"
    cat > "$CFG_FILE" <<EOF
{
  "log": {"level": "warn", "timestamp": true, "output": "${LOG_FILE}"},
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": ${_port},
      "tcp_fast_open": true,
      "tcp_keep_alive_interval": "15s",
      "users": [{"name": "solo", "uuid": "${_uuid}", "flow": "xtls-rprx-vision"}],
      "tls": {
        "enabled": true,
        "server_name": "${_sni}",
        "reality": {
          "enabled": true,
          "handshake": {"server": "${_sni}", "server_port": 443},
          "private_key": "${_priv}",
          "short_id": ["${_sid}"]
        }
      }
    }
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [
      {"ip_is_private": true, "action": "reject"},
      {"action": "sniff", "timeout": "300ms"},
      {"protocol": "bittorrent", "action": "reject"}
    ]
  }
}
EOF
    chmod 600 "$CFG_FILE"
    cat > "$META_FILE" <<EOF
MODE="vless-reality"
MACHINE_TYPE="${_mtype}"
HOST="${_host}"
EXT_PORT="${_ext_port}"
PORT="${_port}"
SNI="${_sni}"
SECRET="${_uuid}"
PBK="${_pbk}"
SID="${_sid}"
EOF
    chmod 600 "$META_FILE"
    write_service_and_start
    install_self_shortcut
    show_node_info
}

deploy_anytls() {
    ensure_deps
    install_singbox_lite "$DEFAULT_VER" 0
    _mtype="$(prompt_machine_type)"
    _host="$(prompt_host "$_mtype")"
    _ports="$(prompt_ports "$_mtype" "AnyTLS" "TCP" "8444")"
    set -- $_ports
    [ "$#" -eq 2 ] || die "端口参数解析失败，请重新运行。"
    _ext_port="$1"
    _port="$2"
    _sni="$(read_tty "TLS 伪装 SNI 域名" "bing.com")"
    is_valid_hostname "$_sni" || die "非法 SNI 域名: $_sni"
    _pw="$(rand_hex 12)"

    _pin="$(gen_self_signed_cert "$_sni")"
    mkdir -p "$CFG_DIR"
    cat > "$CFG_FILE" <<EOF
{
  "log": {"level": "warn", "timestamp": true, "output": "${LOG_FILE}"},
  "inbounds": [
    {
      "type": "anytls",
      "tag": "anytls-in",
      "listen": "::",
      "listen_port": ${_port},
      "tcp_fast_open": true,
      "tcp_keep_alive_interval": "15s",
      "users": [{"name": "solo", "password": "${_pw}"}],
      "tls": {
        "enabled": true,
        "server_name": "${_sni}",
        "certificate_path": "${CERT_FILE}",
        "key_path": "${KEY_FILE}"
      }
    }
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [
      {"ip_is_private": true, "action": "reject"},
      {"action": "sniff", "timeout": "300ms"},
      {"protocol": "bittorrent", "action": "reject"}
    ]
  }
}
EOF
    chmod 600 "$CFG_FILE"
    cat > "$META_FILE" <<EOF
MODE="anytls"
MACHINE_TYPE="${_mtype}"
HOST="${_host}"
EXT_PORT="${_ext_port}"
PORT="${_port}"
SNI="${_sni}"
SECRET="${_pw}"
PIN="${_pin}"
EOF
    chmod 600 "$META_FILE"
    write_service_and_start
    install_self_shortcut
    show_node_info
}

uninstall_all() {
    _ans="$(read_tty "确认彻底卸载 natnet-solo 及配置文件? (y/N)" "n")"
    case "$_ans" in
        y|Y|yes|YES) ;;
        *) say "已取消。"; return 0 ;;
    esac
    if command -v systemctl >/dev/null 2>&1 && [ -f "$SYSTEMD_FILE" ]; then
        systemctl stop natnet-solo 2>/dev/null || true
        systemctl disable natnet-solo 2>/dev/null || true
        rm -f "$SYSTEMD_FILE"
        systemctl daemon-reload 2>/dev/null || true
    fi
    if command -v rc-service >/dev/null 2>&1 && [ -f "$OPENRC_FILE" ]; then
        rc-service natnet-solo stop 2>/dev/null || true
        rc-update del natnet-solo default 2>/dev/null || true
        rm -f "$OPENRC_FILE"
    fi
    if [ -f "$META_FILE" ] && command -v iptables >/dev/null 2>&1; then
        _u_mport="$(sed -n 's/^MPORT="\(.*\)"$/\1/p' "$META_FILE" 2>/dev/null | head -n 1 || true)"
        _u_port="$(sed -n 's/^PORT="\(.*\)"$/\1/p' "$META_FILE" 2>/dev/null | head -n 1 || true)"
        case "$_u_mport" in
            *-*)
                case "$_u_mport" in
                    *,*) ;;
                    *)
                        _u_ipt="$(printf '%s' "$_u_mport" | tr '-' ':')"
                        iptables -t nat -D PREROUTING -p udp --dport "$_u_ipt" -j REDIRECT --to-ports "$_u_port" >/dev/null 2>&1 || true
                        ;;
                esac
                ;;
        esac
    fi
    svc_stop_nohup
    rm -rf "$CFG_DIR" "$WORK_DIR" "$LOG_FILE" "$INSTALL_BIN" "$SELF_CMD"
    say "[+] 已彻底卸载 natnet-solo。"
    UNINSTALL_DONE=1
}

main_menu() {
    require_root
    while true; do
        say ""
        say "=================================================================="
        say " 🦖 Sharizilla-NatNet Solo 单机极简版 (免域名 / 免 CF)"
        say "=================================================================="
        say "  1. 部署 Hysteria2（推荐：抗丢包 UDP，支持端口跳跃）"
        say "  2. 部署 VLESS-Reality（免域名 TCP，伪装 SNI）"
        say "  3. 部署 AnyTLS（TCP + TLS 1.3，禁 UDP 网络备用）"
        say "  4. 查看当前节点信息与分享链接"
        say "  5. 服务管理（status / start / restart / stop）"
        say "  6. 查看最近 40 行日志"
        say "  7. 升级 sing-box-lite 内核 (${DEFAULT_VER})"
        say "  8. 彻底卸载"
        say "  0. 退出"
        say "------------------------------------------------------------------"
        _c="$(read_tty "请输入编号" "0")"
        case "$_c" in
            1) deploy_hy2 ;;
            2) deploy_reality ;;
            3) deploy_anytls ;;
            4) show_node_info ;;
            5)
                _act="$(read_tty "输入操作 (status/start/restart/stop)" "status")"
                case "$_act" in
                    status|start|restart|stop) svc_control "$_act" ;;
                    *) warn "不支持的操作: $_act" ;;
                esac
                ;;
            6) [ -f "$LOG_FILE" ] && tail -n 40 "$LOG_FILE" || warn "暂无日志文件。" ;;
            7)
                _nv="$(read_tty "目标 Release 版本号" "$DEFAULT_VER")"
                install_singbox_lite "$_nv" 1
                [ -f "$CFG_FILE" ] && svc_control restart
                ;;
            8)
                UNINSTALL_DONE=0
                uninstall_all
                [ "$UNINSTALL_DONE" -eq 1 ] && exit 0
                ;;
            0) say "已退出。"; exit 0 ;;
            *) warn "无效编号: $_c" ;;
        esac
        pause_tty
    done
}

case "${1:-menu}" in
    menu) main_menu ;;
    info) require_root; show_node_info ;;
    uninstall) require_root; uninstall_all ;;
    -h|--help|help)
        say "用法: sh solo.sh [menu|info|uninstall]"
        say "环境变量: NATNET_SOLO_VERSION (默认 ${DEFAULT_VER}), NATNET_SOLO_REPO (默认 ${REPO})"
        ;;
    *) die "未知参数: $1（支持 menu / info / uninstall）" ;;
esac
