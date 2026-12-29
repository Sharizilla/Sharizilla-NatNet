"""sing-box-lite binary cache, server config builder, and Brutal/OOM limit calculations."""
import hashlib
import io
import json
import os
import re
import tarfile
import threading

from .api_client import _PROXY_STATE, _http_request
from .constants import (
    DEFAULT_ANYTLS_CONTAINER_PORT,
    DEFAULT_CONTAINER_PORT,
    DEFAULT_HY2_PORT,
    DEFAULT_HY2_SNI,
    DEFAULT_SNI,
    PRIVATE_IP_REJECT_CIDRS,
    SINGBOX_CACHE_ROOT,
    SINGBOX_LITE_REPO,
    SINGBOX_LITE_VERSION,
    V2RAY_API_LISTEN,
    WARP_GOOGLE_DOMAINS,
    _private_ip_reject_rules,
    file_lock,
    get_secret,
    http_request_with_fallback,
)
from .registry import _iter_relay_exits_for_vm


def _build_relay_outbound(exit_cfg: dict) -> dict:
    """Build a sing-box server-side outbound for an upstream landing exit."""
    proto = str(exit_cfg.get("type") or "vless").lower()
    if proto == "hysteria2":
        tls_cfg = {
            "enabled": True,
            "server_name": exit_cfg.get("sni") or "www.microsoft.com",
            "insecure": bool(exit_cfg.get("insecure", True)),
        }
        ob = {
            "type": "hysteria2",
            "tag": exit_cfg["outbound_tag"],
            "server": exit_cfg["server"],
            "server_port": int(exit_cfg["port"]),
            "password": exit_cfg.get("password") or exit_cfg.get("uuid") or "",
            "domain_resolver": {"server": "dns-local", "strategy": "ipv4_only"},
            "tls": tls_cfg,
        }
        up_mbps = int(exit_cfg.get("up_mbps") or 0)
        down_mbps = int(exit_cfg.get("down_mbps") or 0)
        if up_mbps > 0 and down_mbps > 0:
            ob["up_mbps"] = up_mbps
            ob["down_mbps"] = down_mbps
        return ob

    ob = {
        "type": "vless",
        "tag": exit_cfg["outbound_tag"],
        "server": exit_cfg["server"],
        "server_port": int(exit_cfg["port"]),
        "uuid": exit_cfg["uuid"],
        "packet_encoding": "xudp",
        "tcp_keep_alive_interval": "15s",
        "domain_resolver": {"server": "dns-local", "strategy": "ipv4_only"},
        "tls": {
            "enabled": True,
            "server_name": exit_cfg.get("sni") or "www.microsoft.com",
            "utls": {"enabled": True, "fingerprint": exit_cfg.get("fp") or "chrome"},
            "reality": {
                "enabled": True,
                "public_key": exit_cfg["pbk"],
                "short_id": exit_cfg.get("sid") or "",
            },
        },
    }
    if str(exit_cfg.get("network") or "").lower() == "udp":
        ob["network"] = "udp"
    if exit_cfg.get("flow"):
        ob["flow"] = exit_cfg["flow"]
    return ob


def _build_vm_singbox_config(
    hy2_users: list,
    vless_users: list,
    stat_users: list,
    srv_mbps: int,
    hy2_sni: str,
    cert_path: str,
    key_path: str,
    need_vless: bool = False,
    container_port: int = DEFAULT_CONTAINER_PORT,
    vless_sni: str = DEFAULT_SNI,
    vless_priv_key: str = "",
    vless_short_id: str = "",
    warp_ep: dict = None,
    warp_user_uuid: str = "",
    relay_routes: list = None,
    srv_down_mbps: int = None,
    hy2_listen_port: int = DEFAULT_HY2_PORT,
    need_anytls: bool = False,
    anytls_listen_port: int = DEFAULT_ANYTLS_CONTAINER_PORT,
) -> dict:
    """Build unified server-side sing-box config for deploy_vpn and sync_users."""
    inbounds = []
    inbound_tags = []
    if need_vless:
        inbound_tags.append("vless-in")
        inbounds.append({
            "type": "vless",
            "tag": "vless-in",
            "listen": "::",
            "listen_port": container_port,
            "tcp_fast_open": True,
            "tcp_keep_alive_interval": "15s",
            "users": vless_users,
            "tls": {
                "enabled": True,
                "server_name": vless_sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": vless_sni, "server_port": 443},
                    "private_key": vless_priv_key,
                    "short_id": [vless_short_id],
                },
            },
        })

    if need_anytls:
        inbound_tags.append("anytls-in")
        inbounds.append({
            "type": "anytls",
            "tag": "anytls-in",
            "listen": "::",
            "listen_port": int(anytls_listen_port or DEFAULT_ANYTLS_CONTAINER_PORT),
            "tcp_fast_open": True,
            "tcp_keep_alive_interval": "15s",
            "users": hy2_users,
            "tls": {
                "enabled": True,
                "server_name": hy2_sni or DEFAULT_HY2_SNI,
                "certificate_path": cert_path,
                "key_path": key_path,
            },
        })

    inbound_tags.append("hy2-in")
    inbounds.append({
        "type": "hysteria2",
        "tag": "hy2-in",
        "listen": "::",
        "listen_port": int(hy2_listen_port or DEFAULT_HY2_PORT),
        "up_mbps": srv_mbps,
        "down_mbps": int(srv_down_mbps) if srv_down_mbps is not None else srv_mbps,
        "users": hy2_users,
        "tls": {
            "enabled": True,
            "server_name": hy2_sni or DEFAULT_HY2_SNI,
            "certificate_path": cert_path,
            "key_path": key_path,
        },
        "masquerade": f"https://{hy2_sni or DEFAULT_HY2_SNI}",
    })

    outbounds = [{"type": "direct", "tag": "direct"}]
    relay_rules = []
    for exit_cfg, v_uids in (relay_routes or []):
        outbounds.append(_build_relay_outbound(exit_cfg))
        # Match relay virtual users before local DNS resolution so landing nodes resolve domains locally.
        relay_rules.append({"auth_user": v_uids, "outbound": exit_cfg["outbound_tag"]})

    route_cfg = {
        "default_domain_resolver": {"server": "dns-local", "strategy": "ipv4_only"}
    }
    dns_cfg = {"servers": [{"type": "local", "tag": "dns-local"}], "strategy": "ipv4_only"}
    rules = [
        *_private_ip_reject_rules(),
        {"action": "sniff", "timeout": "300ms"},
        {"protocol": "bittorrent", "action": "reject"},
        *relay_rules,
    ]

    if need_vless and warp_ep and warp_user_uuid:
        dns_cfg = {
            "servers": [
                {"type": "local", "tag": "dns-local"},
                {"type": "udp", "tag": "dns-warp", "server": "1.1.1.1", "detour": "warp-ep"},
            ],
            "final": "dns-local",
        }
        # 已在前置规则执行 sniff(300ms)，此处不再重复 sniff
        rules.extend([
            {"auth_user": ["warp-user"], "domain_suffix": list(WARP_GOOGLE_DOMAINS), "action": "resolve", "server": "dns-warp", "strategy": "ipv6_only"},
            {"auth_user": ["warp-user"], "action": "resolve", "server": "dns-warp", "strategy": "prefer_ipv6"},
            {"auth_user": ["warp-user"], "ip_is_private": True, "action": "reject"},
            {"auth_user": ["warp-user"], "ip_cidr": list(PRIVATE_IP_REJECT_CIDRS), "action": "reject"},
            {"auth_user": ["warp-user"], "outbound": "warp-ep"},
        ])

    rules.extend([
        {"action": "resolve", "server": "dns-local", "strategy": "ipv4_only"},
        *_private_ip_reject_rules(),
        {"ip_cidr": ["::/0"], "action": "reject"},
    ])
    route_cfg["rules"] = rules

    config = {
        "log": {"level": "warn", "timestamp": True, "output": "/var/log/sing-box.log"},
        "experimental": {
            "v2ray_api": {
                "listen": V2RAY_API_LISTEN,
                "stats": {
                    "enabled": True,
                    "inbounds": inbound_tags,
                    "users": stat_users,
                },
            }
        },
        "dns": dns_cfg,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_cfg,
    }
    if need_vless and warp_ep and warp_user_uuid:
        config["endpoints"] = [warp_ep]
    return config


def _parse_sha256_sums(path: str) -> dict:
    out = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2:
                    digest = parts[0].lower()
                    if re.fullmatch(r"[0-9a-f]{64}", digest):
                        out[parts[1].lstrip("*")] = digest
    return out


def _normalize_linux_arch(raw_arch: str = "amd64") -> str:
    val = str(raw_arch or "amd64").strip().lower()
    if val in ("x86_64", "amd64", ""):
        return "amd64"
    if val in ("aarch64", "arm64"):
        return "arm64"
    raise RuntimeError(f"不支持的 Linux CPU 架构: {raw_arch!r} (仅支持 amd64 / arm64)")


def _read_cached_singbox_expected_sha(version: str = SINGBOX_LITE_VERSION, arch: str = "amd64") -> str:
    """Read expected sing-box binary SHA-256 from tiny local SHA256SUMS.txt without hashing 41MB binary."""
    norm_arch = _normalize_linux_arch(arch)
    cache_dir = os.path.join(SINGBOX_CACHE_ROOT, version) if norm_arch == "amd64" else os.path.join(SINGBOX_CACHE_ROOT, version, norm_arch)
    sums_path = os.path.join(cache_dir, "SHA256SUMS.txt")
    sums = _parse_sha256_sums(sums_path)
    return (sums.get(f"sing-box-linux-{norm_arch}") or sums.get("sing-box") or "").strip().lower()


def _ensure_local_singbox_lite_binary(version: str = SINGBOX_LITE_VERSION, arch: str = "amd64") -> tuple[str, str]:
    """确保本机缓存有经 SHA-256 校验的瘦身版 sing-box linux/{amd64,arm64} 二进制（加跨进程文件锁防并发损坏），返回 (local_bin_path, sha256_hex)。"""
    norm_arch = _normalize_linux_arch(arch)
    tar_name = f"sing-box-linux-{norm_arch}.tar.gz"
    bin_asset_name = f"sing-box-linux-{norm_arch}"
    cache_dir = os.path.join(SINGBOX_CACHE_ROOT, version) if norm_arch == "amd64" else os.path.join(SINGBOX_CACHE_ROOT, version, norm_arch)
    bin_path = os.path.join(cache_dir, "sing-box")
    sums_path = os.path.join(cache_dir, "SHA256SUMS.txt")
    os.makedirs(cache_dir, exist_ok=True)
    lock_name = f"{version}.lock" if norm_arch == "amd64" else f"{version}.{norm_arch}.lock"
    lock_path = os.path.join(SINGBOX_CACHE_ROOT, lock_name)

    with file_lock(lock_path, timeout=60.0):
        if os.path.exists(bin_path) and os.path.exists(sums_path):
            sums = _parse_sha256_sums(sums_path)
            expected = sums.get(bin_asset_name) or sums.get("sing-box")
            if expected:
                with open(bin_path, "rb") as _bf:
                    actual = hashlib.sha256(_bf.read()).hexdigest().lower()
                if actual == expected:
                    return bin_path, actual

        gh_token = get_secret("GH_TOKEN") or get_secret("GITHUB_TOKEN")
        pid_tag = f"{os.getpid()}.{threading.get_ident()}"
        sums_tmp = os.path.join(cache_dir, f"SHA256SUMS.txt.tmp.{pid_tag}")
        tar_tmp = os.path.join(cache_dir, f"{tar_name}.tmp.{pid_tag}")
        bin_tmp = f"{bin_path}.tmp.{pid_tag}"

        try:
            downloaded_public = False
            direct_base = f"https://github.com/{SINGBOX_LITE_REPO}/releases/download/{version}"
            try:
                for fname, dst_tmp in (("SHA256SUMS.txt", sums_tmp), (tar_name, tar_tmp)):
                    dc, _, _, draw = http_request_with_fallback(
                        f"{direct_base}/{fname}",
                        headers={"User-Agent": "Sharizilla-NatNet-Deployer"},
                        timeout=90,
                        include_env=True,
                        channel_cache=_PROXY_STATE,
                        err_prefix=f"公开直链下载 {fname} 失败",
                    )
                    if dc != 200:
                        raise RuntimeError(f"HTTP {dc}")
                    with open(dst_tmp, "wb") as f:
                        f.write(draw)
                downloaded_public = True
            except Exception:
                downloaded_public = False

            if not downloaded_public:
                if not gh_token:
                    raise RuntimeError(f"本机缓存缺失瘦身版 sing-box ({version}/{norm_arch})，公开直链不可用且缺少 GH_TOKEN，无法从 {SINGBOX_LITE_REPO} 下载")
                gh_headers = {
                    "Authorization": f"Bearer {gh_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "Sharizilla-NatNet-Deployer",
                }
                rel_url = f"https://api.github.com/repos/{SINGBOX_LITE_REPO}/releases/tags/{version}"
                code, _, _, raw = http_request_with_fallback(
                    rel_url, headers=gh_headers, timeout=30, include_env=True, channel_cache=_PROXY_STATE, err_prefix="拉取 sing-box-lite Release 失败"
                )
                if code != 200:
                    raise RuntimeError(f"无法获取 {SINGBOX_LITE_REPO} Release {version}: HTTP {code}")
                rel = json.loads(raw.decode("utf-8"))
                assets = {a["name"]: a["url"] for a in (rel.get("assets") or [])}

                dl_headers = dict(gh_headers)
                dl_headers["Accept"] = "application/octet-stream"
                for fname, dst_tmp in (("SHA256SUMS.txt", sums_tmp), (tar_name, tar_tmp)):
                    if fname not in assets:
                        raise RuntimeError(f"Release {version} 缺少资产: {fname}")
                    ac, _, _, araw = http_request_with_fallback(
                        assets[fname], headers=dl_headers, timeout=90, include_env=True, channel_cache=_PROXY_STATE, err_prefix=f"下载 {fname} 失败"
                    )
                    if ac != 200:
                        raise RuntimeError(f"下载 {fname} 失败: HTTP {ac}")
                    with open(dst_tmp, "wb") as f:
                        f.write(araw)

            sums = _parse_sha256_sums(sums_tmp)
            with open(tar_tmp, "rb") as _tf:
                tar_sha = hashlib.sha256(_tf.read()).hexdigest().lower()
            if tar_sha != sums.get(tar_name):
                raise RuntimeError(f"{tar_name} SHA-256 校验失败！")
            with tarfile.open(tar_tmp, "r:gz") as tf:
                sb_member = next(
                    (m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == "sing-box"),
                    None,
                )
                if sb_member is None:
                    raise RuntimeError(f"{tar_name} 中未找到 sing-box 二进制！")
                with tf.extractfile(sb_member) as src, open(bin_tmp, "wb") as dst:
                    dst.write(src.read())
            with open(bin_tmp, "rb") as _bf:
                bin_sha = hashlib.sha256(_bf.read()).hexdigest().lower()
            expected_bin_sha = sums.get(bin_asset_name) or sums.get("sing-box")
            if bin_sha != expected_bin_sha:
                raise RuntimeError(f"sing-box ({norm_arch}) 二进制 SHA-256 校验失败！")
            os.replace(bin_tmp, bin_path)
            os.replace(sums_tmp, sums_path)
            return bin_path, bin_sha
        finally:
            for p in (bin_tmp, tar_tmp, sums_tmp):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass


def _calc_gomemlimit_and_gogc(
    ram_mb: int,
    strict_cgroup_mb: int = 0,
    max_sock_buf_bytes: int = 0,
) -> tuple[int, int]:
    """统一 OpenRC / systemd 的防 OOM 气囊公式，为 RssFile (~17-33MiB) + 内核大 BDP 套接字缓冲 (sock) + 上报脚本峰值留出安全垫。"""
    rm = max(64, int(ram_mb or 128))
    cg = int(strict_cgroup_mb or 0)
    eff_rm = min(rm, cg) if cg > 0 else rm
    if eff_rm <= 100:
        return min(52, max(32, eff_rm - 44)), 50
    if eff_rm <= 160:
        # 严格 cgroup v2 硬墙 (<=160MB) 叠加宿主机 >=16MB 大套接字缓冲 (rmem_max/tcp_wmem，如 64MB BBRv3 母鸡) 时，
        # 内核 sk_buff (sock) 突发可占 25~45MiB 且对 Go 运行时不可见，收紧至 60MiB/GOGC=60 为内核缓冲预留充足防 OOM 安全垫
        if 0 < cg <= 160 and int(max_sock_buf_bytes or 0) >= 16 * 1024 * 1024:
            return min(60, max(48, eff_rm - 68)), 60
        if eff_rm <= 140:
            return min(76, max(56, eff_rm - 52)), 75
    gomem = max(84, min(512, min(int(eff_rm * 0.65), eff_rm - 48)))
    return gomem, 100


def _format_primary_hy2_title(node_label: str) -> str:
    """将节点标签规范化为顶层主力命名（如 '🇯🇵 日本' -> '🇯🇵 优选-日本'），已含自定义前缀/连字符时原样保留。"""
    s = str(node_label or "").strip()
    if not s:
        return "优选-节点"
    if "优选-" in s or "-" in s:
        return s
    if " " in s:
        prefix, rest = s.split(" ", 1)
        rest = rest.strip()
        if rest:
            return f"{prefix} 优选-{rest}"
    return f"优选-{s}"


def _format_anytls_backup_title(node_label: str) -> str:
    """将节点标签规范化为 AnyTLS TCP 备用命名（如 '🇺🇸 美西' -> '🇺🇸 备用-美西TCP'，严格控制在 ≤12 字符）。"""
    s = str(node_label or "").strip()
    if not s:
        return "备用-节点TCP"
    if "优选-" in s:
        s = s.replace("优选-", "", 1).strip()
    if " " in s:
        prefix, rest = s.split(" ", 1)
        rest = rest.strip()
        if rest:
            return f"{prefix} 备用-{rest}TCP"
    return f"备用-{s}TCP"


def _resolve_client_brutal_limits(
    srv_up_mbps: int,
    srv_down_mbps: int,
    client_up_limit: int = None,
    client_down_limit: int = None,
    existing_client_up: int = None,
    existing_client_down: int = None,
) -> tuple[int, int, list[str]]:
    """
    按 Hysteria 2 双向语义校验并解析客户端 Brutal 限速（0/0 = 原生 QUIC BBR）：
    - 服务端 up_mbps（出站）对应客户端下行护栏 -> client_down_mbps <= srv_up_mbps
    - 服务端 down_mbps（入站）对应客户端上行护栏 -> client_up_mbps <= srv_down_mbps
    """
    notes: list[str] = []
    if client_up_limit is not None:
        client_up_mbps = min(int(srv_down_mbps), max(0, int(client_up_limit)))
    elif existing_client_up is not None:
        client_up_mbps = min(int(srv_down_mbps), max(0, int(existing_client_up)))
        if int(existing_client_up) > client_up_mbps:
            notes.append(f"既有 client_up_mbps={existing_client_up}M 超出新服务端入站护栏 {srv_down_mbps}M，已自动收敛至 {client_up_mbps}M")
    else:
        client_up_mbps = 0

    if client_down_limit is not None:
        client_down_mbps = min(int(srv_up_mbps), max(0, int(client_down_limit)))
        if client_down_mbps > 0 and client_up_mbps <= 0 and client_up_limit is None:
            # 若仅显式传了 --client-down-limit 而未设上行，自动配平上行（避免门户要求 up>0&&down>0 导致参数静默失效）
            client_up_mbps = min(int(srv_down_mbps), max(1, int(round(client_down_mbps * 0.8))))
            notes.append(
                f"已自动补齐 client_up_mbps={client_up_mbps}M 与 --client-down-limit {client_down_mbps}M 配对生效 Brutal（切回 BBR 请传 0）"
            )
    elif existing_client_down is not None:
        client_down_mbps = min(int(srv_up_mbps), max(0, int(existing_client_down)))
        if int(existing_client_down) > client_down_mbps:
            notes.append(f"既有 client_down_mbps={existing_client_down}M 超出新服务端出站护栏 {srv_up_mbps}M，已自动收敛至 {client_down_mbps}M")
    else:
        client_down_mbps = 0

    if client_up_limit is not None and client_down_limit is None and client_up_mbps > 0 and client_down_mbps <= 0:
        # 对称补齐：若仅显式传了 --client-up-limit (>0) 而未设下行，自动配平下行防直接 ValueError
        client_down_mbps = min(int(srv_up_mbps), max(1, client_up_mbps))
        notes.append(
            f"已自动补齐 client_down_mbps={client_down_mbps}M 与 --client-up-limit {client_up_mbps}M 配对生效 Brutal（切回 BBR 请传 0）"
        )
    if (client_up_mbps > 0) != (client_down_mbps > 0):
        raise ValueError(
            f"非法客户端限速组合: client_up_mbps={client_up_mbps}, client_down_mbps={client_down_mbps}。"
            "原生 BBR 需双 0 (0/0)，Brutal 模式需上下行均 > 0。"
        )
    return client_up_mbps, client_down_mbps, notes
