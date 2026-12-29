"""Direct Cloudflare IP health probe & multi-colo auto-selection for sub-portal (dns-portal)."""
from concurrent.futures import ThreadPoolExecutor
import os
import socket
import ssl
import time

from .constants import get_secret

DEFAULT_PORTAL_CF_CANDIDATES = (
    # Active & common official Cloudflare Anycast ranges (multi-/16 diversity)
    "162.159.135.42", "162.159.136.42", "162.159.137.42", "162.159.138.6", "162.159.140.245",
    "172.64.148.1", "172.64.154.1", "172.64.155.1",
    "172.66.40.10", "172.66.43.10",
    "172.67.70.10", "172.67.136.71", "172.67.150.10", "172.67.180.10", "172.67.200.10", "172.67.218.10",
    "104.16.124.96", "104.16.125.96", "104.16.132.229", "104.16.133.229",
    "104.17.16.1", "104.17.25.1", "104.17.100.1", "104.17.200.1",
    "104.18.2.161", "104.18.3.161", "104.18.26.120", "104.18.32.47",
    "104.21.10.10", "104.21.48.10", "104.21.64.10", "104.21.80.10",
    "104.26.10.228", "104.26.11.228",
    "188.114.96.3", "188.114.97.3", "188.114.98.3", "188.114.99.3",
    "198.41.192.7", "198.41.200.13",
)

_CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"


def _resolve_portal_hostname(hostname: str = None) -> str:
    if hostname:
        return str(hostname).strip()
    env_host = str(get_secret("CF_PORTAL_HOSTNAME", "") or get_secret("CF_PORTAL_HOST", "") or "").strip()
    if env_host:
        return env_host
    try:
        import update_worker_portal as uwp
        h = str(getattr(uwp, "CUSTOM_HOSTNAME", "") or "").strip()
        if h:
            return h
    except Exception:
        pass
    root_dom = str(get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com") or "example.com").strip().strip(".")
    return f"sub.{root_dom}"


def _resolve_active_portal_ips(ips: list = None) -> list[str]:
    if ips is not None:
        return [str(x).strip() for x in ips if str(x).strip()]
    import update_worker_portal as uwp
    raw = str(get_secret("CF_PORTAL_DIRECT_IPS", "") or "").strip()
    if raw:
        parsed = [x.strip() for x in raw.split(",") if x.strip()]
        if parsed:
            return parsed
    return list(getattr(uwp, "PORTAL_DIRECT_IPS", None) or getattr(uwp, "DEFAULT_PORTAL_DIRECT_IPS", []))


def _probe_portal_ip_once(ip: str, hostname: str, timeout: float = 3.0) -> tuple[int, float, str]:
    """Direct TCP+TLS probe to <ip>:443 verifying Host SNI, full headers, and CF-Ray."""
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    req_bytes = (
        f"GET /robots.txt HTTP/1.1\r\n"
        f"Host: {hostname}\r\n"
        f"User-Agent: {_CHROME_UA}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection((ip, 443), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            ssock.settimeout(timeout)
            ssock.sendall(req_bytes)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 4096:
                chunk = ssock.recv(1024)
                if not chunk:
                    break
                buf += chunk
    ms = (time.monotonic() - t0) * 1000.0
    head = buf.decode("utf-8", errors="replace").split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    status_parts = (lines[0] if lines else "").split()
    code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
    colo = ""
    for ln in lines[1:]:
        if ln.lower().startswith("cf-ray:"):
            colo = ln.split("-")[-1].strip().upper()
            break
    return code, ms, colo


def probe_portal_ip(
    ip: str,
    hostname: str = None,
    rounds: int = 1,
    timeout: float = 3.0,
) -> dict:
    """Probe a single Cloudflare IP across N rounds; healthy iff all rounds return Worker stealth 404 + CF-Ray."""
    eff_host = _resolve_portal_hostname(hostname)
    n_rounds = max(1, int(rounds))
    results: list[tuple[int, float, str]] = []
    for _ in range(n_rounds):
        try:
            results.append(_probe_portal_ip_once(ip, eff_host, timeout=timeout))
        except Exception:
            results.append((0, timeout * 1000.0 + 1000.0, ""))
    ok = all(code == 404 and bool(colo) for code, _, colo in results)
    avg_ms = round(sum(ms for _, ms, _ in results) / len(results), 0)
    max_ms = round(max(ms for _, ms, _ in results), 0)
    codes = [code for code, _, _ in results]
    colo = next((cl for _, _, cl in results if cl), "-")
    if not ok:
        icon = "🔴"
    elif avg_ms <= 2000:
        icon = "🟢"
    else:
        icon = "🟡"
    return {
        "ip": ip,
        "ok": ok,
        "avg_ms": int(avg_ms),
        "max_ms": int(max_ms),
        "codes": codes,
        "colo": colo,
        "icon": icon,
    }


def check_portal_direct_ips(
    ips: list = None,
    hostname: str = None,
    rounds: int = 1,
    timeout: float = 3.0,
) -> list[dict]:
    """Concurrently probe active dns-portal Cloudflare IPs (preserves input order)."""
    eff_ips = _resolve_active_portal_ips(ips)
    eff_host = _resolve_portal_hostname(hostname)
    if not eff_ips:
        return []
    with ThreadPoolExecutor(max_workers=min(6, len(eff_ips))) as pool:
        return list(pool.map(lambda ip: probe_portal_ip(ip, eff_host, rounds=rounds, timeout=timeout), eff_ips))


def _slash16_prefix(ip: str) -> str:
    parts = str(ip or "").strip().split(".")
    return ".".join(parts[:2]) if len(parts) == 4 else str(ip or "")


def select_best_portal_ips(
    candidates: list = None,
    count: int = 3,
    rounds: int = 3,
    timeout: float = 3.0,
    hostname: str = None,
    probe_fn=None,
) -> tuple[list[dict], list[dict]]:
    """
    Benchmark candidate Cloudflare IPs and pick `count` healthy (all-404 + CF-Ray) IPs,
    preferring distinct /16 subnets and distinct CF colos for multi-region resilience.
    Returns (selected_rows, all_rows_sorted). Raises RuntimeError if fewer than `count` healthy IPs exist.
    """
    eff_host = _resolve_portal_hostname(hostname)
    raw_cands = candidates if candidates is not None else list(DEFAULT_PORTAL_CF_CANDIDATES)
    # Deduplicate while preserving order; always include currently active IPs in the pool
    seen: set[str] = set()
    cand_list: list[str] = []
    for ip in list(raw_cands):
        s = str(ip or "").strip()
        if s and s not in seen:
            seen.add(s)
            cand_list.append(s)

    eff_probe = probe_fn or (lambda ip: probe_portal_ip(ip, eff_host, rounds=rounds, timeout=timeout))
    with ThreadPoolExecutor(max_workers=min(15, max(1, len(cand_list)))) as pool:
        all_rows = list(pool.map(eff_probe, cand_list))

    healthy = sorted([r for r in all_rows if r.get("ok")], key=lambda r: (r.get("avg_ms", 99999), r.get("max_ms", 99999)))
    if len(healthy) < count:
        raise RuntimeError(
            f"可用 Cloudflare 健康直连 IP 不足 ({len(healthy)}/{count})，为防止误替换现网配置已 Fail-Closed 中止"
            "（请确认当前本机处于国内直连正常网络，而非弱网/异常热点）"
        )

    selected: list[dict] = []
    used_ips: set[str] = set()
    used_s16: set[str] = set()
    used_colos: set[str] = set()

    # Pass 1: distinct /16 subnet AND distinct colo
    for row in healthy:
        s16 = _slash16_prefix(row["ip"])
        colo = str(row.get("colo") or "-")
        if s16 not in used_s16 and (colo == "-" or colo not in used_colos):
            selected.append(row)
            used_ips.add(row["ip"])
            used_s16.add(s16)
            if colo != "-":
                used_colos.add(colo)
            if len(selected) >= count:
                break

    # Pass 2: distinct /16 subnet
    if len(selected) < count:
        for row in healthy:
            if row["ip"] in used_ips:
                continue
            s16 = _slash16_prefix(row["ip"])
            if s16 not in used_s16:
                selected.append(row)
                used_ips.add(row["ip"])
                used_s16.add(s16)
                if len(selected) >= count:
                    break

    # Pass 3: fill remaining fastest healthy IPs
    if len(selected) < count:
        for row in healthy:
            if row["ip"] in used_ips:
                continue
            selected.append(row)
            used_ips.add(row["ip"])
            if len(selected) >= count:
                break

    sorted_all = sorted(
        all_rows,
        key=lambda r: (0 if r.get("ok") else 1, r.get("avg_ms", 99999), r.get("max_ms", 99999)),
    )
    return selected, sorted_all


def detect_egress_trace(timeout: float = 4.0) -> tuple[str, str]:
    """Probe https://www.cloudflare.com/cdn-cgi/trace to check current egress (ip, loc)."""
    import urllib.request

    try:
        req = urllib.request.Request(
            "https://www.cloudflare.com/cdn-cgi/trace",
            headers={"User-Agent": _CHROME_UA},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            txt = resp.read(2048).decode("utf-8", errors="replace")
        ip_val, loc_val = "", ""
        for ln in txt.splitlines():
            if ln.startswith("ip="):
                ip_val = ln[3:].strip()
            elif ln.startswith("loc="):
                loc_val = ln[4:].strip().upper()
        return ip_val, loc_val
    except Exception:
        return "", ""


def is_proxied_egress(loc: str) -> bool:
    """Return True when egress country code is known and non-CN (likely proxied / TUN)."""
    norm = str(loc or "").strip().upper()
    return bool(norm) and norm != "CN"


def refresh_portal_direct_ips(
    apply: bool = False,
    count: int = 3,
    rounds: int = 3,
    allow_proxied: bool = False,
    egress_probe_fn=None,
) -> int:
    """CLI handler backing `narwhal_cli.py portal-ips --refresh [--apply]`."""
    hostname = _resolve_portal_hostname()
    active_ips = _resolve_active_portal_ips()
    probe_egress = egress_probe_fn or detect_egress_trace
    egress_ip, egress_loc = probe_egress()
    if is_proxied_egress(egress_loc):
        print(
            f"[⚠️ 代理环境提示] 检测到当前本机出口为 {egress_ip or '?'} ({egress_loc})，"
            "测速结果可能反映海外代理到 Cloudflare 的延迟而非国内直连！"
        )
        if apply and not allow_proxied:
            print(
                "[ERROR] 为防止误用海外代理测速结果覆盖国内直连 dns-portal IP，已 Fail-Closed 拒绝写入！\n"
                "        请先关闭代理/切为直连后重试；若确需忽略此检查，请显式追加 `--allow-proxied`。",
                flush=True,
            )
            return 2

    cands = list(active_ips) + [ip for ip in DEFAULT_PORTAL_CF_CANDIDATES if ip not in active_ips]
    print(f"[*] 正在并发测速 {len(cands)} 个 Cloudflare 候选 IP（目标 {hostname}，每 IP {rounds} 轮）...")
    selected, all_rows = select_best_portal_ips(candidates=cands, count=count, rounds=rounds, hostname=hostname)
    healthy_cnt = sum(1 for r in all_rows if r.get("ok"))
    print(f"\n📊 测速完成：健康 {healthy_cnt}/{len(all_rows)} 个（全 {rounds} 轮命中 Worker 隐身 404 + CF-Ray）")
    print(f"  当前现役: {', '.join(active_ips)}")
    print("  推荐优选:")
    for idx, r in enumerate(selected, start=1):
        print(f"    [{idx}] {r['icon']} {r['ip']:16s} | colo={r['colo']:4s} | avg={r['avg_ms']:4d}ms | max={r['max_ms']:4d}ms | codes={r['codes']}")

    if not apply:
        print("\nℹ️ 当前为只读预览模式；确认替换并零重启热推门户请追加 `--apply`。")
        return 0

    new_ips = [r["ip"] for r in selected]
    if new_ips == active_ips:
        print("\n✅ 现役 3 个 IP 已是最优组合，无需重复写入与推送。")
        return 0

    # Persist to .env (preserves NTFS ACL & leaves code default untouched)
    from common_env import upsert_secrets_in_place
    import update_worker_portal as uwp
    from .registry import load_registry, sync_to_portal

    upsert_secrets_in_place({"CF_PORTAL_DIRECT_IPS": ",".join(new_ips)})
    os.environ["CF_PORTAL_DIRECT_IPS"] = ",".join(new_ips)
    uwp.PORTAL_DIRECT_IPS = list(new_ips)
    print(f"\n[*] 已写入 .env `CF_PORTAL_DIRECT_IPS={','.join(new_ips)}`")
    print("[*] 正在零重启热推 Cloudflare sub-portal Worker...")
    ok = bool(sync_to_portal(load_registry(), save_first=False))
    if not ok:
        print("[ERROR] Worker 热推失败，请检查上方错误日志。", flush=True)
        return 1
    print("✅ 优选 Cloudflare 直连 IP 已生效！客户端更新一次订阅即可使用新 IP。")
    return 0
