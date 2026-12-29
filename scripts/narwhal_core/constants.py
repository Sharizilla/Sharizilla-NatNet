"""Shared constants, shell templates, and pure formatting helpers for narwhal_core."""
from datetime import datetime, timedelta, timezone
import calendar
import hashlib
import hmac
import ipaddress
import os
import re
import sys

CORE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(CORE_DIR, "templates")
SCRIPT_DIR = os.path.dirname(CORE_DIR)
_SKILLS_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
for _p in (_SKILLS_ROOT, SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common_env import (
    ensure_utf8_stdio,
    file_lock,
    get_registry_path,
    get_secret,
    http_request_with_fallback,
    mask_secret as _common_mask_secret,
)

ensure_utf8_stdio()

DEFAULT_API_BASE = "https://api.fuckip.me/api/v1"
CST_TZ = timezone(timedelta(hours=8))
DEFAULT_SNI = "itunes.apple.com"
DEFAULT_CONTAINER_PORT = 443
DEFAULT_HY2_PORT = 8443
DEFAULT_ANYTLS_CONTAINER_PORT = 8444
DEFAULT_ANYTLS_GROUP = "🛡️ 备用-AnyTLS"
DEFAULT_HY2_SNI = "bing.com"
DEFAULT_SSH_KEY = os.path.expanduser(r"~/.ssh/id_ed25519")
DEFAULT_SSH_PUBKEY = os.path.expanduser(r"~/.ssh/id_ed25519.pub")
DEFAULT_KNOWN_HOSTS = os.path.expanduser(r"~/.ssh/known_hosts")

HY2_PORT_BANDS = [
    (32194, 30000, 34500),
    (36281, 35000, 38500),
    (39517, 38600, 41000),
    (43891, 41500, 46000),
    (47628, 46500, 48500),
    (50723, 49000, 53000),
    (54382, 53500, 56000),
    (58914, 56500, 59900),
    (60935, 60000, 62000),
    (62145, 62100, 64500),
]

REGISTRY_PATH = get_registry_path()
SINGBOX_LITE_REPO = os.environ.get("SINGBOX_LITE_REPO", "Sharizilla/Sharizilla-NatNet")
SINGBOX_LITE_VERSION = os.environ.get("SINGBOX_LITE_VERSION", "v1.14.12")
SINGBOX_CACHE_ROOT = os.path.join(os.path.dirname(SCRIPT_DIR), "cache", "sing-box-lite")
V2RAY_API_LISTEN = "127.0.0.1:10085"

SSH_HARDENING_CONF = """PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
"""


def _load_template(name: str) -> str:
    with open(os.path.join(TEMPLATES_DIR, name), "r", encoding="utf-8") as tf:
        return tf.read()


OPENRC_SINGBOX_INIT = _load_template("openrc-sing-box.init")
LOGTRIM_SCRIPT = _load_template("trim-singbox-log.sh")
REPORT_TRAFFIC_SCRIPT = _load_template("report-traffic.sh")
BOOT_HARDENING_SCRIPT = _load_template("boot-hardening.sh")

PRIVATE_IP_REJECT_CIDRS = [
    "0.0.0.0/8",
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "ff00::/8",
]

WARP_GOOGLE_DOMAINS = [
    "google.com",
    "google.cn",
    "googleapis.com",
    "googleapis.cn",
    "gstatic.com",
    "gstatic.cn",
    "googleusercontent.com",
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "pki.goog",
    "withgoogle.com",
    "deepmind.com",
    "ai.google.dev",
    "g.co",
    "goo.gl",
    "android.com",
    "chromium.org",
    "1e100.net",
    "recaptcha.net",
]

RELAY_REGION_META = {
    "hongkong": ("🇭🇰 香港-落地", "hk", 1),
    "singapore": ("🇸🇬 新加坡-落地", "sg", 2),
    "tokyo": ("🇯🇵 东京-落地", "jp", 3),
    "taiwan": ("🇹🇼 台湾-落地", "tw", 4),
    "korea": ("🇰🇷 韩国-落地", "kr", 5),
    "usa": ("🇺🇸 美国-落地", "us", 6),
    "uk": ("🇬🇧 英国-落地", "uk", 7),
    "germany": ("🇩🇪 德国-落地", "de", 8),
    "netherlands": ("🇳🇱 荷兰-落地", "nl", 9),
    "france": ("🇫🇷 法国-落地", "fr", 10),
    "canada": ("🇨🇦 加拿大-落地", "ca", 11),
    "australia": ("🇦🇺 澳大利亚-落地", "au", 12),
    "india": ("🇮🇳 印度-落地", "in", 13),
    "malaysia": ("🇲🇾 马来西亚-落地", "my", 14),
    "thailand": ("🇹🇭 泰国-落地", "th", 15),
    "turkey": ("🇹🇷 土耳其-落地", "tr", 16),
    "argentina": ("🇦🇷 阿根廷-落地", "ar", 17),
    "brazil": ("🇧🇷 巴西-落地", "br", 18),
}


def _private_ip_reject_rules() -> list:
    """生成阻断私网/回环/保留网段的路由动作规则（防代理 SSRF 与内网横向探测）。"""
    return [
        {"ip_is_private": True, "action": "reject"},
        {"ip_cidr": list(PRIVATE_IP_REJECT_CIDRS), "action": "reject"},
    ]


def _mask_secret(val: str, head: int = 4, tail: int = 2) -> str:
    s = str(val or "")
    return _common_mask_secret(s, head=head, tail=tail) if s else ""


def _format_uri_host(server: str) -> str:
    s = str(server or "").strip()
    if ":" in s and not (s.startswith("[") and s.endswith("]")):
        return f"[{s}]"
    return s


def _subnet_prefix(ip: str) -> str:
    raw = str(ip or "").strip().split("%")[0]
    try:
        addr = ipaddress.ip_address(raw)
        if addr.version == 4:
            return str(ipaddress.IPv4Network(f"{addr}/24", strict=False))
        return str(ipaddress.IPv6Network(f"{addr}/64", strict=False))
    except ValueError:
        return str(ip or "")


def _format_traffic_bytes(num_bytes: float) -> str:
    n = float(num_bytes or 0)
    if n <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    idx = 0
    while n >= 1024.0 and idx < len(units) - 1:
        n /= 1024.0
        idx += 1
    return f"{int(round(n))} B" if idx == 0 else f"{n:.2f} {units[idx]}"


def _current_cst_month() -> str:
    return datetime.now(CST_TZ).strftime("%Y-%m")


def _mask_kv_token_key(kv_key: str) -> str:
    raw = str(kv_key or "")
    for pref in ("token:", "submeta:"):
        if raw.startswith(pref):
            return f"{pref}{_mask_secret(raw[len(pref):], 4, 2)}"
    return _mask_secret(raw, 4, 2)


STRICT_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

_PROXY_CLIENT_UA_RE = re.compile(
    r"(sing-box|\bsfi\b|\bsfw\b|\bsfa\b|\bsfl\b|\bsfm\b|clash|mihomo|flclash|verge|shadowrocket|v2ray|nekobox|nekoray|hiddify|karing|stash|loon|surge|quantumult|surfboard|passwall|openclash|homeproxy|v2box|streisand)",
    re.I,
)
_PROBE_OR_BOT_UA_RE = re.compile(
    r"^(?:narwhal-|curl(?:[/\s]|$)|python-requests|python-urllib|go-http-client|wget(?:[/\s]|$)|okhttp/|node-fetch|undici)",
    re.I,
)


def validate_sni_hostname(sni: str, field_name: str = "SNI") -> str:
    """Validate SNI hostname strictly to prevent shell/config injection."""
    val = str(sni or "").strip().rstrip(".")
    if not val or len(val) > 253 or not STRICT_HOSTNAME_RE.match(val):
        raise ValueError(f"非法 {field_name} 域名: {sni!r}")
    return val


def derive_node_report_secret(master_secret: str, node_id: str) -> str:
    """Derive per-node HMAC-SHA256 REPORT_SECRET matching Worker security.js:deriveNodeReportSecret."""
    sec = str(master_secret or "").strip()
    nid = str(node_id or "").strip()
    if not sec or not nid:
        raise ValueError("master_secret 与 node_id 不能为空")
    return hmac.new(
        sec.encode("utf-8"),
        f"narwhal-node-report-v1:{nid}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def resolve_token_hash_pepper(admin_key: str) -> str:
    """Resolve optional PORTAL_TOKEN_HASH_PEPPER falling back to PORTAL_ADMIN_KEY."""
    pepper = str(get_secret("PORTAL_TOKEN_HASH_PEPPER") or "").strip()
    return pepper or str(admin_key or "").strip()


def is_proxy_client_ua(raw_ua: str) -> bool:
    """Exact Python counterpart of worker/time_utils.js:isProxyClientUa."""
    s = str(raw_ua or "").strip()
    if not s or s == "unknown":
        return False
    if _PROBE_OR_BOT_UA_RE.search(s):
        return False
    return bool(_PROXY_CLIENT_UA_RE.search(s))


def _month_date_bounds(month_key: str) -> tuple[str, str, str, str]:
    """Return (day_start, day_end_exclusive, slot_start, slot_end_exclusive) for YYYY-MM."""
    m = str(month_key or "").strip()
    if not re.match(r"^\d{4}-\d{2}$", m):
        raise ValueError(f"非法 month_key: {month_key!r}")
    yr, mo = int(m[:4]), int(m[5:7])
    if not (1 <= mo <= 12):
        raise ValueError(f"非法 month_key: {month_key!r}")
    nxt_yr, nxt_mo = (yr + 1, 1) if mo == 12 else (yr, mo + 1)
    nxt_m = f"{nxt_yr:04d}-{nxt_mo:02d}"
    day_start = f"{m}-01"
    day_end_excl = f"{nxt_m}-01"
    return day_start, day_end_excl, f"{day_start}T00:00", f"{day_end_excl}T00:00"


def _billing_cycle_start_date_cst(reset_day: int, now_dt: datetime = None) -> str:
    """Exact Python counterpart of worker/time_utils.js:getBillingCycleStartDateKey (with short-month clamping)."""
    cst = timezone(timedelta(hours=8))
    dt = now_dt.astimezone(cst) if now_dt is not None else datetime.now(cst)
    rd = max(1, min(31, int(reset_day or 1)))
    yr, mo, cur_day = dt.year, dt.month, dt.day
    cur_max_day = calendar.monthrange(yr, mo)[1]
    eff_cur_reset = min(rd, cur_max_day)
    if cur_day >= eff_cur_reset:
        return f"{yr:04d}-{mo:02d}-{eff_cur_reset:02d}"
    prev_yr, prev_mo = (yr - 1, 12) if mo == 1 else (yr, mo - 1)
    prev_max_day = calendar.monthrange(prev_yr, prev_mo)[1]
    eff_prev_reset = min(rd, prev_max_day)
    return f"{prev_yr:04d}-{prev_mo:02d}-{eff_prev_reset:02d}"
