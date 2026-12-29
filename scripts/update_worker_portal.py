"""
Cloudflare Worker 私有鉴权订阅门户同步工具 (update_worker_portal.py)
原生 ES Module 多模块直传版（零外部打包工具链）：
1. 从同目录 `worker/` 读取原生 ES Module 源码，编译期仅渲染轻量 `build_env.js`，通过 Cloudflare API v4 multipart 原生多模块直推
2. 完整前置校验：域名/KV_ID/IP/CIDR、节点协议/端口/跳跃范围/group 冲突、VM 短 ID 碰撞、有序 detour 环路、node 全模块图导入校验及离线回归门禁
3. 全量敏感配置通过 Worker Encrypted Secrets (`secret_text`, 单片 <=4.5KB 最多 10 片) 外置，Fail-Closed 绝不明文降级源码
4. 优先通过 CF_API_TOKEN (Scoped API Token) 鉴权，自动回退 Global API Key
"""
import argparse
import base64
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import uuid

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_SKILLS_ROOT = os.path.dirname(os.path.dirname(_SCRIPT_DIR))
if _SKILLS_ROOT not in sys.path:
    sys.path.insert(0, _SKILLS_ROOT)
from common_env import (
    ensure_utf8_stdio,
    file_lock,
    get_registry_path,
    get_secret,
    http_request_with_fallback,
    mask_secret,
)

ensure_utf8_stdio()

ACCOUNT_ID = get_secret("CF_ACCOUNT_ID", "")
EMAIL = get_secret("CF_ACCOUNT_EMAIL") or get_secret("CF_API_EMAIL", "")
KEY = get_secret("CF_ACCOUNT_KEY") or get_secret("CF_API_KEY", "")
TOKEN = get_secret("CF_API_TOKEN")
SCRIPT_NAME = "sub-portal"
ROOT_DOMAIN = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().strip(".")
CUSTOM_HOSTNAME = get_secret("CF_PORTAL_HOSTNAME", f"sub.{ROOT_DOMAIN}").strip().rstrip(".")
KV_ID = get_secret("CF_PORTAL_KV_ID", "")
D1_DB_ID = get_secret("CF_PORTAL_D1_ID", "").strip()
STORAGE_MODE = get_secret("CF_PORTAL_STORAGE_MODE", "kv_only").strip() or "kv_only"
DEFAULT_PORTAL_DIRECT_IPS = ["162.159.137.42", "172.66.43.10", "172.64.155.1"]  # Public Cloudflare Anycast IPs
_RAW_PORTAL_DIRECT_IPS = get_secret("CF_PORTAL_DIRECT_IPS", "").strip()
PORTAL_DIRECT_IPS = [x.strip() for x in _RAW_PORTAL_DIRECT_IPS.split(",") if x.strip()] or list(DEFAULT_PORTAL_DIRECT_IPS)
_RAW_IPV6_DIRECT_HOSTS = get_secret("CF_IPV6_DIRECT_HOSTS", "").strip()
_DEFAULT_GPU_WAN_HOST = get_secret("GPU_SSH_WAN_HOST", "").strip()
IPV6_DIRECT_HOSTS = [x.strip() for x in _RAW_IPV6_DIRECT_HOSTS.split(",") if x.strip()] or (
    [_DEFAULT_GPU_WAN_HOST] if _DEFAULT_GPU_WAN_HOST else []
)
_RAW_IPV6_DIRECT_CIDRS = get_secret("CF_IPV6_DIRECT_CIDRS", "").strip()
IPV6_DIRECT_CIDRS = [x.strip() for x in _RAW_IPV6_DIRECT_CIDRS.split(",") if x.strip()]

REGISTRY_PATH = get_registry_path()
WORKER_DIR = os.path.join(_SCRIPT_DIR, "worker")
TESTS_DIR = os.path.join(_SCRIPT_DIR, "tests")

DEFAULT_ADMIN_KEY = get_secret("PORTAL_ADMIN_KEY")
DEFAULT_REPORT_SECRET = get_secret("PORTAL_REPORT_SECRET")
DEFAULT_WHITELIST_MAP = {}
_PROXY_STATE = {}

_RESERVED_OUTBOUND_TAGS = {"direct", "direct-portal", "direct-v6", "🚀 节点选择", "block", "dns-out", "DIRECT", "REJECT"}
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_KV_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_D1_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SB_PORT_RANGE_RE = re.compile(r"^(\d+):(\d+)$")
_SB_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h)?$")
_ALLOWED_STORAGE_MODES = {"kv_only", "dual_write_kv_read", "dual_write_d1_read", "d1_only"}

MAX_WORKER_SECRET_BYTES = 4500
MAX_WORKER_SECRET_CHUNKS = 10


def get_cf_auth_headers() -> dict:
    eff_token = get_secret("CF_API_TOKEN", TOKEN).strip()
    eff_email = (get_secret("CF_ACCOUNT_EMAIL") or get_secret("CF_API_EMAIL") or EMAIL).strip()
    eff_key = (get_secret("CF_ACCOUNT_KEY") or get_secret("CF_API_KEY") or KEY).strip()
    if eff_token:
        return {
            "Authorization": f"Bearer {eff_token}",
            "User-Agent": "Mozilla/5.0",
        }
    return {
        "X-Auth-Email": eff_email,
        "X-Auth-Key": eff_key,
        "User-Agent": "Mozilla/5.0",
    }


def load_registry(registry_path: str = REGISTRY_PATH) -> dict:
    if not os.path.exists(registry_path):
        raise FileNotFoundError(
            f"注册表文件不存在，拒绝静默回退空配置以免覆盖生产门户: {registry_path}"
        )
    with file_lock(registry_path + ".lock"):
        with open(registry_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"注册表根节点必须为 JSON 对象: {registry_path}")
    return data


def _validate_portal_topology(
    nodes: list,
    root_domain: str,
    custom_hostname: str,
    kv_id: str = None,
    portal_direct_ips: list = None,
    ipv6_direct_hosts: list = None,
    ipv6_direct_cidrs: list = None,
    storage_mode: str = None,
    d1_db_id: str = None,
    whitelist_map: dict = None,
    accounts_map: dict = None,
) -> None:
    """部署/干跑前置拓扑自检：域名/KV/D1/IP/CIDR合法性、节点字段与凭据完整性/端口/跳跃/限速配对/组名冲突、白名单与一人一密映射闭合、detour无环。"""
    if storage_mode is not None:
        sm = str(storage_mode).strip()
        if sm not in _ALLOWED_STORAGE_MODES:
            raise ValueError(f"非法 CF_PORTAL_STORAGE_MODE: {storage_mode!r}")
        if sm != "kv_only":
            if not d1_db_id or not _D1_UUID_RE.match(str(d1_db_id).strip()):
                raise ValueError(
                    f"CF_PORTAL_STORAGE_MODE={sm!r} 需要配置合法的 UUID 格式 CF_PORTAL_D1_ID，当前为: {d1_db_id!r}"
                )
    if whitelist_map is not None and accounts_map is not None:
        missing_tks = [
            mask_secret(tk, 4, 2)
            for tk in whitelist_map.keys()
            if tk not in accounts_map
        ]
        if missing_tks:
            raise ValueError(
                f"whitelist 中存在尚未生成 accounts 一人一密凭据的成员 Token ({', '.join(missing_tks)})，"
                "请先执行 narwhal_cli.py sync-users 以免新成员或管理员身份映射异常！"
            )
    if not root_domain or not _HOSTNAME_RE.match(root_domain.strip().strip(".")):
        raise ValueError(f"非法 ROOT_DOMAIN: {root_domain!r}")
    if not custom_hostname or not _HOSTNAME_RE.match(custom_hostname.strip().rstrip(".")):
        raise ValueError(f"非法 CUSTOM_HOSTNAME: {custom_hostname!r}")
    if kv_id is not None and not _KV_ID_RE.match(str(kv_id).strip()):
        raise ValueError(f"非法 CF_PORTAL_KV_ID（需为 32 位十六进制）: {kv_id!r}")
    if portal_direct_ips is not None:
        for ip_s in portal_direct_ips:
            try:
                ipaddress.ip_address(str(ip_s).strip())
            except ValueError:
                raise ValueError(f"非法 CF_PORTAL_DIRECT_IPS 条目: {ip_s!r}")
    if ipv6_direct_hosts is not None:
        for host_s in ipv6_direct_hosts:
            if not _HOSTNAME_RE.match(str(host_s).strip().rstrip(".")):
                raise ValueError(f"非法 CF_IPV6_DIRECT_HOSTS 域名: {host_s!r}")
    if ipv6_direct_cidrs is not None:
        for cidr_s in ipv6_direct_cidrs:
            try:
                ipaddress.IPv6Network(str(cidr_s).strip(), strict=False)
            except ValueError:
                raise ValueError(f"非法 CF_IPV6_DIRECT_CIDRS IPv6 网段: {cidr_s!r}")
    if not isinstance(nodes, list) or len(nodes) == 0 or not any(isinstance(n, dict) and not n.get("disabled") for n in nodes):
        raise ValueError("活跃下发节点列表 (非 disabled nodes) 为空，拒绝部署以免清空全站订阅")

    title_to_node = {}
    group_names = set()
    for idx, n in enumerate(nodes):
        if not isinstance(n, dict):
            raise ValueError(f"nodes[{idx}] 不是对象")
        raw_title = str(n.get("title") or "")
        title = raw_title.strip()
        if not title:
            raise ValueError(f"nodes[{idx}] 缺少 title")
        if raw_title != title:
            raise ValueError(f"nodes[{idx}] 标题包含首尾空白，可能导致 detour/group 匹配失效: {raw_title!r}")
        if title in _RESERVED_OUTBOUND_TAGS:
            raise ValueError(f"节点名称 {title!r} 与内置保留 Tag 冲突")
        if title in title_to_node:
            raise ValueError(f"检测到重复节点名称: {title!r}")

        n_type = str(n.get("type") or "").strip().lower()
        if n_type not in ("hysteria2", "vless", "anytls"):
            raise ValueError(f"节点 {title!r} 协议类型非法（仅支持 hysteria2/vless/anytls）: {n.get('type')!r}")
        port_raw = n.get("port")
        if isinstance(port_raw, bool) or not isinstance(port_raw, int) or not (1 <= port_raw <= 65535):
            raise ValueError(f"节点 {title!r} 端口非法（需为 1..65535 整数）: {port_raw!r}")
        if not str(n.get("server") or "").strip():
            raise ValueError(f"节点 {title!r} 缺少 server 地址")

        if n_type == "hysteria2":
            up_m = int(n.get("up_mbps") or 0)
            dn_m = int(n.get("down_mbps") or 0)
            if up_m < 0 or dn_m < 0 or ((up_m > 0) != (dn_m > 0)):
                raise ValueError(f"节点 {title!r} 的 Brutal 限速必须同时为 0 (BBR) 或同时 > 0: up={up_m}, down={dn_m}")
            if accounts_map is not None and not (n.get("password") or n.get("vm_id") or n.get("cred_key")):
                raise ValueError(f"Hysteria2 节点 {title!r} 缺少 password / vm_id / cred_key 认证字段")
        elif n_type == "anytls":
            if accounts_map is not None and not (n.get("password") or n.get("vm_id") or n.get("cred_key")):
                raise ValueError(f"AnyTLS 节点 {title!r} 缺少 password / vm_id / cred_key 认证字段")
        elif n_type == "vless":
            if accounts_map is not None:
                if not str(n.get("pbk") or "").strip():
                    raise ValueError(f"VLESS Reality 节点 {title!r} 缺少 pbk 公钥")
                if not (str(n.get("uuid") or "").strip() or str(n.get("vm_id") or "").strip() or str(n.get("cred_key") or "").strip()):
                    raise ValueError(f"VLESS 节点 {title!r} 缺少 uuid / vm_id 认证字段")

        sb_ports = n.get("singbox_ports")
        if sb_ports is not None:
            if not isinstance(sb_ports, list):
                raise ValueError(f"节点 {title!r} 的 singbox_ports 必须为数组")
            for sp in sb_ports:
                m = _SB_PORT_RANGE_RE.match(str(sp or "").strip())
                if not m:
                    raise ValueError(f"节点 {title!r} 的 singbox_ports 格式非法（应为 'p1:p2'）: {sp!r}")
                p1, p2 = int(m.group(1)), int(m.group(2))
                if not (1 <= p1 <= p2 <= 65535):
                    raise ValueError(f"节点 {title!r} 的 singbox_ports 范围越界: {sp!r}")

        hop_iv = n.get("hop_interval")
        if hop_iv is not None and str(hop_iv).strip() != "":
            if isinstance(hop_iv, bool):
                raise ValueError(f"节点 {title!r} 的 hop_interval 非法: {hop_iv!r}")
            if isinstance(hop_iv, (int, float)):
                if hop_iv <= 0:
                    raise ValueError(f"节点 {title!r} 的 hop_interval 必须大于 0: {hop_iv!r}")
            elif not _SB_DURATION_RE.match(str(hop_iv).strip()):
                raise ValueError(f"节点 {title!r} 的 hop_interval 格式非法: {hop_iv!r}")

        grp_raw = n.get("group")
        if grp_raw is not None and str(grp_raw).strip():
            grp = str(grp_raw).strip()
            if str(grp_raw) != grp:
                raise ValueError(f"节点 {title!r} 的 group 包含首尾空白: {grp_raw!r}")
            if grp in _RESERVED_OUTBOUND_TAGS:
                raise ValueError(f"节点 {title!r} 的 group={grp!r} 与内置保留 Tag 冲突")
            group_names.add(grp)

        title_to_node[title] = n

    for grp in group_names:
        if grp in title_to_node:
            raise ValueError(f"策略组名称 {grp!r} 与节点名称同名冲突，将导致 sing-box/Clash 出站 Tag 冲突")

    for title, n in title_to_node.items():
        raw_detour = str(n.get("detour") or "")
        detour = raw_detour.strip()
        if not detour:
            continue
        if raw_detour != detour:
            raise ValueError(f"链式节点 {title!r} 的 detour 包含首尾空白: {raw_detour!r}")
        if detour not in title_to_node:
            raise ValueError(f"链式节点 {title!r} 引用的前置节点 detour={detour!r} 不存在")
        if not n.get("disabled") and title_to_node[detour].get("disabled"):
            raise ValueError(f"活跃链式节点 {title!r} 引用的前置节点 detour={detour!r} 已被暂停隐藏 (disabled=true)")
        visited_order = [title]
        visited_set = {title}
        cur = detour
        while cur:
            if cur in visited_set:
                raise ValueError(f"检测到链式节点 detour 环路: {' -> '.join(visited_order + [cur])}")
            visited_order.append(cur)
            visited_set.add(cur)
            nxt_node = title_to_node.get(cur)
            cur = str(nxt_node.get("detour") or "").strip() if nxt_node else ""


def _pack_secret_bindings(
    base_name: str,
    compact_json: str,
    max_chunk_bytes: int = MAX_WORKER_SECRET_BYTES,
    max_chunks: int = MAX_WORKER_SECRET_CHUNKS,
) -> tuple[list[dict], bool]:
    """Pack JSON into one secret_text if <=4.5KB, or UTF-8 safe indexed chunks (<base_name>_0..N) to avoid plaintext fallback."""
    if len(compact_json.encode("utf-8")) <= max_chunk_bytes:
        return [{"type": "secret_text", "name": base_name, "text": compact_json}], True

    chunks = []
    buf = []
    buf_bytes = 0
    for ch in compact_json:
        ch_bytes = len(ch.encode("utf-8"))
        if buf and buf_bytes + ch_bytes > max_chunk_bytes:
            chunks.append("".join(buf))
            buf = [ch]
            buf_bytes = ch_bytes
        else:
            buf.append(ch)
            buf_bytes += ch_bytes
    if buf:
        chunks.append("".join(buf))

    if len(chunks) > max_chunks:
        return [], False
    bindings = [
        {"type": "secret_text", "name": f"{base_name}_{idx}", "text": chunk}
        for idx, chunk in enumerate(chunks)
    ]
    return bindings, True


def _js_json_dumps(obj, **kwargs) -> str:
    """Serialize JSON safely for embedding into JS source literals (escaping U+2028/U+2029)."""
    return json.dumps(obj, **kwargs).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def build_worker_modules(
    nodes: list,
    whitelist_map: dict,
    admin_key: str,
    accounts_map: dict = None,
    vms_meta: dict = None,
    relay_pools_meta: dict = None,
    report_secret: str = "",
    externalize_secrets: bool = True,
    use_wl_secret: bool = None,
    use_nodes_secret: bool = None,
    use_accounts_secret: bool = None,
    use_vms_meta_secret: bool = None,
    use_relay_pools_meta_secret: bool = None,
    secret_manifest: dict = None,
    root_domain: str = None,
    custom_hostname: str = None,
    portal_direct_ips: list = None,
    ipv6_direct_hosts: list = None,
    ipv6_direct_cidrs: list = None,
    storage_mode: str = None,
    worker_dir: str = WORKER_DIR,
) -> dict[str, str]:
    """读取 worker/ 原生 ES Module 源码并渲染编译期配置模块 build_env.js，返回 {posix_rel_path: source_str}。"""
    if not os.path.isdir(worker_dir):
        raise FileNotFoundError(f"Worker 多模块源码目录不存在: {worker_dir}")
    tpl_path = os.path.join(worker_dir, "build_env.template.js")
    if not os.path.isfile(tpl_path):
        raise FileNotFoundError(f"缺少编译期配置模板: {tpl_path}")

    accounts_map = accounts_map or {}
    vms_meta = vms_meta or {}
    relay_pools_meta = relay_pools_meta or {}
    eff_direct_ips = portal_direct_ips or PORTAL_DIRECT_IPS
    eff_ipv6_hosts = ipv6_direct_hosts if ipv6_direct_hosts is not None else IPV6_DIRECT_HOSTS
    eff_ipv6_cidrs = ipv6_direct_cidrs if ipv6_direct_cidrs is not None else IPV6_DIRECT_CIDRS
    eff_storage_mode = (storage_mode or STORAGE_MODE or "kv_only").strip()
    if eff_storage_mode not in _ALLOWED_STORAGE_MODES:
        raise ValueError(f"非法 STORAGE_MODE: {eff_storage_mode!r}")

    eff_manifest = dict(secret_manifest or {})
    if externalize_secrets:
        wl_compact = _js_json_dumps(whitelist_map, ensure_ascii=False, separators=(",", ":"))
        nodes_compact = _js_json_dumps(nodes, ensure_ascii=False, separators=(",", ":"))
        acc_compact = _js_json_dumps(accounts_map, ensure_ascii=False, separators=(",", ":"))
        vms_compact = _js_json_dumps(vms_meta, ensure_ascii=False, separators=(",", ":"))
        pools_compact = _js_json_dumps(relay_pools_meta, ensure_ascii=False, separators=(",", ":"))
        for b_name, compact_str, flag_val in (
            ("WHITELIST_JSON", wl_compact, use_wl_secret),
            ("NODES_JSON", nodes_compact, use_nodes_secret),
            ("ACCOUNTS_JSON", acc_compact, use_accounts_secret),
            ("VMS_META_JSON", vms_compact, use_vms_meta_secret),
            ("RELAY_POOLS_META_JSON", pools_compact, use_relay_pools_meta_secret),
        ):
            packed, packed_ok = _pack_secret_bindings(b_name, compact_str)
            eff_ok = packed_ok if flag_val is None else bool(flag_val)
            if eff_ok and b_name not in eff_manifest:
                eff_manifest[b_name] = [b["name"] for b in packed]
            if b_name == "WHITELIST_JSON":
                use_wl_secret = eff_ok
            elif b_name == "NODES_JSON":
                use_nodes_secret = eff_ok
            elif b_name == "ACCOUNTS_JSON":
                use_accounts_secret = eff_ok
            elif b_name == "VMS_META_JSON":
                use_vms_meta_secret = eff_ok
            elif b_name == "RELAY_POOLS_META_JSON":
                use_relay_pools_meta_secret = eff_ok
        wl_json = "{}" if use_wl_secret else _js_json_dumps(whitelist_map, ensure_ascii=False, indent=2)
        ak_json = '""'
        rs_json = '""'
        nodes_json = "[]" if use_nodes_secret else _js_json_dumps(nodes, ensure_ascii=False, indent=2)
        acc_json = "{}" if use_accounts_secret else _js_json_dumps(accounts_map, ensure_ascii=False, indent=2)
        vms_json = "{}" if use_vms_meta_secret else _js_json_dumps(vms_meta, ensure_ascii=False, indent=2)
        pools_json = "{}" if use_relay_pools_meta_secret else _js_json_dumps(relay_pools_meta, ensure_ascii=False, indent=2)
    else:
        wl_json = _js_json_dumps(whitelist_map, ensure_ascii=False, indent=2)
        ak_json = _js_json_dumps(admin_key, ensure_ascii=False)
        rs_json = _js_json_dumps(report_secret or "", ensure_ascii=False)
        nodes_json = _js_json_dumps(nodes, ensure_ascii=False, indent=2)
        acc_json = _js_json_dumps(accounts_map, ensure_ascii=False, indent=2)
        vms_json = _js_json_dumps(vms_meta, ensure_ascii=False, indent=2)
        pools_json = _js_json_dumps(relay_pools_meta, ensure_ascii=False, indent=2)

    eff_root = (root_domain or ROOT_DOMAIN).strip().strip(".")
    eff_host = (custom_hostname or CUSTOM_HOSTNAME).strip().rstrip(".")
    replacements = {
        "__WHITELIST_JSON__": wl_json,
        "__ADMIN_KEY_JSON__": ak_json,
        "__REPORT_SECRET_JSON__": rs_json,
        "__NODES_JSON__": nodes_json,
        "__ACCOUNTS_JSON__": acc_json,
        "__VMS_META_JSON__": vms_json,
        "__RELAY_POOLS_META_JSON__": pools_json,
        "__SECRET_MANIFEST_JSON__": _js_json_dumps(eff_manifest, ensure_ascii=False, separators=(",", ":")),
        "__ROOT_DOMAIN_JSON__": _js_json_dumps(eff_root, ensure_ascii=False),
        "__CUSTOM_HOSTNAME_JSON__": _js_json_dumps(eff_host, ensure_ascii=False),
        "__PORTAL_DIRECT_IPS_JSON__": _js_json_dumps(eff_direct_ips, ensure_ascii=False),
        "__IPV6_DIRECT_HOSTS_JSON__": _js_json_dumps(eff_ipv6_hosts, ensure_ascii=False),
        "__IPV6_DIRECT_CIDRS_JSON__": _js_json_dumps(eff_ipv6_cidrs, ensure_ascii=False),
        "__STORAGE_MODE_JSON__": _js_json_dumps(eff_storage_mode, ensure_ascii=False),
    }
    with open(tpl_path, "r", encoding="utf-8") as tf:
        tpl_text = tf.read()
    pattern = re.compile("|".join(re.escape(k) for k in replacements))
    rendered_env_js = pattern.sub(lambda m: replacements[m.group(0)], tpl_text)

    modules: dict[str, str] = {}
    for root, _, files in os.walk(worker_dir):
        for fn in sorted(files):
            if not fn.endswith(".js") or fn == "build_env.template.js":
                continue
            full_p = os.path.join(root, fn)
            rel_posix = os.path.relpath(full_p, worker_dir).replace("\\", "/")
            if rel_posix == "build_env.js":
                modules[rel_posix] = rendered_env_js
            else:
                with open(full_p, "r", encoding="utf-8") as mf:
                    modules[rel_posix] = mf.read()
    modules["build_env.js"] = rendered_env_js
    if "index.js" not in modules:
        raise FileNotFoundError(f"Worker 入口模块缺失: {os.path.join(worker_dir, 'index.js')}")
    return modules


def build_worker_code(**kwargs) -> str:
    """兼容旧单字符串接口：按模块顺序拼接全部渲染后 ES Module 源码（用于脱敏断言与归档导出）。"""
    modules = build_worker_modules(**kwargs)
    return "\n\n".join(f"// === module: {name} ===\n{src}" for name, src in sorted(modules.items()))


def _check_worker_modules(modules: dict[str, str]) -> None:
    """若本机存在 node，则执行逐模块 ES Module 语法预检 + 完整入口模块图动态导入校验。"""
    node_bin = shutil.which("node")
    if not node_bin:
        print("[Warning] 本机未检测到 node，跳过 Worker ES Module 语法与导入图预检")
        return
    with tempfile.TemporaryDirectory(prefix="sub-portal-check-") as td:
        with open(os.path.join(td, "package.json"), "w", encoding="utf-8") as pf:
            pf.write('{"type": "module"}\n')
        for mod_name, mod_src in sorted(modules.items()):
            out_p = os.path.join(td, *mod_name.split("/"))
            os.makedirs(os.path.dirname(out_p), exist_ok=True)
            with open(out_p, "w", encoding="utf-8", newline="\n") as mf:
                mf.write(mod_src)
        check_lines = ["import { pathToFileURL } from 'node:url';"]
        for mod_name in sorted(modules.keys()):
            out_p = os.path.join(td, *mod_name.split("/"))
            check_lines.append(f"await import(pathToFileURL({json.dumps(out_p)}).href);")
        entry_p = os.path.join(td, "index.js")
        check_lines.append(
            f"const w = (await import(pathToFileURL({json.dumps(entry_p)}).href)).default;"
            "if (typeof w?.fetch !== 'function') { console.error('index.js missing default.fetch'); process.exit(2); }"
        )
        proc_imp = subprocess.run(
            [node_bin, "--input-type=module", "-e", "\n".join(check_lines)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
        if proc_imp.returncode != 0:
            err_msg = proc_imp.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Worker ES Module 全模块语法与导入图预检失败 (exit={proc_imp.returncode}):\n{err_msg}")


def _run_predeploy_worker_tests() -> None:
    """部署前执行本地 Worker 运行时离线回归门禁（tests/test_worker_runtime.mjs）。"""
    test_script = os.path.join(TESTS_DIR, "test_worker_runtime.mjs")
    if not os.path.isfile(test_script):
        return
    node_bin = shutil.which("node")
    if not node_bin:
        print("[Warning] 本机未检测到 node，跳过部署前 Worker 离线回归单测")
        return
    proc = subprocess.run(
        [node_bin, test_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )
    if proc.returncode != 0:
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"部署前 Worker 离线回归单测未通过 (exit={proc.returncode}):\n{out}\n{err}")


def _build_vms_meta_from_registry(reg: dict) -> dict:
    meta = {}
    for full_id, info in (reg.get("vms") or {}).items():
        short_id = str(full_id)[:8]
        if short_id in meta and meta[short_id].get("full_id") != full_id:
            raise ValueError(
                f"检测到 VM 短 ID 冲突 ({short_id}): {meta[short_id].get('full_id')!r} 与 {full_id!r}"
            )
        meta[short_id] = {
            "label": info.get("label") or short_id,
            "full_id": full_id,
            "region": info.get("region") or "",
        }
    return meta


def _build_relay_pools_meta_from_registry(reg: dict) -> dict:
    """Build non-secret pool quota & exit title metadata for Worker accounting and display."""
    pools_meta = {}
    for pid, pcfg in (reg.get("relay_pools") or {}).items():
        entry_vm_id = str(pcfg.get("entry_vm_id") or "")
        exits_meta = {}
        for ex in (pcfg.get("exits") or []):
            ek = str(ex.get("key") or "").strip()
            if ek:
                exits_meta[ek] = {
                    "title": ex.get("title") or ek,
                    "region": ex.get("region") or "",
                }
        pool_entry = {
            "label": pcfg.get("label") or "落地IP",
            "group": pcfg.get("group") or "🌐 落地IP",
            "entry_short_id": entry_vm_id[:8],
            "quota_gb": float(pcfg.get("quota_gb") or 100),
            "reset_day": int(pcfg.get("reset_day") or 1),
            "offset_bytes": int(pcfg.get("offset_bytes") or 0),
            "exits": exits_meta,
        }
        offset_month = str(pcfg.get("offset_month") or "").strip()
        if offset_month:
            pool_entry["offset_month"] = offset_month
        offset_cycle_start = str(pcfg.get("offset_cycle_start") or "").strip()
        if offset_cycle_start:
            pool_entry["offset_cycle_start"] = offset_cycle_start
        pools_meta[pid] = pool_entry
    return pools_meta


def _build_portal_qr_payloads(token: str, hostname: str) -> list[tuple[str, str]]:
    """Build all raw subscription URLs and Deep Links rendered in the portal QR modal."""
    enc_tk = urllib.parse.quote(str(token), safe="")
    origin = f"https://{hostname}"
    singbox_url = f"{origin}/sing-box.json?token={enc_tk}"
    singbox_global_url = f"{origin}/sing-box-global.json?token={enc_tk}"
    clash_url = f"{origin}/clash.yaml?token={enc_tk}"
    shadowrocket_url = f"{origin}/shadowrocket.yaml?token={enc_tk}"
    raw_sub_url = f"{origin}/sub.txt?token={enc_tk}"
    sr_b64 = base64.urlsafe_b64encode(shadowrocket_url.encode("utf-8")).decode("ascii").rstrip("=")
    return [
        ("sing-box.json URL", singbox_url),
        ("sing-box Deep Link", f"sing-box://import-remote-profile?url={urllib.parse.quote(singbox_url, safe='')}#{urllib.parse.quote('私有极速网关', safe='')}"),
        ("sing-box-global.json URL", singbox_global_url),
        ("sing-box-global Deep Link", f"sing-box://import-remote-profile?url={urllib.parse.quote(singbox_global_url, safe='')}#{urllib.parse.quote('私有网关·全局接管', safe='')}"),
        ("clash.yaml URL", clash_url),
        ("clash Deep Link", f"clash://install-config?url={urllib.parse.quote(clash_url, safe='')}&name={urllib.parse.quote('私有极速网关', safe='')}"),
        ("shadowrocket.yaml URL", shadowrocket_url),
        ("shadowrocket Deep Link", f"shadowrocket://add/sub://{sr_b64}?remark={urllib.parse.quote('私有极速网关', safe='')}"),
        ("sub.txt URL", raw_sub_url),
    ]


def _build_multipart_payload(metadata: dict, modules: dict[str, str], boundary: str) -> bytes:
    lines = [
        f"--{boundary}",
        'Content-Disposition: form-data; name="metadata"',
        "Content-Type: application/json",
        "",
        json.dumps(metadata),
    ]
    for mod_name, mod_src in sorted(modules.items()):
        lines.extend([
            f"--{boundary}",
            f'Content-Disposition: form-data; name="{mod_name}"; filename="{mod_name}"',
            "Content-Type: application/javascript+module",
            "",
            mod_src,
        ])
    lines.extend([f"--{boundary}--", ""])
    return "\r\n".join(lines).encode("utf-8")


def get_portal_config(auto_provision: bool = False) -> dict:
    """Resolve Cloudflare account/zone/KV/D1 settings from .env, optionally auto-provisioning KV."""
    root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", "example.com").strip().strip(".")
    custom_hostname = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip().rstrip(".")
    account_id = get_secret("CF_ACCOUNT_ID", "").strip()
    zone_id = get_secret("CF_ZONE_ID", "").strip()
    kv_id = get_secret("CF_PORTAL_KV_ID", "").strip()
    d1_id = get_secret("CF_PORTAL_D1_ID", "").strip()
    storage_mode = get_secret("CF_PORTAL_STORAGE_MODE", "kv_only").strip() or "kv_only"

    if auto_provision:
        from cf_edge import ensure_kv_namespace, resolve_zone_and_account
        from common_env import upsert_env_vars

        account_id, zone_id, root_domain = resolve_zone_and_account(root_domain)
        custom_hostname = get_secret("CF_PORTAL_HOSTNAME", f"sub.{root_domain}").strip().rstrip(".")
        if not kv_id:
            kv_id = ensure_kv_namespace(account_id, title="PORTAL_KV")
        upsert_env_vars(
            {
                "CF_ACCOUNT_ID": account_id,
                "CF_ZONE_ID": zone_id,
                "CF_PORTAL_ROOT_DOMAIN": root_domain,
                "CF_PORTAL_HOSTNAME": custom_hostname,
                "CF_PORTAL_KV_ID": kv_id,
            }
        )

    return {
        "account_id": account_id,
        "zone_id": zone_id,
        "root_domain": root_domain,
        "custom_hostname": custom_hostname,
        "kv_id": kv_id,
        "d1_id": d1_id,
        "storage_mode": storage_mode,
    }


def update_portal(
    nodes: list = None,
    whitelist_map: dict = None,
    admin_key: str = None,
    accounts_map: dict = None,
    vms_meta: dict = None,
    relay_pools_meta: dict = None,
    report_secret: str = None,
    registry_path: str = REGISTRY_PATH,
    dry_run: bool = False,
    dump_js_path: str = None,
    dump_dir_path: str = None,
    skip_tests: bool = False,
    bind_domain: bool = False,
) -> bool:
    eff_account_id = get_secret("CF_ACCOUNT_ID", ACCOUNT_ID).strip()
    eff_token = get_secret("CF_API_TOKEN", TOKEN).strip()
    eff_key = (get_secret("CF_ACCOUNT_KEY") or get_secret("CF_API_KEY") or KEY).strip()
    eff_root_domain = get_secret("CF_PORTAL_ROOT_DOMAIN", ROOT_DOMAIN).strip().strip(".")
    eff_hostname = get_secret("CF_PORTAL_HOSTNAME", f"sub.{eff_root_domain}").strip().rstrip(".")
    eff_kv_id = get_secret("CF_PORTAL_KV_ID", KV_ID).strip()
    eff_d1_id = get_secret("CF_PORTAL_D1_ID", D1_DB_ID).strip()
    eff_storage_mode = get_secret("CF_PORTAL_STORAGE_MODE", STORAGE_MODE).strip() or "kv_only"

    if not dry_run and not eff_token and not eff_key:
        raise RuntimeError("缺少 Cloudflare 凭据，请配置 CF_API_TOKEN 或 CF_API_KEY/CF_ACCOUNT_KEY (.env)")
    if not dry_run and not eff_account_id:
        raise RuntimeError("缺少 CF_ACCOUNT_ID (.env)，请先运行 `python natnet.py init` 自动推导")
    if not dry_run and not eff_kv_id:
        raise RuntimeError("缺少 CF_PORTAL_KV_ID (.env)，请先运行 `python natnet.py init` 自动创建")
    reg = load_registry(registry_path)
    if nodes is None:
        nodes = reg.get("nodes", [])
    if whitelist_map is None:
        whitelist_map = reg.get("whitelist", DEFAULT_WHITELIST_MAP)
    if admin_key is None:
        reg_admin_key = str(reg.get("admin_key") or "").strip()
        env_admin_key = str(DEFAULT_ADMIN_KEY or get_secret("PORTAL_ADMIN_KEY") or "").strip()
        if env_admin_key and reg_admin_key and env_admin_key != reg_admin_key:
            raise RuntimeError(
                "安全中止 (Fail-Closed): .env 中的 PORTAL_ADMIN_KEY 与 nodes_registry.json 残留的 admin_key 不一致，"
                "请先清理注册表中的旧 admin_key 或统一密钥后再部署！"
            )
        admin_key = env_admin_key or reg_admin_key
    if accounts_map is None:
        accounts_map = reg.get("accounts", {})
    if vms_meta is None:
        vms_meta = _build_vms_meta_from_registry(reg)
    if relay_pools_meta is None:
        relay_pools_meta = _build_relay_pools_meta_from_registry(reg)
    if report_secret is None:
        report_secret = DEFAULT_REPORT_SECRET or get_secret("PORTAL_REPORT_SECRET")
    if not admin_key:
        raise RuntimeError("缺少 PORTAL_ADMIN_KEY 或 nodes_registry.json 中的 admin_key")
    if not report_secret:
        raise RuntimeError("缺少 PORTAL_REPORT_SECRET (.env)，拒绝部署以免借 keep_bindings=[] 删除线上 REPORT_SECRET 导致全网流量上报 404")
    if not whitelist_map:
        raise RuntimeError("whitelist 为空，拒绝部署以免清空全站白名单访问权限")
    if not accounts_map:
        raise RuntimeError("whitelist 非空但 accounts_map 为空，请先运行 narwhal_cli.py sync-users 生成一人一密凭据")
    _validate_portal_topology(
        nodes,
        eff_root_domain,
        eff_hostname,
        kv_id=eff_kv_id,
        portal_direct_ips=PORTAL_DIRECT_IPS,
        ipv6_direct_hosts=IPV6_DIRECT_HOSTS,
        ipv6_direct_cidrs=IPV6_DIRECT_CIDRS,
        storage_mode=eff_storage_mode,
        d1_db_id=eff_d1_id,
        whitelist_map=whitelist_map,
        accounts_map=accounts_map,
    )

    max_qr_bytes = 287
    for tk in whitelist_map:
        payloads = _build_portal_qr_payloads(tk, eff_hostname)
        worst_label, worst_payload = max(payloads, key=lambda item: len(item[1].encode("utf-8")))
        worst_bytes = len(worst_payload.encode("utf-8"))
        tk_masked = mask_secret(tk, head=4, tail=2)
        if worst_bytes > max_qr_bytes:
            over_items = [
                f"{lbl}={len(pl.encode('utf-8'))}B"
                for lbl, pl in payloads
                if len(pl.encode("utf-8")) > max_qr_bytes
            ]
            print(f"[Warning] Token {tk_masked} 存在超出前端 QR V12 上限 ({max_qr_bytes} 字节) 的载荷 ({', '.join(over_items)})，换域/轮换时请缩短域名或 Token")
        elif worst_bytes > 260:
            print(f"[Info] Token {tk_masked} 最长 QR 载荷 [{worst_label}] 为 {worst_bytes}/{max_qr_bytes} 字节，换域时建议控制新域名长度")

    wl_compact = _js_json_dumps(whitelist_map, ensure_ascii=False, separators=(",", ":"))
    nodes_compact = _js_json_dumps(nodes, ensure_ascii=False, separators=(",", ":"))
    acc_compact = _js_json_dumps(accounts_map, ensure_ascii=False, separators=(",", ":"))
    vms_compact = _js_json_dumps(vms_meta, ensure_ascii=False, separators=(",", ":"))
    pools_compact = _js_json_dumps(relay_pools_meta, ensure_ascii=False, separators=(",", ":"))

    wl_bindings, use_wl_secret = _pack_secret_bindings("WHITELIST_JSON", wl_compact)
    nodes_bindings, use_nodes_secret = _pack_secret_bindings("NODES_JSON", nodes_compact)
    acc_bindings, use_accounts_secret = _pack_secret_bindings("ACCOUNTS_JSON", acc_compact)
    vms_bindings, use_vms_meta_secret = _pack_secret_bindings("VMS_META_JSON", vms_compact)
    pools_bindings, use_relay_pools_meta_secret = _pack_secret_bindings("RELAY_POOLS_META_JSON", pools_compact)
    for b_name, ok, raw_s in (
        ("WHITELIST_JSON", use_wl_secret, wl_compact),
        ("NODES_JSON", use_nodes_secret, nodes_compact),
        ("ACCOUNTS_JSON", use_accounts_secret, acc_compact),
        ("VMS_META_JSON", use_vms_meta_secret, vms_compact),
        ("RELAY_POOLS_META_JSON", use_relay_pools_meta_secret, pools_compact),
    ):
        if not ok:
            raise RuntimeError(
                f"{b_name} 体积过大 ({len(raw_s.encode('utf-8'))} B) 超出 {MAX_WORKER_SECRET_CHUNKS} 片上限"
                f" ({MAX_WORKER_SECRET_CHUNKS * MAX_WORKER_SECRET_BYTES} B)，拒绝明文降级内嵌至 Worker 源码"
            )

    secret_manifest = {}
    for b_name, ok, b_list in (
        ("WHITELIST_JSON", use_wl_secret, wl_bindings),
        ("NODES_JSON", use_nodes_secret, nodes_bindings),
        ("ACCOUNTS_JSON", use_accounts_secret, acc_bindings),
        ("VMS_META_JSON", use_vms_meta_secret, vms_bindings),
        ("RELAY_POOLS_META_JSON", use_relay_pools_meta_secret, pools_bindings),
    ):
        if ok and b_list:
            secret_manifest[b_name] = [b["name"] for b in b_list]

    modules = build_worker_modules(
        nodes=nodes,
        whitelist_map=whitelist_map,
        admin_key=admin_key,
        accounts_map=accounts_map,
        vms_meta=vms_meta,
        relay_pools_meta=relay_pools_meta,
        report_secret=report_secret,
        root_domain=eff_root_domain,
        custom_hostname=eff_hostname,
        storage_mode=eff_storage_mode,
        externalize_secrets=True,
        use_wl_secret=use_wl_secret,
        use_nodes_secret=use_nodes_secret,
        use_accounts_secret=use_accounts_secret,
        use_vms_meta_secret=use_vms_meta_secret,
        use_relay_pools_meta_secret=use_relay_pools_meta_secret,
        secret_manifest=secret_manifest,
    )

    _check_worker_modules(modules)
    if not skip_tests:
        _run_predeploy_worker_tests()

    bindings = [
        {
            "type": "kv_namespace",
            "name": "PORTAL_KV",
            "namespace_id": eff_kv_id,
        },
        {
            "type": "secret_text",
            "name": "ADMIN_KEY",
            "text": str(admin_key),
        },
        *wl_bindings,
        *nodes_bindings,
        *acc_bindings,
        *vms_bindings,
        *pools_bindings,
    ]
    if eff_d1_id:
        bindings.append({
            "type": "d1",
            "name": "PORTAL_DB",
            "id": eff_d1_id,
        })
    if report_secret:
        bindings.append({
            "type": "secret_text",
            "name": "REPORT_SECRET",
            "text": str(report_secret),
        })
    token_hash_pepper = str(get_secret("PORTAL_TOKEN_HASH_PEPPER") or "").strip()
    if token_hash_pepper:
        bindings.append({
            "type": "secret_text",
            "name": "TOKEN_HASH_PEPPER",
            "text": token_hash_pepper,
        })

    boundary = "----FormBoundary" + uuid.uuid4().hex
    metadata = {
        "main_module": "index.js",
        "compatibility_date": "2026-11-01",
        "bindings": bindings,
        "keep_bindings": [],
    }
    payload = _build_multipart_payload(metadata, modules, boundary)
    total_chars = sum(len(s) for s in modules.values())

    if dump_dir_path:
        os.makedirs(dump_dir_path, exist_ok=True)
        for mod_name, mod_src in sorted(modules.items()):
            out_p = os.path.join(dump_dir_path, *mod_name.split("/"))
            os.makedirs(os.path.dirname(out_p), exist_ok=True)
            with open(out_p, "w", encoding="utf-8", newline="\n") as df:
                df.write(mod_src)
        print(f"[Info] 已导出 {len(modules)} 个渲染后 Worker ES Module 至目录: {dump_dir_path}")

    if dump_js_path:
        combined = "\n\n".join(f"// === module: {n} ===\n{s}" for n, s in sorted(modules.items()))
        with open(dump_js_path, "w", encoding="utf-8", newline="\n") as df:
            df.write(combined)
        print(f"[Info] 已导出合并审阅快照至: {dump_js_path}")

    active_node_cnt = sum(1 for n in nodes if not n.get("disabled"))
    disabled_node_cnt = len(nodes) - active_node_cnt
    node_cnt_desc = f"{active_node_cnt}" + (f" [+{disabled_node_cnt} 暂停隐藏]" if disabled_node_cnt else "")
    if dry_run:
        print(
            f"[DRY-RUN] Worker ({SCRIPT_NAME}) 本地多模块渲染与 Secret 分片校验通过 "
            f"(模块数={len(modules)}, 总源码 {total_chars} chars, bindings={len(bindings)}, 活跃节点={node_cnt_desc}, 独立账号={len(accounts_map)})"
        )
        return True

    headers = get_cf_auth_headers()
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    upload_url = f"https://api.cloudflare.com/client/v4/accounts/{eff_account_id}/workers/scripts/{SCRIPT_NAME}"

    try:
        status, _, _, raw = http_request_with_fallback(
            upload_url,
            method="PUT",
            headers=headers,
            data=payload,
            timeout=30,
            include_env=True,
            channel_cache=_PROXY_STATE,
            err_prefix="上传 Worker 失败",
            retry_statuses=(429, 502, 503, 504),
        )
    except Exception as e:
        print(f"[Error] {e}")
        return False

    if status >= 400:
        print(f"[Error] Cloudflare API 返回 HTTP {status}: {raw.decode('utf-8', errors='replace')}")
        return False

    try:
        resp_data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as e:
        print(f"[Error] Cloudflare API 返回非 JSON 响应 (HTTP {status}): {e}")
        return False

    if resp_data.get("success"):
        desired_secrets = {b["name"] for b in bindings if b.get("type") == "secret_text"}
        secrets_url = f"{upload_url}/secrets"
        list_headers = get_cf_auth_headers()
        try:
            s_status, _, _, s_raw = http_request_with_fallback(
                secrets_url,
                method="GET",
                headers=list_headers,
                timeout=20,
                include_env=True,
                channel_cache=_PROXY_STATE,
                err_prefix="查询 Worker Secrets 失败",
            )
            if s_status < 400:
                existing_secrets = [
                    item.get("name", "")
                    for item in (json.loads(s_raw.decode("utf-8")).get("result") or [])
                    if isinstance(item, dict) and item.get("name")
                ]
                managed_prefixes = ("WHITELIST_JSON", "NODES_JSON", "ACCOUNTS_JSON", "VMS_META_JSON", "RELAY_POOLS_META_JSON", "REPORT_SECRET", "TOKEN_HASH_PEPPER")
                for s_name in existing_secrets:
                    is_managed_stale = s_name not in desired_secrets and (
                        s_name == "MANAGED_SSH_JSON"
                        or any(s_name == p or s_name.startswith(f"{p}_") for p in managed_prefixes)
                    )
                    if is_managed_stale:
                        del_status, _, _, del_raw = http_request_with_fallback(
                            f"{secrets_url}/{s_name}",
                            method="DELETE",
                            headers=get_cf_auth_headers(),
                            timeout=20,
                            include_env=True,
                            channel_cache=_PROXY_STATE,
                            err_prefix=f"清理过期 Secret {s_name} 失败",
                        )
                        if del_status < 400:
                            print(f"[Info] 已清理过期 Worker Secret 绑定: {s_name}")
                        else:
                            print(f"[Warning] 清理过期 Secret {s_name} 返回 HTTP {del_status}: {del_raw.decode('utf-8', errors='replace')}")
        except Exception as e:
            print(f"[Warning] 检查/清理过期 Worker Secrets 时出错（不影响主流程）: {e}")

        if bind_domain:
            from cf_edge import ensure_worker_custom_domain_and_lockdown, resolve_zone_and_account

            acc_id, z_id, _ = resolve_zone_and_account(eff_root_domain)
            ensure_worker_custom_domain_and_lockdown(
                account_id=acc_id,
                zone_id=z_id,
                script_name=SCRIPT_NAME,
                hostname=eff_hostname,
            )

        print(f"[OK] Cloudflare Worker ({SCRIPT_NAME}) 已成功热更新！(模块数: {len(modules)}, 活跃节点: {node_cnt_desc}, 独立账号: {len(accounts_map)}, Multi-Module ES)")
        print(f"生产控制台: https://{eff_hostname}")
        print(f"安全审计看板: https://{eff_hostname}/admin (密钥见 .env PORTAL_ADMIN_KEY)")
        return True
    else:
        print(f"[Error] 更新失败: {resp_data}")
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Cloudflare Worker (sub-portal) 原生多模块渲染与热更新工具")
    parser.add_argument("--dry-run", action="store_true", help="仅本地渲染 Worker 多模块与校验 Secret 分片，不触发线上部署")
    parser.add_argument("--dump-dir", default=None, help="将渲染后的全部 Worker ES Module 导出至指定目录")
    parser.add_argument("--dump-js", default=None, help="将渲染后的 Worker 模块合并快照导出至指定路径")
    parser.add_argument("--registry", default=REGISTRY_PATH, help="自定义 nodes_registry.json 路径")
    parser.add_argument("--skip-tests", action="store_true", help="跳过部署前离线 Worker 回归单测（仅应急使用）")
    args = parser.parse_args()
    try:
        ok = update_portal(
            registry_path=args.registry,
            dry_run=args.dry_run,
            dump_js_path=args.dump_js,
            dump_dir_path=args.dump_dir,
            skip_tests=args.skip_tests,
        )
        return 0 if ok else 1
    except Exception as exc:
        print(f"[Error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
