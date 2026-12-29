#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Shared environment loader, secret manager, file locking, and resilient HTTP client
for Sharizilla-NatNet.

Strictly loads configuration from project-local `.env` (or explicit `NATNET_ENV_FILE`)
and OS environment variables, with zero hardcoded personal credentials or external
home-directory secret paths.
"""

import contextlib
import http.client
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None
try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_ENV_FILE = os.path.join(PROJECT_ROOT, ".env")
DEFAULT_REGISTRY_FILE = os.path.join(PROJECT_ROOT, "nodes_registry.json")

# Common local proxy ports for resilient CLI fallback when running behind TUN / local clients
DEFAULT_PROXY_PORTS = (2080, 7897, 10808, 7890, 6789)

# Clean alias mapping
SECRET_ALIASES = {
    "CF_PORTAL_ROOT_DOMAIN": ("CF_PORTAL_ROOT_DOMAIN", "CF_DOMAIN"),
}

_SECRETS_CACHE: dict = {}
_SECRETS_LOCK = threading.RLock()
_CHANNEL_CACHE_LOCK = threading.RLock()
_SESSION_LOCAL = threading.local()
_SECRET_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def get_env_file_path() -> str:
    return os.environ.get("NATNET_ENV_FILE") or DEFAULT_ENV_FILE


def get_registry_path() -> str:
    return os.environ.get("NATNET_REGISTRY_FILE") or DEFAULT_REGISTRY_FILE


def ensure_utf8_stdio() -> None:
    """Ensure stdout/stderr use UTF-8 with replacement on Windows consoles."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def mask_secret(val: str, head: int = 4, tail: int = 4) -> str:
    """Mask sensitive values safely without overlapping head/tail slices."""
    if not val:
        return "(empty)"
    s = str(val)
    if len(s) <= 4:
        return "***"
    if len(s) <= head + tail:
        return f"{s[:2]}***"
    return f"{s[:head]}****{s[-tail:]}"


def get_http_session(channel_key: str, trust_env: bool = False):
    """Return a thread-local Keep-Alive requests.Session pooled by channel (stateless via cookie clearing)."""
    import requests
    from requests.adapters import HTTPAdapter

    cache = getattr(_SESSION_LOCAL, "sessions", None)
    if cache is None:
        cache = {}
        _SESSION_LOCAL.sessions = cache
    key = (str(channel_key or "direct"), bool(trust_env))
    sess = cache.get(key)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = bool(trust_env)
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        cache[key] = sess
    return sess


def reset_http_session(channel_key: str, trust_env: bool = False) -> None:
    """Close and evict a thread-local requests.Session after transport failure to avoid stale sockets."""
    cache = getattr(_SESSION_LOCAL, "sessions", None)
    if not isinstance(cache, dict):
        return
    key = (str(channel_key or "direct"), bool(trust_env))
    sess = cache.pop(key, None)
    if sess is not None:
        try:
            sess.close()
        except Exception:
            pass


def harden_file_permissions(path: str) -> None:
    """Restrict sensitive local files (.env, nodes_registry.json) to current owner only."""
    if not os.path.exists(path):
        return
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if (domain and user) else user
        if principal:
            try:
                res = subprocess.run(
                    ["icacls", path, "/inheritance:r", "/grant:r", f"{principal}:F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if res.returncode != 0:
                    print(
                        f"[Warning] Windows ACL 收紧失败 ({path}, rc={res.returncode}): {(res.stderr or '').strip()}",
                        file=sys.stderr,
                    )
            except Exception as exc:
                print(f"[Warning] Windows ACL 收紧异常 ({path}): {exc}", file=sys.stderr)
    else:
        try:
            os.chmod(path, 0o600)
        except Exception as exc:
            print(f"[Warning] POSIX chmod 0600 失败 ({path}): {exc}", file=sys.stderr)


@contextlib.contextmanager
def file_lock(lock_path: str, timeout: float = 15.0):
    """Cross-process exclusive advisory file lock (Windows msvcrt / POSIX fcntl)."""
    abs_lock = os.path.abspath(os.path.expanduser(lock_path))
    parent = os.path.dirname(abs_lock)
    if parent:
        os.makedirs(parent, exist_ok=True)
    f = open(abs_lock, "a+b")
    locked = False
    deadline = time.monotonic() + max(1.0, float(timeout))
    try:
        while True:
            try:
                if _msvcrt is not None:
                    f.seek(0)
                    _msvcrt.locking(f.fileno(), _msvcrt.LK_NBLCK, 1)
                elif _fcntl is not None:
                    _fcntl.flock(f.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                locked = True
                break
            except OSError as exc:
                import errno as _errno
                is_contention = (
                    exc.errno in (_errno.EAGAIN, _errno.EACCES, getattr(_errno, "EDEADLK", -1))
                    or getattr(exc, "winerror", None) in (33, 36)
                )
                if not is_contention:
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"等待文件锁超时 ({timeout:.0f}s): {abs_lock}")
                time.sleep(0.05)
        yield
    finally:
        if locked:
            try:
                if _msvcrt is not None:
                    f.seek(0)
                    _msvcrt.locking(f.fileno(), _msvcrt.LK_UNLCK, 1)
                elif _fcntl is not None:
                    _fcntl.flock(f.fileno(), _fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            f.close()
        except OSError:
            pass


def load_secrets(env_file: str = None) -> dict:
    """Load KEY=VALUE pairs from local .env into os.environ without overwriting non-empty vars."""
    target = env_file or get_env_file_path()
    abs_path = os.path.abspath(os.path.expanduser(target))
    with _SECRETS_LOCK:
        if not os.path.exists(abs_path):
            return {}
        try:
            st = os.stat(abs_path)
            cache_key = (abs_path, getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)), st.st_size)
        except OSError:
            cache_key = None

        if cache_key and cache_key in _SECRETS_CACHE:
            loaded = dict(_SECRETS_CACHE[cache_key])
            for k, v in loaded.items():
                if not os.environ.get(k):
                    os.environ[k] = v
            return loaded

        loaded = {}
        with open(abs_path, "r", encoding="utf-8-sig") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                if k:
                    loaded[k] = v
                    if not os.environ.get(k):
                        os.environ[k] = v

        if cache_key:
            for old_k in [ck for ck in list(_SECRETS_CACHE.keys()) if ck[0] == abs_path]:
                _SECRETS_CACHE.pop(old_k, None)
            _SECRETS_CACHE[cache_key] = dict(loaded)
        return loaded


def get_secret(name: str, default: str = "") -> str:
    """Read a configuration/secret key from OS environment or project .env (supporting aliases)."""
    candidates = SECRET_ALIASES.get(name, (name,))
    for key in candidates:
        val = os.environ.get(key)
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    loaded = load_secrets()
    for key in candidates:
        val = loaded.get(key) or os.environ.get(key)
        if val is not None and str(val).strip() != "":
            return str(val).strip()
    return default


def _format_env_value(val: str) -> str:
    """Format value for .env so load_secrets() round-trips whitespace/quotes cleanly."""
    if not val:
        return ""
    if "\n" in val or "\r" in val:
        raise ValueError("环境变量值禁止包含换行符")
    needs_quote = (val != val.strip()) or (len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"))
    if needs_quote:
        if '"' not in val:
            return f'"{val}"'
        if "'" not in val:
            return f"'{val}'"
        raise ValueError("环境变量值同时包含单双引号且存在首尾空格/对称引号，无法在 .env 中无损序列化")
    return val


def upsert_secrets_in_place(updates: dict, secrets_file: str = None) -> None:
    """Update or append KEY=VALUE pairs in place (UTF-8 without BOM) under cross-process lock."""
    if not updates:
        return
    clean_updates: dict[str, str] = {}
    for k, v in updates.items():
        key = str(k).strip()
        if not _SECRET_KEY_RE.match(key):
            raise ValueError(f"非法环境变量键名: {key!r}")
        val = "" if v is None else str(v)
        if "\n" in val or "\r" in val:
            raise ValueError(f"环境变量 {key} 值禁止包含换行符")
        clean_updates[key] = val

    target = secrets_file or get_env_file_path()
    abs_path = os.path.abspath(os.path.expanduser(target))
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    lock_path = abs_path + ".lock"

    def _write_env_atomic(content: str) -> None:
        tmp_path = f"{abs_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        try:
            if os.name == "nt":
                with open(tmp_path, "w", encoding="utf-8", newline="\n") as tf:
                    tf.write(content)
                    tf.flush()
                    os.fsync(tf.fileno())
                harden_file_permissions(tmp_path)
            else:
                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as tf:
                    tf.write(content)
                    tf.flush()
                    os.fsync(tf.fileno())
            os.replace(tmp_path, abs_path)
            harden_file_permissions(abs_path)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    with _SECRETS_LOCK, file_lock(lock_path):
        if not os.path.exists(abs_path):
            lines = [f"{k}={_format_env_value(v)}" for k, v in clean_updates.items()]
            _write_env_atomic("\n".join(lines) + "\n")
        else:
            with open(abs_path, "r", encoding="utf-8", newline="") as f:
                raw = f.read().lstrip("\ufeff")
            lines = raw.splitlines()
            remaining = dict(clean_updates)
            seen_updated: set[str] = set()
            new_lines: list[str] = []
            for ln in lines:
                stripped = ln.strip()
                if stripped and not stripped.startswith("#") and "=" in stripped:
                    k_part = stripped.split("=", 1)[0].strip()
                    if k_part in remaining:
                        new_lines.append(f"{k_part}={_format_env_value(remaining.pop(k_part))}")
                        seen_updated.add(k_part)
                        continue
                    if k_part in seen_updated:
                        continue
                new_lines.append(ln)
            for k, v in remaining.items():
                new_lines.append(f"{k}={_format_env_value(v)}")
            _write_env_atomic("\n".join(new_lines) + "\n")

        for k, v in clean_updates.items():
            os.environ[k] = v
        for old_k in [ck for ck in list(_SECRETS_CACHE.keys()) if ck[0] == abs_path]:
            _SECRETS_CACHE.pop(old_k, None)


def upsert_env_vars(updates: dict, env_file: str = None) -> str:
    """Backward-compatible wrapper returning the updated .env path."""
    target = env_file or get_env_file_path()
    upsert_secrets_in_place(updates, secrets_file=target)
    return os.path.abspath(os.path.expanduser(target))


def is_non_retryable_write_exc(exc: BaseException, requests_mod=None) -> bool:
    """Fail-Closed guard preventing replay of non-idempotent writes after connect."""
    definite_midflight_types: tuple = (
        http.client.IncompleteRead,
        http.client.BadStatusLine,
        ConnectionResetError,
        ConnectionAbortedError,
        BrokenPipeError,
        ssl.SSLError,
    )
    connect_only_types: list = [ConnectionRefusedError, socket.gaierror]
    read_timeout_types: list = []
    if requests_mod is not None:
        req_exc = requests_mod.exceptions
        definite_midflight_types = definite_midflight_types + (
            req_exc.ReadTimeout,
            req_exc.ChunkedEncodingError,
            req_exc.ContentDecodingError,
        )
        connect_only_types.append(req_exc.ConnectTimeout)
        read_timeout_types.append(req_exc.ReadTimeout)

    definite_midflight_names = {
        "ProtocolError",
        "RemoteDisconnected",
        "ReadTimeoutError",
        "IncompleteRead",
        "SSLError",
        "SSLEOFError",
        "ZeroReturnError",
    }
    connect_only_names = {
        "ConnectTimeoutError",
        "NewConnectionError",
    }

    visited = set()
    stack = [exc]
    depth = 0
    saw_pre_connect = False
    while stack and depth < 24:
        depth += 1
        cur = stack.pop()
        if cur is None or id(cur) in visited:
            continue
        visited.add(id(cur))
        cls_name = type(cur).__name__
        if read_timeout_types and isinstance(cur, tuple(read_timeout_types)):
            return True
        if isinstance(cur, definite_midflight_types) or cls_name in definite_midflight_names:
            return True
        if isinstance(cur, tuple(connect_only_types)) or cls_name in connect_only_names:
            saw_pre_connect = True
        elif isinstance(cur, (TimeoutError, socket.timeout)):
            return True
        if isinstance(cur, urllib.error.URLError) and isinstance(getattr(cur, "reason", None), BaseException):
            stack.append(cur.reason)
        if getattr(cur, "__cause__", None) is not None:
            stack.append(cur.__cause__)
        if getattr(cur, "__context__", None) is not None:
            stack.append(cur.__context__)
        for arg in getattr(cur, "args", ()) or ():
            if isinstance(arg, BaseException):
                stack.append(arg)
    return not saw_pre_connect


def iter_proxy_channels(preferred_label: str = None, include_env: bool = False):
    """Yield ordered (label, requests_proxies, urllib_proxies, is_direct, trust_env) attempts."""
    channels = [("direct", None, {}, True, False)]
    for port in DEFAULT_PROXY_PORTS:
        proxy_url = f"http://127.0.0.1:{port}"
        pmap = {"http": proxy_url, "https": proxy_url}
        channels.append((f"127.0.0.1:{port}", pmap, dict(pmap), False, False))
    if include_env:
        channels.append(("env", None, {}, False, True))
    if preferred_label:
        channels.sort(key=lambda item: 0 if item[0] == preferred_label else 1)
    return channels


def _is_portal_direct_only_url(url: str) -> bool:
    """Return True if url targets CF_PORTAL_ROOT_DOMAIN to avoid leaking proxy IPs into portal audit logs."""
    root_dom = get_secret("CF_PORTAL_ROOT_DOMAIN", "").strip().strip(".").lower()
    if not root_dom:
        return False
    try:
        host = (urllib.parse.urlparse(url).hostname or "").strip().strip(".").lower()
    except Exception:
        return False
    return bool(host) and (host == root_dom or host.endswith("." + root_dom))


def http_request_with_fallback(
    url: str,
    method: str = "GET",
    headers: dict = None,
    data: bytes = None,
    timeout: int = 15,
    direct_timeout: int = 6,
    include_env: bool = False,
    allow_portal_proxy: bool = False,
    channel_cache: dict = None,
    err_prefix: str = "HTTP 请求失败",
    retry_statuses: tuple = None,
    idempotent: bool | None = None,
):
    """Execute an HTTP request across direct and local proxy channels with configurable status fallback."""
    try:
        import requests
    except ImportError:
        requests = None

    method_upper = (method or "GET").upper()
    is_idempotent = (method_upper in ("GET", "HEAD", "OPTIONS")) if idempotent is None else bool(idempotent)
    direct_only = (not allow_portal_proxy) and _is_portal_direct_only_url(url)

    if retry_statuses is None:
        effective_retry = (502, 503, 504) if is_idempotent else ()
    else:
        effective_retry = tuple(retry_statuses)

    try:
        host_key = (urllib.parse.urlparse(url).hostname or "").strip().strip(".").lower()
    except Exception:
        host_key = ""
    cache_key = f"preferred:{host_key}" if host_key else "preferred"

    if direct_only:
        preferred = "direct"
    elif isinstance(channel_cache, dict):
        with _CHANNEL_CACHE_LOCK:
            preferred = channel_cache.get(cache_key)
    else:
        preferred = None
    errors = []

    if direct_only:
        if is_idempotent or effective_retry:
            candidate_channels = [
                ("direct#1", None, {}, True, False),
                ("direct#2", None, {}, True, False),
            ]
        else:
            candidate_channels = [("direct", None, {}, True, False)]
    else:
        candidate_channels = iter_proxy_channels(preferred_label=preferred, include_env=include_env)

    _bad_proxy_statuses = (407, 502, 503, 504)
    for idx, (label, req_proxies, urllib_proxies, is_direct, trust_env) in enumerate(candidate_channels):
        if direct_only and idx > 0:
            time.sleep(0.4)
        connect_t = min(timeout, direct_timeout) if is_direct else min(timeout, 8)
        req_timeout = (connect_t, timeout)
        urllib_timeout = (
            timeout
            if (not is_idempotent or timeout > 30)
            else (min(timeout, direct_timeout) if is_direct else timeout)
        )
        pool_key = "direct" if is_direct else label
        try:
            if requests is not None:
                sess = get_http_session(pool_key, trust_env=trust_env)
                try:
                    resp = sess.request(
                        method_upper,
                        url,
                        data=data,
                        headers=headers,
                        proxies=req_proxies,
                        timeout=req_timeout,
                    )
                finally:
                    sess.cookies.clear()
                if resp.status_code in effective_retry:
                    errors.append(f"{label}: HTTP {resp.status_code}")
                    continue
                if not direct_only and isinstance(channel_cache, dict) and resp.status_code not in _bad_proxy_statuses:
                    with _CHANNEL_CACHE_LOCK:
                        channel_cache[cache_key] = label
                return resp.status_code, resp.reason, dict(resp.headers), resp.content
            else:
                if trust_env:
                    opener = urllib.request.build_opener()
                else:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler(urllib_proxies))
                req = urllib.request.Request(url, data=data, headers=headers or {}, method=method_upper)
                with opener.open(req, timeout=urllib_timeout) as resp:
                    if not direct_only and isinstance(channel_cache, dict) and resp.status not in _bad_proxy_statuses:
                        with _CHANNEL_CACHE_LOCK:
                            channel_cache[cache_key] = label
                    return resp.status, getattr(resp, "reason", ""), dict(resp.headers), resp.read()
        except urllib.error.HTTPError as he:
            try:
                body_bytes = he.read()
                resp_headers = dict(he.headers or {})
                resp_code = he.code
                resp_reason = getattr(he, "reason", "")
            finally:
                he.close()
            if resp_code in effective_retry:
                errors.append(f"{label}: HTTP {resp_code}")
                continue
            if not direct_only and isinstance(channel_cache, dict) and resp_code not in _bad_proxy_statuses:
                with _CHANNEL_CACHE_LOCK:
                    channel_cache[cache_key] = label
            return resp_code, resp_reason, resp_headers, body_bytes
        except Exception as exc:
            if requests is not None:
                reset_http_session(pool_key, trust_env=trust_env)
            errors.append(f"{label}: {exc}")
            if not is_idempotent and is_non_retryable_write_exc(exc, requests_mod=requests):
                break

    if not direct_only and isinstance(channel_cache, dict):
        with _CHANNEL_CACHE_LOCK:
            channel_cache.pop(cache_key, None)
    raise RuntimeError(f"{err_prefix}: {'; '.join(errors)}")
