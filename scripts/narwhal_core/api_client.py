"""Narwhal Cloud REST API helpers with fallback proxy routing."""
import io
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .constants import DEFAULT_API_BASE, get_secret, http_request_with_fallback

_PROXY_STATE = {}


def get_api_headers(api_key: str) -> dict:
    return {
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Content-Type": "application/json",
    }


def _http_request(
    url: str,
    method: str = "GET",
    headers: dict = None,
    data: bytes = None,
    timeout: int = 15,
    err_prefix: str = "HTTP 请求失败",
    idempotent: bool | None = None,
):
    """按缓存优先生效通道 -> 直连 / 2080 / 7897 / env 顺序发起 HTTP 请求。"""
    eff_idempotent = ((method or "GET").upper() in ("GET", "HEAD", "OPTIONS")) if idempotent is None else bool(idempotent)
    return http_request_with_fallback(
        url,
        method=method,
        headers=headers,
        data=data,
        timeout=timeout,
        include_env=True,
        channel_cache=_PROXY_STATE,
        err_prefix=err_prefix,
        retry_statuses=(502, 503, 504) if eff_idempotent else (),
        idempotent=eff_idempotent,
    )


def api_call(path: str, method: str = "GET", data: dict = None, api_key: str = None) -> dict:
    key = api_key or get_secret("NARWHAL_API_KEY")
    if not key:
        raise RuntimeError("缺少 NARWHAL_API_KEY，请在环境变量或 .env 中配置")
    base = os.environ.get("NARWHAL_API_BASE") or DEFAULT_API_BASE
    url = f"{base.rstrip('/')}/{path.lstrip('/')}"
    body = json.dumps(data).encode("utf-8") if data is not None else None
    status, reason, resp_headers, raw = _http_request(
        url,
        method=method,
        headers=get_api_headers(key),
        data=body,
        timeout=15,
        err_prefix="Narwhal API 请求失败",
    )
    if status >= 400:
        raise urllib.error.HTTPError(url, status, reason, resp_headers, io.BytesIO(raw))
    return json.loads(raw.decode("utf-8"))


def fetch_vm_info(vm_id: str, api_key: str = None) -> dict:
    res = api_call(f"/vms/{vm_id}", api_key=api_key)
    if res.get("code") == 0:
        return res.get("data", {})
    raise RuntimeError(f"API Error fetching VM: {res}")


def list_remote_vm_ids(api_key: str = None) -> list[str]:
    res = api_call("/vms", api_key=api_key)
    if isinstance(res, dict) and res.get("code") == 0:
        vms = (res.get("data") or {}).get("vms") or []
        return [str(v.get("id") or "") for v in vms if isinstance(v, dict) and v.get("id")]
    return []


def fetch_port_forwards(vm_id: str, api_key: str = None) -> list:
    res = api_call(f"/vms/{vm_id}/port-forwards", api_key=api_key)
    return res.get("data", []) if res.get("code") == 0 else []


def add_port_forward(vm_id: str, protocol: str, host_port: int, guest_port: int, desc: str, api_key: str = None) -> dict:
    payload = {
        "protocol": protocol.lower(),
        "host_port": int(host_port),
        "guest_port": int(guest_port),
        "description": desc,
    }
    try:
        return api_call(f"/vms/{vm_id}/port-forwards", method="POST", data=payload, api_key=api_key)
    except urllib.error.HTTPError as e:
        return {"code": e.code, "msg": e.read().decode("utf-8", errors="replace")}
