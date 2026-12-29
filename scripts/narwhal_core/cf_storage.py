"""Cloudflare PORTAL_KV & D1 REST storage helpers."""
import hashlib
import hmac
import json
import re
import urllib.parse

from .api_client import _http_request
from .constants import _billing_cycle_start_date_cst, _current_cst_month, _month_date_bounds


def _cf_kv_request(path: str, method: str = "GET", timeout: int = 15):
    import update_worker_portal as uwp
    from common_env import get_secret
    account_id = get_secret("CF_ACCOUNT_ID", uwp.ACCOUNT_ID).strip()
    kv_id = get_secret("CF_PORTAL_KV_ID", uwp.KV_ID).strip()
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/storage/kv/namespaces/{kv_id}/{path.lstrip('/')}"
    headers = uwp.get_cf_auth_headers()
    status, _, _, raw = _http_request(
        url,
        method=method,
        headers=headers,
        timeout=timeout,
        err_prefix="Cloudflare KV 请求失败",
    )
    return status, raw.decode("utf-8", errors="replace")


def _list_portal_kv_keys(prefix: str):
    """分页列举 PORTAL_KV 中指定前缀的所有键，返回 (keys_list, error_msg)。"""
    kv_keys = []
    cursor = None
    while True:
        q_path = f"keys?prefix={urllib.parse.quote(prefix, safe='')}" + (
            f"&cursor={urllib.parse.quote(cursor, safe='')}" if cursor else ""
        )
        keys_code, keys_raw = _cf_kv_request(q_path)
        if keys_code != 200:
            return None, f"HTTP {keys_code}"
        try:
            payload = json.loads(keys_raw)
            for item in (payload.get("result") or []):
                name = item.get("name", "")
                if name.startswith(prefix):
                    kv_keys.append(name)
            cursor = (payload.get("result_info") or {}).get("cursor") or None
            if not cursor:
                break
        except Exception as exc:
            return None, str(exc)
    return kv_keys, None


def _list_portal_kv_token_keys():
    """分页列举 PORTAL_KV 中所有 token:* 键，返回 (keys_list, error_msg)。"""
    return _list_portal_kv_keys("token:")


def _cf_kv_put_json(kv_key: str, data: dict, timeout: int = 15):
    import update_worker_portal as uwp
    from common_env import get_secret
    account_id = get_secret("CF_ACCOUNT_ID", uwp.ACCOUNT_ID).strip()
    kv_id = get_secret("CF_PORTAL_KV_ID", uwp.KV_ID).strip()
    url = (
        f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
        f"/storage/kv/namespaces/{kv_id}/values/{urllib.parse.quote(kv_key, safe='')}"
    )
    headers = uwp.get_cf_auth_headers()
    headers["Content-Type"] = "application/json"
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    status, _, _, raw = _http_request(
        url,
        method="PUT",
        headers=headers,
        data=body,
        timeout=timeout,
        err_prefix="Cloudflare KV 写入失败",
    )
    return status, raw.decode("utf-8", errors="replace")


_D1_WRITE_KW_RE = re.compile(
    r"\b(insert|update|delete|replace|drop|alter|create|vacuum|attach|detach|reindex|begin|commit|rollback)\b",
    re.IGNORECASE,
)


def _is_readonly_d1_sql(sql: str) -> bool:
    """Strictly verify sql is a single read-only SELECT/WITH/PRAGMA statement (safe to retry across proxy channels)."""
    cleaned = re.sub(r"--[^\n]*", "", str(sql or ""))
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S).strip()
    if not cleaned:
        return False
    # 拒绝多语句（允许末尾单个分号）
    body = cleaned[:-1].strip() if cleaned.endswith(";") else cleaned
    if ";" in body:
        return False
    first_tok = body.split(None, 1)[0].upper() if body else ""
    if first_tok not in ("SELECT", "WITH", "PRAGMA"):
        return False
    if first_tok == "PRAGMA" and "=" in body:
        return False
    return _D1_WRITE_KW_RE.search(body) is None


def _cf_d1_query(sql: str, params: list = None, timeout: int = 20, idempotent: bool | None = None):
    """Execute parameterized SQL against Cloudflare D1 (auto-allows fallback retry for verified read-only SELECT)."""
    import update_worker_portal as uwp
    from common_env import get_secret
    db_id = get_secret("CF_PORTAL_D1_ID", str(getattr(uwp, "D1_DB_ID", "") or "")).strip()
    if not db_id:
        raise RuntimeError("未配置 CF_PORTAL_D1_ID，无法查询 Cloudflare D1")
    account_id = get_secret("CF_ACCOUNT_ID", uwp.ACCOUNT_ID).strip()
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/d1/database/{db_id}/query"
    headers = uwp.get_cf_auth_headers()
    headers["Content-Type"] = "application/json"
    body = json.dumps({"sql": sql, "params": params or []}, ensure_ascii=False).encode("utf-8")
    eff_idempotent = _is_readonly_d1_sql(sql) if idempotent is None else bool(idempotent)
    status, _, _, raw = _http_request(
        url,
        method="POST",
        headers=headers,
        data=body,
        timeout=timeout,
        err_prefix="Cloudflare D1 查询失败",
        idempotent=eff_idempotent,
    )
    return status, raw.decode("utf-8", errors="replace")


def _cf_d1_exec_rows(sql: str, params: list = None, timeout: int = 20) -> list[dict]:
    """Execute parameterized D1 SQL and validate HTTP status + Cloudflare JSON `success == True`."""
    st, raw = _cf_d1_query(sql, params=params or [], timeout=timeout)
    if st >= 400:
        raise RuntimeError(f"D1 HTTP {st}: {raw[:240]}")
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise RuntimeError(f"D1 非法 JSON 响应: {exc}") from exc
    if not isinstance(payload, dict) or not payload.get("success"):
        raise RuntimeError(f"D1 SQL 执行失败: {str(payload)[:240]}")
    res = payload.get("result") or []
    if res and isinstance(res[0], dict):
        return res[0].get("results") or []
    return []


def _cf_d1_storage_flags() -> tuple[str, bool, bool]:
    """Return (storage_mode, read_from_d1, write_to_d1)."""
    import update_worker_portal as uwp
    db_id = str(getattr(uwp, "D1_DB_ID", "") or "").strip()
    mode = str(getattr(uwp, "STORAGE_MODE", "kv_only") or "kv_only").strip()
    if not db_id:
        return "kv_only", False, False
    read_d1 = mode in ("dual_write_d1_read", "d1_only")
    write_d1 = mode != "kv_only"
    return mode, read_d1, write_d1


def _compute_d1_token_hash(hash_secret: str, token: str) -> str:
    return hmac.new(
        str(hash_secret).encode("utf-8"),
        f"portal-token-audit-v1:{token}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _cf_d1_upsert_nic_snapshot(node_id: str, month_key: str, snap: dict, baseline: dict = None, now_iso: str = "") -> bool:
    """Mirror a single node's NIC snapshot (and optional baseline) into Cloudflare D1 when D1 dual-write is enabled."""
    _, _, write_d1 = _cf_d1_storage_flags()
    if not write_d1:
        return False
    sql_snap = (
        "INSERT INTO node_nic_snapshots ("
        "node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes, "
        "raw_net_in_bytes, raw_net_out_bytes, singbox_total_bytes, "
        "ram_used_mb, ram_total_mb, boot_ts, bad_wal_count, month_baselined, "
        "source, expires_at, captured_at"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(node_id, month_key) DO UPDATE SET "
        "net_in_bytes=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.net_in_bytes ELSE node_nic_snapshots.net_in_bytes END, "
        "net_out_bytes=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.net_out_bytes ELSE node_nic_snapshots.net_out_bytes END, "
        "net_total_bytes=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.net_total_bytes ELSE node_nic_snapshots.net_total_bytes END, "
        "raw_net_in_bytes=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.raw_net_in_bytes ELSE node_nic_snapshots.raw_net_in_bytes END, "
        "raw_net_out_bytes=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.raw_net_out_bytes ELSE node_nic_snapshots.raw_net_out_bytes END, "
        "singbox_total_bytes=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.singbox_total_bytes ELSE node_nic_snapshots.singbox_total_bytes END, "
        "ram_used_mb=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.ram_used_mb ELSE node_nic_snapshots.ram_used_mb END, "
        "ram_total_mb=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.ram_total_mb ELSE node_nic_snapshots.ram_total_mb END, "
        "boot_ts=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.boot_ts ELSE node_nic_snapshots.boot_ts END, "
        "bad_wal_count=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.bad_wal_count ELSE node_nic_snapshots.bad_wal_count END, "
        "month_baselined=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.month_baselined ELSE node_nic_snapshots.month_baselined END, "
        "source=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.source ELSE node_nic_snapshots.source END, "
        "expires_at=CASE WHEN excluded.expires_at <> '' THEN excluded.expires_at ELSE node_nic_snapshots.expires_at END, "
        "captured_at=CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.captured_at ELSE node_nic_snapshots.captured_at END"
    )
    raw_in = int(snap["raw_net_in_bytes"]) if snap.get("raw_net_in_bytes") is not None else int(snap.get("net_in_bytes") or 0)
    raw_out = int(snap["raw_net_out_bytes"]) if snap.get("raw_net_out_bytes") is not None else int(snap.get("net_out_bytes") or 0)
    params_snap = [
        node_id,
        month_key,
        int(snap.get("net_in_bytes") or 0),
        int(snap.get("net_out_bytes") or 0),
        int(snap.get("net_total_bytes") or 0),
        raw_in,
        raw_out,
        int(snap.get("singbox_total_bytes") or 0),
        int(snap["ram_used_mb"]) if snap.get("ram_used_mb") is not None else None,
        int(snap["ram_total_mb"]) if snap.get("ram_total_mb") is not None else None,
        int(snap.get("boot_ts") or 0),
        int(snap.get("bad_wal_count") or 0),
        1 if snap.get("month_baselined") else 0,
        str(snap.get("source") or ""),
        str(snap.get("expires_at") or ""),
        str(snap.get("captured_at") or now_iso),
    ]
    _cf_d1_exec_rows(sql_snap, params_snap)
    if isinstance(baseline, dict):
        sql_bl = (
            "INSERT INTO node_nic_baselines ("
            "node_id, month_key, base_in, base_out, carry_in, carry_out, last_raw_in, last_raw_out, boot_ts, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(node_id) DO UPDATE SET "
            "month_key=excluded.month_key, base_in=excluded.base_in, base_out=excluded.base_out, "
            "carry_in=excluded.carry_in, carry_out=excluded.carry_out, last_raw_in=excluded.last_raw_in, "
            "last_raw_out=excluded.last_raw_out, boot_ts=excluded.boot_ts, updated_at=excluded.updated_at"
        )
        _cf_d1_exec_rows(sql_bl, [
            node_id,
            str(baseline.get("month") or month_key),
            int(baseline.get("base_in") or 0),
            int(baseline.get("base_out") or 0),
            int(baseline.get("carry_in") or 0),
            int(baseline.get("carry_out") or 0),
            int(baseline.get("last_raw_in") or 0),
            int(baseline.get("last_raw_out") or 0),
            int(baseline.get("boot_ts") or 0),
            now_iso,
        ])
    return True


def _cf_d1_load_audit_state(month_key: str, tokens: list[str], hash_secret: str, earliest_cycle_day: str = "") -> dict:
    """Load traffic, daily buckets, heartbeats, NIC snapshots/baselines, site:content, and token audit maps from D1."""
    day_start, day_end_excl, _, _ = _month_date_bounds(month_key)
    eff_day_start = earliest_cycle_day if (earliest_cycle_day and earliest_cycle_day < day_start) else day_start

    hb_rows = _cf_d1_exec_rows("SELECT * FROM node_heartbeats")
    mon_rows = _cf_d1_exec_rows(
        "SELECT node_id, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage WHERE month_key = ?",
        [month_key],
    )
    day_rows = _cf_d1_exec_rows(
        "SELECT node_id, day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage WHERE day_key >= ? AND day_key < ?",
        [eff_day_start, day_end_excl],
    )
    nic_rows = _cf_d1_exec_rows("SELECT * FROM node_nic_snapshots WHERE month_key = ?", [month_key])
    bl_rows = _cf_d1_exec_rows("SELECT * FROM node_nic_baselines")
    sum_rows = _cf_d1_exec_rows("SELECT * FROM token_access_summary")
    ip_rows = _cf_d1_exec_rows("SELECT * FROM token_access_ips")
    ua_rows = _cf_d1_exec_rows("SELECT * FROM token_access_uas")

    site_content = None
    nic_delta_ref = None
    try:
        doc_rows = _cf_d1_exec_rows("SELECT doc_key, payload_json FROM portal_kv_docs WHERE doc_key IN ('site:content', 'site:nic_delta_ref')")
        for dr in doc_rows:
            dk = str(dr.get("doc_key") or "")
            pj = dr.get("payload_json")
            if isinstance(pj, str):
                parsed_doc = json.loads(pj)
                if dk == "site:content" and isinstance(parsed_doc, dict):
                    site_content = parsed_doc
                elif dk == "site:nic_delta_ref" and isinstance(parsed_doc, dict):
                    nic_delta_ref = parsed_doc
    except Exception:
        pass

    node_records: dict[str, dict] = {}
    for r in hb_rows:
        nid = str(r.get("node_id") or "")
        if not nid:
            continue
        node_records[nid] = {
            "node_id": nid,
            "updated_at": str(r.get("last_traffic_at") or ""),
            "last_heartbeat_at": str(r.get("last_heartbeat_at") or r.get("last_traffic_at") or ""),
            "last_hb_rid": str(r.get("last_hb_rid") or ""),
            "bad_wal_count": int(r.get("bad_wal_count") or 0),
            "months": {month_key: {}},
            "daily": {},
        }
    for r in mon_rows:
        nid = str(r.get("node_id") or "")
        uid_k = str(r.get("uid_key") or "")
        if not nid or not uid_k:
            continue
        rec = node_records.setdefault(nid, {"node_id": nid, "updated_at": "", "last_heartbeat_at": "", "months": {month_key: {}}, "daily": {}})
        rec["months"].setdefault(month_key, {})[uid_k] = {
            "up": int(r.get("up_bytes") or 0),
            "down": int(r.get("down_bytes") or 0),
        }
    for r in day_rows:
        nid = str(r.get("node_id") or "")
        dk = str(r.get("day_key") or "")
        uid_k = str(r.get("uid_key") or "")
        if not nid or not dk or not uid_k:
            continue
        rec = node_records.setdefault(nid, {"node_id": nid, "updated_at": "", "last_heartbeat_at": "", "months": {month_key: {}}, "daily": {}})
        rec["daily"].setdefault(dk, {})[uid_k] = {
            "up": int(r.get("up_bytes") or 0),
            "down": int(r.get("down_bytes") or 0),
        }

    nic_nodes: dict[str, dict] = {}
    latest_nic_ts = ""
    for r in nic_rows:
        nid = str(r.get("node_id") or "")
        if not nid:
            continue
        cap_at = str(r.get("captured_at") or "")
        if cap_at and cap_at > latest_nic_ts:
            latest_nic_ts = cap_at
        raw_in = int(r["raw_net_in_bytes"]) if r.get("raw_net_in_bytes") is not None else int(r.get("net_in_bytes") or 0)
        raw_out = int(r["raw_net_out_bytes"]) if r.get("raw_net_out_bytes") is not None else int(r.get("net_out_bytes") or 0)
        nic_nodes[nid] = {
            "net_in_bytes": int(r.get("net_in_bytes") or 0),
            "net_out_bytes": int(r.get("net_out_bytes") or 0),
            "net_total_bytes": int(r.get("net_total_bytes") or 0),
            "raw_net_in_bytes": raw_in,
            "raw_net_out_bytes": raw_out,
            "raw_net_total_bytes": raw_in + raw_out,
            "singbox_total_bytes": int(r.get("singbox_total_bytes") or 0),
            "ram_used_mb": int(r["ram_used_mb"]) if r.get("ram_used_mb") is not None else None,
            "ram_total_mb": int(r["ram_total_mb"]) if r.get("ram_total_mb") is not None else None,
            "boot_ts": int(r.get("boot_ts") or 0),
            "bad_wal_count": int(r.get("bad_wal_count") or 0),
            "month_baselined": bool(r.get("month_baselined")),
            "source": str(r.get("source") or ""),
            "expires_at": str(r.get("expires_at") or ""),
            "captured_at": cap_at,
        }
    nic_baselines: dict[str, dict] = {}
    for b in bl_rows:
        nid = str(b.get("node_id") or "")
        if not nid:
            continue
        nic_baselines[nid] = {
            "month": str(b.get("month_key") or ""),
            "base_in": int(b.get("base_in") or 0),
            "base_out": int(b.get("base_out") or 0),
            "carry_in": int(b.get("carry_in") or 0),
            "carry_out": int(b.get("carry_out") or 0),
            "last_raw_in": int(b.get("last_raw_in") or 0),
            "last_raw_out": int(b.get("last_raw_out") or 0),
            "boot_ts": int(b.get("boot_ts") or 0),
        }
    prev_nic_snap = {
        "updated_at": latest_nic_ts,
        "month": month_key,
        "nodes": nic_nodes,
        "external_month_baselines": nic_baselines,
    } if (nic_nodes or nic_baselines) else None

    sum_by_hash = {str(r.get("token_hash") or ""): r for r in sum_rows if r.get("token_hash")}
    ips_by_hash: dict[str, dict] = {}
    for r in ip_rows:
        th = str(r.get("token_hash") or "")
        ip_k = str(r.get("ip") or "")
        if th and ip_k:
            ips_by_hash.setdefault(th, {})[ip_k] = {
                "country": str(r.get("country") or "XX"),
                "city": str(r.get("city") or ""),
                "ua": str(r.get("ua") or ""),
                "first_seen": str(r.get("first_seen") or ""),
                "last_seen": str(r.get("last_seen") or ""),
                "count": int(r.get("hit_count") or 0),
            }
    uas_by_hash: dict[str, dict] = {}
    for r in ua_rows:
        th = str(r.get("token_hash") or "")
        ua_k = str(r.get("ua") or "")
        if th and ua_k:
            uas_by_hash.setdefault(th, {})[ua_k] = int(r.get("hit_count") or 0)

    tok_results: dict[str, tuple[int, str]] = {}
    sub_results: dict[str, tuple[int, str]] = {}
    active_hashes: set[str] = set()
    for tk in tokens:
        th = _compute_d1_token_hash(hash_secret, tk) if hash_secret else ""
        active_hashes.add(th)
        s = sum_by_hash.get(th)
        ips = ips_by_hash.get(th) or {}
        uas = uas_by_hash.get(th) or {}
        if s and (int(s.get("visit_count") or 0) > 0 or len(ips) > 0):
            stats_obj = {
                "count": int(s.get("visit_count") or 0),
                "first_seen": str(s.get("first_seen") or ""),
                "last_seen": str(s.get("last_seen") or ""),
                "last_kv_write": int(s.get("last_kv_write_ms") or 0),
                "last_sub_at": str(s.get("last_sub_at") or ""),
                "last_sub_ua": str(s.get("last_sub_ua") or ""),
                "last_sub_path": str(s.get("last_sub_path") or ""),
                "last_sub_kv_write": int(s.get("last_sub_write_ms") or 0),
                "ips": ips,
                "uas": uas,
            }
            tok_results[tk] = (200, json.dumps(stats_obj, ensure_ascii=False))
        else:
            tok_results[tk] = (404, "")
        if s and s.get("last_sub_at"):
            sub_obj = {
                "last_sub_at": str(s.get("last_sub_at") or ""),
                "last_sub_ua": str(s.get("last_sub_ua") or ""),
                "last_sub_path": str(s.get("last_sub_path") or ""),
                "last_sub_kv_write": int(s.get("last_sub_write_ms") or 0),
            }
            sub_results[tk] = (200, json.dumps(sub_obj, ensure_ascii=False))
        else:
            sub_results[tk] = (404, "")

    orphan_hashes = sorted(th for th in sum_by_hash if th not in active_hashes)
    return {
        "node_records": node_records,
        "prev_nic_snap": prev_nic_snap,
        "site_content": site_content,
        "nic_delta_ref": nic_delta_ref,
        "tok_results": tok_results,
        "sub_results": sub_results,
        "orphan_hashes": orphan_hashes,
        "total_token_rows": len(sum_by_hash),
    }


def _cf_d1_upsert_portal_doc(doc_key: str, payload_obj: dict, now_iso: str) -> None:
    """Upsert a JSON document into D1 portal_kv_docs."""
    _cf_d1_exec_rows(
        "INSERT INTO portal_kv_docs (doc_key, payload_json, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(doc_key) DO UPDATE SET payload_json=excluded.payload_json, updated_at=excluded.updated_at",
        [doc_key, json.dumps(payload_obj, ensure_ascii=False), now_iso],
    )


def _cf_d1_reset_token_access(target_token: str, whitelist: dict, hash_secret: str) -> None:
    """Reset token access records in D1 (preserving active tokens' last_sub_at, batch-deleting orphan hashes)."""
    if not hash_secret:
        raise RuntimeError("缺少 PORTAL_ADMIN_KEY / PORTAL_TOKEN_HASH_PEPPER，无法重置 D1 token_access_*")
    if target_token.lower() == "all":
        active_hashes = sorted({_compute_d1_token_hash(hash_secret, tk) for tk in (whitelist or {})})
        _cf_d1_exec_rows("DELETE FROM token_access_ips")
        _cf_d1_exec_rows("DELETE FROM token_access_uas")
        _cf_d1_exec_rows(
            "UPDATE token_access_summary SET visit_count = 0, first_seen = '', last_seen = '', last_kv_write_ms = 0, last_sub_write_ms = 0"
        )
        if not active_hashes:
            _cf_d1_exec_rows("DELETE FROM token_access_summary")
        elif len(active_hashes) <= 90:
            placeholders = ", ".join("?" for _ in active_hashes)
            _cf_d1_exec_rows(
                f"DELETE FROM token_access_summary WHERE token_hash NOT IN ({placeholders})",
                active_hashes,
            )
        else:
            active_set = set(active_hashes)
            existing = _cf_d1_exec_rows("SELECT token_hash FROM token_access_summary")
            orphan_list = [
                str(r.get("token_hash") or "")
                for r in existing
                if r.get("token_hash") and str(r.get("token_hash")) not in active_set
            ]
            for idx in range(0, len(orphan_list), 90):
                chunk = orphan_list[idx:idx + 90]
                placeholders = ", ".join("?" for _ in chunk)
                _cf_d1_exec_rows(f"DELETE FROM token_access_summary WHERE token_hash IN ({placeholders})", chunk)
        return
    th = _compute_d1_token_hash(hash_secret, target_token)
    _cf_d1_exec_rows("DELETE FROM token_access_ips WHERE token_hash = ?", [th])
    _cf_d1_exec_rows("DELETE FROM token_access_uas WHERE token_hash = ?", [th])
    _cf_d1_exec_rows(
        "UPDATE token_access_summary SET visit_count = 0, first_seen = '', last_seen = '', last_kv_write_ms = 0, last_sub_write_ms = 0 WHERE token_hash = ?",
        [th],
    )


def _cf_d1_reset_traffic(reset_target: str, month_key: str, relay_pools: dict) -> None:
    """Reset traffic rows in D1 matching d1_adapter.js:d1ResetTraffic (B-tree range bounds + exact substr/instr)."""
    day_start, day_end_excl, slot_start, slot_end_excl = _month_date_bounds(month_key)
    if reset_target.lower() == "all":
        _cf_d1_exec_rows("DELETE FROM traffic_monthly_usage WHERE month_key = ?", [month_key])
        _cf_d1_exec_rows("DELETE FROM traffic_daily_usage WHERE day_key >= ? AND day_key < ?", [day_start, day_end_excl])
        _cf_d1_exec_rows("DELETE FROM traffic_slot_usage WHERE slot_key >= ? AND slot_key < ?", [slot_start, slot_end_excl])
        _cf_d1_exec_rows("UPDATE node_nic_snapshots SET singbox_total_bytes = 0 WHERE month_key = ?", [month_key])
        if month_key == _current_cst_month():
            for pcfg in (relay_pools or {}).values():
                if not isinstance(pcfg, dict):
                    continue
                entry_short = str(pcfg.get("entry_vm_id") or "")[:8]
                exits = sorted({str(ex.get("key") or "") for ex in (pcfg.get("exits") or []) if ex.get("key")})
                rd = max(1, min(31, int(pcfg.get("reset_day") or 1)))
                if not entry_short or not exits or rd <= 1:
                    continue
                cycle_start = _billing_cycle_start_date_cst(rd)
                if cycle_start < day_start:
                    cycle_slot_start = f"{cycle_start}T00:00"
                    for idx in range(0, len(exits), 80):
                        chunk = exits[idx:idx + 80]
                        ph = ", ".join("?" for _ in chunk)
                        _cf_d1_exec_rows(
                            f"DELETE FROM traffic_daily_usage WHERE node_id = ? AND day_key >= ? AND day_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) IN ({ph})",
                            [entry_short, cycle_start, day_start, *chunk],
                        )
                        _cf_d1_exec_rows(
                            f"DELETE FROM traffic_slot_usage WHERE node_id = ? AND slot_key >= ? AND slot_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) IN ({ph})",
                            [entry_short, cycle_slot_start, slot_start, *chunk],
                        )
        return
    if reset_target.startswith("pool:"):
        pid = reset_target.split(":", 1)[1]
        pcfg = (relay_pools or {}).get(pid) or {}
        entry_short = str(pcfg.get("entry_vm_id") or "")[:8]
        exits = sorted({str(ex.get("key") or "") for ex in (pcfg.get("exits") or []) if ex.get("key")})
        if not entry_short or not exits:
            return
        rd = max(1, min(31, int(pcfg.get("reset_day") or 1)))
        cycle_start = _billing_cycle_start_date_cst(rd) if (rd > 1 and month_key == _current_cst_month()) else day_start
        eff_day_start = cycle_start
        eff_slot_start = f"{eff_day_start}T00:00"
        for idx in range(0, len(exits), 80):
            chunk = exits[idx:idx + 80]
            ph = ", ".join("?" for _ in chunk)
            if rd <= 1 or cycle_start <= day_start:
                _cf_d1_exec_rows(
                    f"DELETE FROM traffic_monthly_usage WHERE node_id = ? AND month_key = ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) IN ({ph})",
                    [entry_short, month_key, *chunk],
                )
            _cf_d1_exec_rows(
                f"DELETE FROM traffic_daily_usage WHERE node_id = ? AND day_key >= ? AND day_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) IN ({ph})",
                [entry_short, eff_day_start, day_end_excl, *chunk],
            )
            _cf_d1_exec_rows(
                f"DELETE FROM traffic_slot_usage WHERE node_id = ? AND slot_key >= ? AND slot_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) IN ({ph})",
                [entry_short, eff_slot_start, slot_end_excl, *chunk],
            )
        return
    dot_prefix = f"{reset_target}."
    _cf_d1_exec_rows(
        "DELETE FROM traffic_monthly_usage WHERE month_key = ? AND (uid_key = ? OR substr(uid_key, 1, length(?)) = ?)",
        [month_key, reset_target, dot_prefix, dot_prefix],
    )
    _cf_d1_exec_rows(
        "DELETE FROM traffic_daily_usage WHERE day_key >= ? AND day_key < ? AND (uid_key = ? OR substr(uid_key, 1, length(?)) = ?)",
        [day_start, day_end_excl, reset_target, dot_prefix, dot_prefix],
    )
    _cf_d1_exec_rows(
        "DELETE FROM traffic_slot_usage WHERE slot_key >= ? AND slot_key < ? AND (uid_key = ? OR substr(uid_key, 1, length(?)) = ?)",
        [slot_start, slot_end_excl, reset_target, dot_prefix, dot_prefix],
    )


def purge_retired_node_storage(short_id: str, preserve_traffic_history: bool = False) -> dict:
    """退订/退役节点云端存储闭环清理：参数化清除 D1 节点状态/流量表及冷备 PORTAL_KV 僵尸键。"""
    sid = str(short_id or "").strip()[:8]
    if not re.match(r"^[A-Za-z0-9_-]{4,16}$", sid):
        raise ValueError(f"非法节点短 ID: {short_id!r}")

    _, _, write_d1 = _cf_d1_storage_flags()
    d1_purged: list[str] = []
    kv_purged: list[str] = []
    kv_warnings: list[str] = []

    if write_d1:
        runtime_tables = (
            "node_heartbeats",
            "node_nic_baselines",
            "traffic_batches",
            "node_nic_snapshots",
        )
        history_tables = (
            ()
            if preserve_traffic_history
            else ("traffic_monthly_usage", "traffic_daily_usage", "traffic_slot_usage")
        )
        for tbl in runtime_tables + history_tables:
            _cf_d1_exec_rows(f"DELETE FROM {tbl} WHERE node_id = ?", [sid])
            d1_purged.append(tbl)

    import update_worker_portal as uwp
    kv_id = str(getattr(uwp, "KV_ID", "") or "").strip()
    acct_id = str(getattr(uwp, "ACCOUNT_ID", "") or "").strip()
    if kv_id and acct_id:
        kv_targets = (
            [f"nic:node:{sid}"]
            if preserve_traffic_history
            else [f"traffic:node:{sid}", f"nic:node:{sid}"]
        )
        for k in kv_targets:
            try:
                st, _ = _cf_kv_request(f"values/{urllib.parse.quote(k, safe='')}", method="DELETE")
                if 200 <= st < 300 or st == 404:
                    kv_purged.append(k)
                else:
                    kv_warnings.append(f"{k} (HTTP {st})")
            except Exception as exc:
                kv_warnings.append(f"{k} ({exc})")

    return {
        "short_id": sid,
        "d1_tables": d1_purged,
        "kv_keys": kv_purged,
        "kv_warnings": kv_warnings,
    }
