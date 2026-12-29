#!/usr/bin/env python3
"""
Idempotent zero-double-counting backfill tool: Cloudflare PORTAL_KV -> Cloudflare D1 (sub-portal-db).
- Safely runnable BEFORE or DURING `dual_write_kv_read` (uses delta = max(0, kv - d1) for usage counters).
- Converts all token:* / submeta:* records to HMAC-SHA256 `token_hash` (ZERO plaintext tokens in D1).
- Never echoes plaintext secrets or tokens.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import sys
import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SKILLS_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
for _p in (SKILLS_ROOT, SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common_env import ensure_utf8_stdio, get_secret, mask_secret
from narwhal_core.cf_storage import _cf_d1_query, _cf_kv_put_json, _cf_kv_request, _list_portal_kv_keys
from narwhal_core.constants import is_proxy_client_ua, resolve_token_hash_pepper
import update_worker_portal as uwp

ensure_utf8_stdio()

TOKEN_AUDIT_HASH_PREFIX = "portal-token-audit-v1:"


def compute_d1_token_hash(admin_key: str, token: str) -> str:
    msg = (TOKEN_AUDIT_HASH_PREFIX + str(token or "")).encode("utf-8")
    return hmac.new(str(admin_key).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def normalize_slot_key(raw_key: str) -> str:
    s = str(raw_key or "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:(00|30)$", s):
        return s
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}$", s):
        return f"{s}:00"
    return ""


def d1_exec(sql: str, params: list = None) -> list:
    st, raw = _cf_d1_query(sql, params=params or [])
    if st >= 400:
        raise RuntimeError(f"D1 HTTP {st}: {raw[:300]}")
    data = json.loads(raw)
    if not data.get("success"):
        raise RuntimeError(f"D1 query error: {data}")
    res = data.get("result") or []
    return (res[0].get("results") or []) if res else []


def kv_get_json(key: str):
    st, raw = _cf_kv_request(f"values/{urllib.parse.quote(key, safe='')}")
    if st == 404:
        return None
    if st != 200:
        raise RuntimeError(f"KV GET {key} failed HTTP {st}")
    return json.loads(raw)


def resolve_admin_key(reg: dict) -> str:
    env_k = str(get_secret("PORTAL_ADMIN_KEY") or "").strip()
    reg_k = str(reg.get("admin_key") or "").strip()
    if env_k and reg_k and env_k != reg_k:
        raise RuntimeError("Fail-Closed: .env PORTAL_ADMIN_KEY 与 nodes_registry.json admin_key 不一致")
    key = env_k or reg_k
    if not key:
        raise RuntimeError("缺少 PORTAL_ADMIN_KEY，无法计算 D1 token_hash")
    return key


def resolve_token_hash_secret(reg: dict) -> str:
    return resolve_token_hash_pepper(resolve_admin_key(reg))


def load_kv_snapshot_state() -> dict:
    """Read all relevant keys from PORTAL_KV cleanly."""
    traffic_keys, err = _list_portal_kv_keys("traffic:node:")
    if err:
        raise RuntimeError(f"列举 traffic:node:* 失败: {err}")
    nic_keys, err = _list_portal_kv_keys("nic:node:")
    if err:
        raise RuntimeError(f"列举 nic:node:* 失败: {err}")
    token_keys, err = _list_portal_kv_keys("token:")
    if err:
        raise RuntimeError(f"列举 token:* 失败: {err}")
    submeta_keys, err = _list_portal_kv_keys("submeta:")
    if err:
        raise RuntimeError(f"列举 submeta:* 失败: {err}")

    traffic = {}
    for k in sorted(traffic_keys or []):
        nid = k.replace("traffic:node:", "", 1)
        val = kv_get_json(k)
        if isinstance(val, dict):
            traffic[nid] = val

    legacy_nic = kv_get_json("node:nic_snapshot")
    per_node_nic = {}
    for k in sorted(nic_keys or []):
        nid = k.replace("nic:node:", "", 1)
        val = kv_get_json(k)
        if isinstance(val, dict):
            per_node_nic[nid] = val

    tokens = {}
    for k in sorted(token_keys or []):
        tk = k.replace("token:", "", 1)
        val = kv_get_json(k)
        if isinstance(val, dict):
            tokens[tk] = val

    submetas = {}
    for k in sorted(submeta_keys or []):
        tk = k.replace("submeta:", "", 1)
        val = kv_get_json(k)
        if isinstance(val, dict):
            submetas[tk] = val

    portal_docs = {}
    for doc_k in ("site:content", "site:feedback", "site:user_prefs", "admin:session_meta"):
        val = kv_get_json(doc_k)
        if isinstance(val, dict):
            portal_docs[doc_k] = val

    return {
        "traffic": traffic,
        "legacy_nic": legacy_nic if isinstance(legacy_nic, dict) else None,
        "per_node_nic": per_node_nic,
        "tokens": tokens,
        "submetas": submetas,
        "portal_docs": portal_docs,
    }


def merge_kv_nic_state(legacy_nic: dict, per_node_nic: dict) -> tuple[dict, dict]:
    """Merge legacy node:nic_snapshot and per-node nic:node:<id> picking newest captured_at per (node, month)."""
    snaps: dict[tuple[str, str], dict] = {}
    baselines: dict[str, dict] = {}

    if isinstance(legacy_nic, dict):
        leg_month = str(legacy_nic.get("month") or "")
        for nid, sn in (legacy_nic.get("nodes") or {}).items():
            if isinstance(sn, dict) and leg_month:
                snaps[(nid, leg_month)] = dict(sn)
        for nid, bl in (legacy_nic.get("external_month_baselines") or {}).items():
            if isinstance(bl, dict):
                baselines[nid] = dict(bl)

    for nid, rec in (per_node_nic or {}).items():
        m = str(rec.get("month") or "")
        sn = rec.get("snapshot")
        if isinstance(sn, dict) and m:
            prev = snaps.get((nid, m))
            new_ts = str(sn.get("captured_at") or rec.get("updated_at") or "")
            old_ts = str((prev or {}).get("captured_at") or "")
            if not prev or new_ts >= old_ts:
                snaps[(nid, m)] = dict(sn)
        bl = rec.get("baseline")
        if isinstance(bl, dict):
            baselines[nid] = dict(bl)

    return snaps, baselines


def migrate(dry_run: bool = False, allow_d1_only: bool = False) -> int:
    if not uwp.D1_DB_ID:
        raise RuntimeError("未配置 CF_PORTAL_D1_ID (.env)，请先初始化 sub-portal-db")
    storage_mode = str(getattr(uwp, "STORAGE_MODE", "") or "").strip()
    if storage_mode == "d1_only" and not dry_run and not allow_d1_only:
        raise RuntimeError(
            "安全中止 (Fail-Closed): 当前 CF_PORTAL_STORAGE_MODE='d1_only'，线上已正式运行于纯 D1 模式且 PORTAL_KV 处于冷备冻结态；"
            "为防止将已冻结的陈旧 KV 访问/文档数据回灌污染现网 D1 主库，已拒绝写入！(仅只读预演请加 --dry-run；确需强制从冷备回填请显式加 --allow-d1-only)"
        )
    if storage_mode == "d1_only" and dry_run:
        print("[Warning] 当前 CF_PORTAL_STORAGE_MODE='d1_only'，PORTAL_KV 处于切库冷备冻结态，以下仅为历史冷备与现网 D1 对比预演。")
    reg = uwp.load_registry()
    hash_secret = resolve_token_hash_secret(reg)
    now_iso = datetime.now(timezone.utc).isoformat()
    now_sec = int(datetime.now(timezone.utc).timestamp())

    print("=" * 68)
    print(f" 🚀 PORTAL_KV -> Cloudflare D1 (sub-portal-db) 幂等回填 {'[DRY-RUN]' if dry_run else '[LIVE]'}")
    print("=" * 68)

    kv_state = load_kv_snapshot_state()
    print(
        f"[1/4] KV 读取完成: traffic={len(kv_state['traffic'])} 节点, "
        f"nic_per_node={len(kv_state['per_node_nic'])}, token={len(kv_state['tokens'])}, submeta={len(kv_state['submetas'])}"
    )

    # Read existing D1 usage rows to compute exact zero-double-counting deltas
    d1_mon = {
        (r["node_id"], r["month_key"], r["uid_key"]): (int(r["up_bytes"]), int(r["down_bytes"]))
        for r in d1_exec("SELECT node_id, month_key, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage")
    }
    d1_day = {
        (r["node_id"], r["day_key"], r["uid_key"]): (int(r["up_bytes"]), int(r["down_bytes"]))
        for r in d1_exec("SELECT node_id, day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage")
    }
    d1_slot = {
        (r["node_id"], r["slot_key"], r["uid_key"]): (int(r["up_bytes"]), int(r["down_bytes"]))
        for r in d1_exec("SELECT node_id, slot_key, uid_key, up_bytes, down_bytes FROM traffic_slot_usage")
    }

    # 2. Traffic: batches (recent_rids), heartbeats, monthly, daily, hourly slots
    cnt_batches = cnt_hb = cnt_mon = cnt_day = cnt_slot = 0
    for nid, rec in sorted(kv_state["traffic"].items()):
        # 2a. Import recent_rids to prevent replay of pre-cutover batches
        for rid in (rec.get("recent_rids") or []):
            if not isinstance(rid, str) or not rid.strip():
                continue
            cnt_batches += 1
            if not dry_run:
                d1_exec(
                    "INSERT OR IGNORE INTO traffic_batches (node_id, report_id, collected_at, accepted_at, total_bytes) VALUES (?, ?, ?, ?, 0)",
                    [nid, rid.strip(), now_sec, now_iso],
                )

        # 2b. Heartbeats
        last_tr = str(rec.get("updated_at") or "")
        last_hb = str(rec.get("last_heartbeat_at") or last_tr)
        last_hb_rid = str(rec.get("last_hb_rid") or "")
        bad_wal = max(0, int(rec.get("bad_wal_count") or 0))
        cnt_hb += 1
        if not dry_run:
            d1_exec(
                """INSERT INTO node_heartbeats (node_id, last_traffic_at, last_heartbeat_at, last_hb_rid, bad_wal_count, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(node_id) DO UPDATE SET
                     last_traffic_at = CASE WHEN excluded.last_traffic_at > node_heartbeats.last_traffic_at THEN excluded.last_traffic_at ELSE node_heartbeats.last_traffic_at END,
                     last_heartbeat_at = CASE WHEN excluded.last_heartbeat_at > node_heartbeats.last_heartbeat_at THEN excluded.last_heartbeat_at ELSE node_heartbeats.last_heartbeat_at END,
                     last_hb_rid = CASE WHEN node_heartbeats.last_hb_rid = '' THEN excluded.last_hb_rid ELSE node_heartbeats.last_hb_rid END,
                     bad_wal_count = CASE WHEN excluded.last_heartbeat_at >= node_heartbeats.last_heartbeat_at THEN excluded.bad_wal_count ELSE node_heartbeats.bad_wal_count END,
                     updated_at = excluded.updated_at""",
                [nid, last_tr, last_hb, last_hb_rid, bad_wal, now_iso],
            )

        # 2c. Monthly usage (delta = max(0, kv - d1))
        for m_key, m_bucket in (rec.get("months") or {}).items():
            if not re.match(r"^\d{4}-\d{2}$", str(m_key)) or not isinstance(m_bucket, dict):
                continue
            for uid_k, uv in m_bucket.items():
                kv_up = max(0, int((uv or {}).get("up") or 0))
                kv_dn = max(0, int((uv or {}).get("down") or 0))
                cur_up, cur_dn = d1_mon.get((nid, m_key, uid_k), (0, 0))
                dup, ddn = max(0, kv_up - cur_up), max(0, kv_dn - cur_dn)
                if dup > 0 or ddn > 0:
                    cnt_mon += 1
                    if not dry_run:
                        d1_exec(
                            """INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes)
                               VALUES (?, ?, ?, ?, ?)
                               ON CONFLICT(node_id, month_key, uid_key) DO UPDATE SET
                                 up_bytes = traffic_monthly_usage.up_bytes + excluded.up_bytes,
                                 down_bytes = traffic_monthly_usage.down_bytes + excluded.down_bytes""",
                            [nid, m_key, uid_k, dup, ddn],
                        )

        # 2d. Daily usage (delta = max(0, kv - d1))
        for d_key, d_bucket in (rec.get("daily") or {}).items():
            if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(d_key)) or not isinstance(d_bucket, dict):
                continue
            for uid_k, uv in d_bucket.items():
                kv_up = max(0, int((uv or {}).get("up") or 0))
                kv_dn = max(0, int((uv or {}).get("down") or 0))
                cur_up, cur_dn = d1_day.get((nid, d_key, uid_k), (0, 0))
                dup, ddn = max(0, kv_up - cur_up), max(0, kv_dn - cur_dn)
                if dup > 0 or ddn > 0:
                    cnt_day += 1
                    if not dry_run:
                        d1_exec(
                            """INSERT INTO traffic_daily_usage (node_id, day_key, uid_key, up_bytes, down_bytes)
                               VALUES (?, ?, ?, ?, ?)
                               ON CONFLICT(node_id, day_key, uid_key) DO UPDATE SET
                                 up_bytes = traffic_daily_usage.up_bytes + excluded.up_bytes,
                                 down_bytes = traffic_daily_usage.down_bytes + excluded.down_bytes""",
                            [nid, d_key, uid_k, dup, ddn],
                        )

        # 2e. Half-hour slot usage (delta = max(0, kv - d1))
        norm_slots: dict[tuple[str, str], list[int]] = {}
        for raw_hk, h_bucket in (rec.get("hourly") or {}).items():
            sk = normalize_slot_key(raw_hk)
            if not sk or not isinstance(h_bucket, dict):
                continue
            for uid_k, uv in h_bucket.items():
                pair = norm_slots.setdefault((sk, uid_k), [0, 0])
                pair[0] += max(0, int((uv or {}).get("up") or 0))
                pair[1] += max(0, int((uv or {}).get("down") or 0))
        for (sk, uid_k), (kv_up, kv_dn) in sorted(norm_slots.items()):
            cur_up, cur_dn = d1_slot.get((nid, sk, uid_k), (0, 0))
            dup, ddn = max(0, kv_up - cur_up), max(0, kv_dn - cur_dn)
            if dup > 0 or ddn > 0:
                cnt_slot += 1
                if not dry_run:
                    d1_exec(
                        """INSERT INTO traffic_slot_usage (node_id, slot_key, uid_key, up_bytes, down_bytes)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(node_id, slot_key, uid_key) DO UPDATE SET
                             up_bytes = traffic_slot_usage.up_bytes + excluded.up_bytes,
                             down_bytes = traffic_slot_usage.down_bytes + excluded.down_bytes""",
                        [nid, sk, uid_k, dup, ddn],
                    )

    print(
        f"[2/4] 流量回填统计: batches={cnt_batches}, heartbeats={cnt_hb}, "
        f"monthly_deltas={cnt_mon}, daily_deltas={cnt_day}, slot_deltas={cnt_slot}"
    )

    # 3. NIC snapshots & baselines
    snaps, baselines = merge_kv_nic_state(kv_state["legacy_nic"], kv_state["per_node_nic"])
    for (nid, m_key), sn in sorted(snaps.items()):
        if not dry_run:
            d1_exec(
                """INSERT INTO node_nic_snapshots (
                     node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes,
                     raw_net_in_bytes, raw_net_out_bytes, singbox_total_bytes,
                     ram_used_mb, ram_total_mb, boot_ts, bad_wal_count, month_baselined,
                     source, expires_at, captured_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(node_id, month_key) DO UPDATE SET
                     net_in_bytes = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.net_in_bytes ELSE node_nic_snapshots.net_in_bytes END,
                     net_out_bytes = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.net_out_bytes ELSE node_nic_snapshots.net_out_bytes END,
                     net_total_bytes = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.net_total_bytes ELSE node_nic_snapshots.net_total_bytes END,
                     raw_net_in_bytes = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.raw_net_in_bytes ELSE node_nic_snapshots.raw_net_in_bytes END,
                     raw_net_out_bytes = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.raw_net_out_bytes ELSE node_nic_snapshots.raw_net_out_bytes END,
                     singbox_total_bytes = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.singbox_total_bytes ELSE node_nic_snapshots.singbox_total_bytes END,
                     ram_used_mb = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.ram_used_mb ELSE node_nic_snapshots.ram_used_mb END,
                     ram_total_mb = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.ram_total_mb ELSE node_nic_snapshots.ram_total_mb END,
                     boot_ts = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.boot_ts ELSE node_nic_snapshots.boot_ts END,
                     bad_wal_count = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.bad_wal_count ELSE node_nic_snapshots.bad_wal_count END,
                     month_baselined = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.month_baselined ELSE node_nic_snapshots.month_baselined END,
                     source = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.source ELSE node_nic_snapshots.source END,
                     expires_at = CASE WHEN excluded.expires_at <> '' AND excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.expires_at ELSE node_nic_snapshots.expires_at END,
                     captured_at = CASE WHEN excluded.captured_at >= node_nic_snapshots.captured_at THEN excluded.captured_at ELSE node_nic_snapshots.captured_at END""",
                [
                    nid,
                    m_key,
                    int(sn.get("net_in_bytes") or 0),
                    int(sn.get("net_out_bytes") or 0),
                    int(sn.get("net_total_bytes") or 0),
                    int(sn["raw_net_in_bytes"]) if sn.get("raw_net_in_bytes") is not None else int(sn.get("net_in_bytes") or 0),
                    int(sn["raw_net_out_bytes"]) if sn.get("raw_net_out_bytes") is not None else int(sn.get("net_out_bytes") or 0),
                    int(sn.get("singbox_total_bytes") or 0),
                    int(sn["ram_used_mb"]) if sn.get("ram_used_mb") is not None else None,
                    int(sn["ram_total_mb"]) if sn.get("ram_total_mb") is not None else None,
                    int(sn.get("boot_ts") or 0),
                    int(sn.get("bad_wal_count") or 0),
                    1 if sn.get("month_baselined") else 0,
                    str(sn.get("source") or ""),
                    str(sn.get("expires_at") or ""),
                    str(sn.get("captured_at") or now_iso),
                ],
            )
    for nid, bl in sorted(baselines.items()):
        if not dry_run:
            d1_exec(
                """INSERT INTO node_nic_baselines (
                     node_id, month_key, base_in, base_out, carry_in, carry_out, last_raw_in, last_raw_out, boot_ts, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(node_id) DO UPDATE SET
                     base_in = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.base_in ELSE node_nic_baselines.base_in END,
                     base_out = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.base_out ELSE node_nic_baselines.base_out END,
                     carry_in = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.carry_in ELSE node_nic_baselines.carry_in END,
                     carry_out = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.carry_out ELSE node_nic_baselines.carry_out END,
                     last_raw_in = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.last_raw_in ELSE node_nic_baselines.last_raw_in END,
                     last_raw_out = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.last_raw_out ELSE node_nic_baselines.last_raw_out END,
                     boot_ts = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.boot_ts ELSE node_nic_baselines.boot_ts END,
                     month_key = CASE WHEN excluded.month_key >= node_nic_baselines.month_key THEN excluded.month_key ELSE node_nic_baselines.month_key END,
                     updated_at = excluded.updated_at""",
                [
                    nid,
                    str(bl.get("month") or ""),
                    int(bl.get("base_in") or 0),
                    int(bl.get("base_out") or 0),
                    int(bl.get("carry_in") or 0),
                    int(bl.get("carry_out") or 0),
                    int(bl.get("last_raw_in") or 0),
                    int(bl.get("last_raw_out") or 0),
                    int(bl.get("boot_ts") or 0),
                    now_iso,
                ],
            )
    print(f"[3/4] 网卡快照与基线回填: snapshots={len(snaps)}, baselines={len(baselines)}")

    # 4. Token access & submeta (HMAC-SHA256 token_hash only — ZERO plaintext tokens in D1!)
    # Also performs monotonic bidirectional KV<->D1 counter healing in dual-write modes and scrubs legacy probe UAs from submeta.
    d1_sum_pre = {
        r["token_hash"]: r
        for r in d1_exec("SELECT * FROM token_access_summary")
    }
    d1_ips_pre: dict[str, dict[str, dict]] = {}
    for r in d1_exec("SELECT * FROM token_access_ips"):
        d1_ips_pre.setdefault(r["token_hash"], {})[str(r["ip"])] = r
    d1_uas_pre: dict[str, dict[str, int]] = {}
    for r in d1_exec("SELECT token_hash, ua, hit_count FROM token_access_uas"):
        d1_uas_pre.setdefault(r["token_hash"], {})[str(r["ua"])] = int(r["hit_count"] or 0)

    is_dual_write = str(getattr(uwp, "STORAGE_MODE", "") or "") in ("dual_write_kv_read", "dual_write_d1_read")
    all_tokens = sorted(set(kv_state["tokens"].keys()) | set(kv_state["submetas"].keys()))
    cnt_tk = cnt_ips = cnt_uas = cnt_kv_healed = cnt_sub_cleaned = 0
    for tk in all_tokens:
        t_hash = compute_d1_token_hash(hash_secret, tk)
        t_rec = kv_state["tokens"].get(tk) or {}
        s_rec = kv_state["submetas"].get(tk) or {}
        d_s = d1_sum_pre.get(t_hash) or {}

        # Pick latest valid proxy-client subscription pull metadata across KV submeta, KV token, and D1 summary
        sub_candidates = []
        for src_at, src_ua, src_path, src_ms in (
            (s_rec.get("last_sub_at"), s_rec.get("last_sub_ua"), s_rec.get("last_sub_path"), s_rec.get("last_sub_kv_write")),
            (t_rec.get("last_sub_at"), t_rec.get("last_sub_ua"), t_rec.get("last_sub_path"), t_rec.get("last_sub_kv_write")),
            (d_s.get("last_sub_at"), d_s.get("last_sub_ua"), d_s.get("last_sub_path"), d_s.get("last_sub_write_ms")),
        ):
            at_s = str(src_at or "").strip()
            ua_s = str(src_ua or "").strip()
            path_s = str(src_path or "").strip()
            ms_i = max(0, int(src_ms or 0))
            if not at_s:
                continue
            if ua_s and not is_proxy_client_ua(ua_s):
                continue
            sub_candidates.append((at_s, ua_s, path_s, ms_i))

        had_dirty_sub = any(
            str(x_at or "").strip() and str(x_ua or "").strip() and not is_proxy_client_ua(str(x_ua))
            for x_at, x_ua in (
                (s_rec.get("last_sub_at"), s_rec.get("last_sub_ua")),
                (t_rec.get("last_sub_at"), t_rec.get("last_sub_ua")),
                (d_s.get("last_sub_at"), d_s.get("last_sub_ua")),
            )
        )
        if sub_candidates:
            sub_candidates.sort(key=lambda item: (item[0], item[3]))
            eff_sub_at, eff_sub_ua, eff_sub_path, eff_sub_ms = sub_candidates[-1]
        else:
            eff_sub_at, eff_sub_ua, eff_sub_path, eff_sub_ms = "", "", "", 0
        if had_dirty_sub:
            cnt_sub_cleaned += 1

        merged_visit_count = max(int(t_rec.get("count") or 0), int(d_s.get("visit_count") or 0))
        fs_candidates = [s for s in (str(t_rec.get("first_seen") or ""), str(d_s.get("first_seen") or "")) if s]
        merged_first_seen = min(fs_candidates) if fs_candidates else ""
        merged_last_seen = max(str(t_rec.get("last_seen") or ""), str(d_s.get("last_seen") or ""))
        merged_last_kv_ms = max(int(t_rec.get("last_kv_write") or 0), int(d_s.get("last_kv_write_ms") or 0))

        cnt_tk += 1
        if not dry_run:
            d1_exec(
                """INSERT INTO token_access_summary (
                     token_hash, visit_count, first_seen, last_seen, last_kv_write_ms,
                     last_sub_at, last_sub_ua, last_sub_path, last_sub_write_ms
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(token_hash) DO UPDATE SET
                     visit_count = excluded.visit_count,
                     first_seen = excluded.first_seen,
                     last_seen = excluded.last_seen,
                     last_kv_write_ms = excluded.last_kv_write_ms,
                     last_sub_at = excluded.last_sub_at,
                     last_sub_ua = excluded.last_sub_ua,
                     last_sub_path = excluded.last_sub_path,
                     last_sub_write_ms = excluded.last_sub_write_ms""",
                [
                    t_hash,
                    merged_visit_count,
                    merged_first_seen,
                    merged_last_seen,
                    merged_last_kv_ms,
                    eff_sub_at,
                    eff_sub_ua,
                    eff_sub_path,
                    eff_sub_ms,
                ],
            )

        kv_ips_raw = t_rec.get("ips") if isinstance(t_rec.get("ips"), dict) else {}
        d1_ips_raw = d1_ips_pre.get(t_hash) or {}
        merged_ips_for_kv: dict[str, dict] = {}
        for ip in sorted(set(str(k) for k in kv_ips_raw.keys()) | set(d1_ips_raw.keys())):
            k_info = kv_ips_raw.get(ip) if isinstance(kv_ips_raw.get(ip), dict) else {}
            d_info = d1_ips_raw.get(ip) or {}
            k_ls = str(k_info.get("last_seen") or "")
            d_ls = str(d_info.get("last_seen") or "")
            use_d1_meta = d_ls > k_ls
            ip_fs_cands = [s for s in (str(k_info.get("first_seen") or ""), str(d_info.get("first_seen") or "")) if s]
            m_fs = min(ip_fs_cands) if ip_fs_cands else (max(k_ls, d_ls) or now_iso)
            m_ls = max(k_ls, d_ls) or now_iso
            m_country = str((d_info if use_d1_meta else k_info).get("country") or k_info.get("country") or d_info.get("country") or "XX")
            m_city = str((d_info if use_d1_meta else k_info).get("city") or k_info.get("city") or d_info.get("city") or "")
            m_ua = str((d_info if use_d1_meta else k_info).get("ua") or k_info.get("ua") or d_info.get("ua") or "")
            m_cnt = max(1, int(k_info.get("count") or 0), int(d_info.get("hit_count") or 0))
            merged_ips_for_kv[ip] = {
                "country": m_country,
                "city": m_city,
                "ua": m_ua,
                "first_seen": m_fs,
                "count": m_cnt,
                "last_seen": m_ls,
            }
            cnt_ips += 1
            if not dry_run:
                d1_exec(
                    """INSERT INTO token_access_ips (token_hash, ip, country, city, ua, first_seen, last_seen, hit_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(token_hash, ip) DO UPDATE SET
                         hit_count = excluded.hit_count,
                         first_seen = excluded.first_seen,
                         last_seen = excluded.last_seen,
                         country = excluded.country,
                         city = excluded.city,
                         ua = excluded.ua""",
                    [t_hash, ip, m_country, m_city, m_ua, m_fs, m_ls, m_cnt],
                )

        kv_uas_raw = t_rec.get("uas") if isinstance(t_rec.get("uas"), dict) else {}
        d1_uas_raw = d1_uas_pre.get(t_hash) or {}
        merged_uas_for_kv: dict[str, int] = {}
        for ua in sorted(set(str(k) for k in kv_uas_raw.keys()) | set(d1_uas_raw.keys())):
            m_ucnt = max(1, int(kv_uas_raw.get(ua) or 0), int(d1_uas_raw.get(ua) or 0))
            merged_uas_for_kv[ua] = m_ucnt
            cnt_uas += 1
            if not dry_run:
                d1_exec(
                    """INSERT INTO token_access_uas (token_hash, ua, hit_count)
                       VALUES (?, ?, ?)
                       ON CONFLICT(token_hash, ua) DO UPDATE SET
                         hit_count = excluded.hit_count""",
                    [t_hash, ua, m_ucnt],
                )

        # Heal PORTAL_KV token:<tk> & submeta:<tk> when dual-write had concurrent RMW drift or dirty probe submeta
        if is_dual_write:
            if tk in kv_state["tokens"] or merged_visit_count > 0:
                healed_tok = dict(t_rec) if isinstance(t_rec, dict) else {}
                healed_tok["count"] = merged_visit_count
                healed_tok["first_seen"] = merged_first_seen
                healed_tok["last_seen"] = merged_last_seen
                healed_tok["last_kv_write"] = merged_last_kv_ms
                healed_tok["ips"] = merged_ips_for_kv
                healed_tok["uas"] = merged_uas_for_kv
                if eff_sub_at:
                    healed_tok["last_sub_at"] = eff_sub_at
                    healed_tok["last_sub_ua"] = eff_sub_ua
                    healed_tok["last_sub_path"] = eff_sub_path
                    healed_tok["last_sub_kv_write"] = eff_sub_ms
                else:
                    for k_rm in ("last_sub_at", "last_sub_ua", "last_sub_path", "last_sub_kv_write"):
                        healed_tok.pop(k_rm, None)
                if healed_tok != t_rec:
                    cnt_kv_healed += 1
                    if not dry_run:
                        st_put, raw_put = _cf_kv_put_json(f"token:{tk}", healed_tok)
                        if st_put >= 400:
                            raise RuntimeError(f"KV PUT token failed HTTP {st_put}: {raw_put[:200]}")

            if eff_sub_at:
                expected_sm = {
                    "last_sub_at": eff_sub_at,
                    "last_sub_ua": eff_sub_ua,
                    "last_sub_path": eff_sub_path,
                    "last_sub_kv_write": eff_sub_ms,
                }
                if s_rec != expected_sm:
                    cnt_kv_healed += 1
                    if not dry_run:
                        st_put, raw_put = _cf_kv_put_json(f"submeta:{tk}", expected_sm)
                        if st_put >= 400:
                            raise RuntimeError(f"KV PUT submeta failed HTTP {st_put}: {raw_put[:200]}")
            elif tk in kv_state["submetas"]:
                cnt_kv_healed += 1
                if not dry_run:
                    st_del, raw_del = _cf_kv_request(
                        f"values/{urllib.parse.quote(f'submeta:{tk}', safe='')}",
                        method="DELETE",
                    )
                    if st_del >= 400 and st_del != 404:
                        raise RuntimeError(f"KV DELETE submeta failed HTTP {st_del}: {raw_del[:200]}")

        print(f"  -> Token {mask_secret(tk, 4, 2)} (hash={t_hash[:10]}...) 已双向对齐入库")

    portal_docs = kv_state.get("portal_docs") or {}
    d1_docs_existing: dict[str, dict] = {}
    try:
        for r in d1_exec("SELECT doc_key, payload_json, updated_at FROM portal_kv_docs"):
            parsed_doc = json.loads(r.get("payload_json") or "null")
            if isinstance(parsed_doc, dict):
                d1_docs_existing[str(r["doc_key"])] = parsed_doc
    except Exception as exc:
        if "no such table" not in str(exc).lower():
            raise
        if not dry_run:
            d1_exec(
                "CREATE TABLE IF NOT EXISTS portal_kv_docs (doc_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )

    cnt_docs_d1 = cnt_docs_kv = 0
    if not dry_run:
        d1_exec(
            "CREATE TABLE IF NOT EXISTS portal_kv_docs (doc_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
    all_doc_keys = sorted(set(portal_docs.keys()) | set(d1_docs_existing.keys()))
    d1_is_primary = str(getattr(uwp, "STORAGE_MODE", "") or "") in ("dual_write_d1_read", "d1_only")
    for doc_k in all_doc_keys:
        kv_doc = portal_docs.get(doc_k)
        d1_doc = d1_docs_existing.get(doc_k)
        if kv_doc is not None and d1_doc is None:
            cnt_docs_d1 += 1
            if not dry_run:
                d1_exec(
                    """INSERT INTO portal_kv_docs (doc_key, payload_json, updated_at)
                       VALUES (?, ?, ?)
                       ON CONFLICT(doc_key) DO UPDATE SET
                         payload_json = excluded.payload_json,
                         updated_at = excluded.updated_at""",
                    [doc_k, json.dumps(kv_doc, ensure_ascii=False), now_iso],
                )
        elif d1_doc is not None and kv_doc is None:
            if is_dual_write:
                cnt_docs_kv += 1
                if not dry_run:
                    st_put, raw_put = _cf_kv_put_json(doc_k, d1_doc)
                    if st_put >= 400:
                        raise RuntimeError(f"KV PUT {doc_k} failed HTTP {st_put}: {raw_put[:200]}")
        elif kv_doc is not None and d1_doc is not None and kv_doc != d1_doc:
            kv_ts = str(kv_doc.get("updated_at") or "")
            d1_ts = str(d1_doc.get("updated_at") or "")
            prefer_d1 = (d1_ts > kv_ts) or (d1_ts == kv_ts and d1_is_primary)
            if prefer_d1 and is_dual_write:
                cnt_docs_kv += 1
                if not dry_run:
                    st_put, raw_put = _cf_kv_put_json(doc_k, d1_doc)
                    if st_put >= 400:
                        raise RuntimeError(f"KV PUT {doc_k} failed HTTP {st_put}: {raw_put[:200]}")
            else:
                cnt_docs_d1 += 1
                if not dry_run:
                    d1_exec(
                        """INSERT INTO portal_kv_docs (doc_key, payload_json, updated_at)
                           VALUES (?, ?, ?)
                           ON CONFLICT(doc_key) DO UPDATE SET
                             payload_json = excluded.payload_json,
                             updated_at = excluded.updated_at""",
                        [doc_k, json.dumps(kv_doc, ensure_ascii=False), now_iso],
                    )
    print(
        f"[4/4] 访问与文档对齐回填: tokens={cnt_tk}, ips={cnt_ips}, uas={cnt_uas}, "
        f"kv_healed={cnt_kv_healed}, dirty_sub_cleaned={cnt_sub_cleaned}, "
        f"docs_to_d1={cnt_docs_d1}, docs_to_kv={cnt_docs_kv} (总文档={len(all_doc_keys)})"
    )
    print("=" * 68)
    print(f" ✅ KV -> D1 幂等回填{'预演' if dry_run else ''}完成！")
    print("=" * 68)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PORTAL_KV -> Cloudflare D1 (sub-portal-db) 幂等回填工具")
    parser.add_argument("--dry-run", action="store_true", help="仅读取对比并统计待写入量，不写 D1")
    parser.add_argument("--allow-d1-only", action="store_true", help="显式确认在 STORAGE_MODE=d1_only 下仍从冷备 PORTAL_KV 回填 D1")
    args = parser.parse_args()
    try:
        return migrate(dry_run=args.dry_run, allow_d1_only=args.allow_d1_only)
    except Exception as exc:
        print(f"[Error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
