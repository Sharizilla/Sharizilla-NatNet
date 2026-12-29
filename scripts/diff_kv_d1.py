#!/usr/bin/env python3
"""
Read-only byte-level reconciliation tool: Cloudflare PORTAL_KV vs Cloudflare D1 (sub-portal-db).
Verifies 0-byte discrepancy across monthly/daily/slot usage, heartbeats, NIC snapshots, and hashed token audits.
Exits 0 iff all checks match with zero discrepancies.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SKILLS_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
for _p in (SKILLS_ROOT, SCRIPT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common_env import ensure_utf8_stdio, mask_secret
from datetime import datetime, timedelta, timezone
from migrate_kv_to_d1 import (
    compute_d1_token_hash,
    d1_exec,
    load_kv_snapshot_state,
    merge_kv_nic_state,
    normalize_slot_key,
    resolve_token_hash_secret,
)
import update_worker_portal as uwp

ensure_utf8_stdio()


def reconcile(strict: bool = False) -> int:
    if not uwp.D1_DB_ID:
        raise RuntimeError("未配置 CF_PORTAL_D1_ID (.env)")
    storage_mode = str(getattr(uwp, "STORAGE_MODE", "") or "").strip()
    is_d1_only_live = (storage_mode == "d1_only") and (not strict)
    reg = uwp.load_registry()
    hash_secret = resolve_token_hash_secret(reg)
    kv_state = None if is_d1_only_live else load_kv_snapshot_state()

    mismatches: list[str] = []

    # 1. Load D1 tables concurrently (all single read-only SELECTs, safe with proxy fallback)
    queries = {
        "mon": "SELECT node_id, month_key, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage",
        "day": "SELECT node_id, day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage",
        "slot": "SELECT node_id, slot_key, uid_key, up_bytes, down_bytes FROM traffic_slot_usage",
        "hb": "SELECT node_id, last_traffic_at, last_heartbeat_at, bad_wal_count FROM node_heartbeats",
        "nic": "SELECT * FROM node_nic_snapshots",
        "nic_bl": "SELECT * FROM node_nic_baselines",
        "sum": "SELECT * FROM token_access_summary",
        "ips": "SELECT token_hash, ip, hit_count FROM token_access_ips",
        "uas": "SELECT token_hash, ua, hit_count FROM token_access_uas",
        "docs": "SELECT doc_key, payload_json FROM portal_kv_docs",
    }
    raw_results: dict[str, list] = {}
    docs_err: Exception | None = None
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = {k: pool.submit(d1_exec, sql) for k, sql in queries.items()}
        for k, fut in futs.items():
            if k == "docs":
                try:
                    raw_results[k] = fut.result()
                except Exception as exc:
                    docs_err = exc
                    raw_results[k] = []
            else:
                raw_results[k] = fut.result()

    d1_mon = {
        (r["node_id"], r["month_key"], r["uid_key"]): (int(r["up_bytes"]), int(r["down_bytes"]))
        for r in raw_results["mon"]
    }
    d1_day = {
        (r["node_id"], r["day_key"], r["uid_key"]): (int(r["up_bytes"]), int(r["down_bytes"]))
        for r in raw_results["day"]
    }
    d1_slot = {
        (r["node_id"], r["slot_key"], r["uid_key"]): (int(r["up_bytes"]), int(r["down_bytes"]))
        for r in raw_results["slot"]
    }
    d1_hb = {
        r["node_id"]: r
        for r in raw_results["hb"]
    }
    d1_nic = {
        (r["node_id"], r["month_key"]): r
        for r in raw_results["nic"]
    }
    d1_nic_bl = {
        r["node_id"]: r
        for r in raw_results["nic_bl"]
    }
    d1_sum = {
        r["token_hash"]: r
        for r in raw_results["sum"]
    }
    d1_ips: dict[str, dict[str, int]] = {}
    for r in raw_results["ips"]:
        d1_ips.setdefault(r["token_hash"], {})[r["ip"]] = int(r["hit_count"])
    d1_uas: dict[str, dict[str, int]] = {}
    for r in raw_results["uas"]:
        d1_uas.setdefault(r["token_hash"], {})[r["ua"]] = int(r["hit_count"])
    d1_docs: dict[str, object] = {}
    if docs_err is not None:
        mismatches.append(f"portal_kv_docs 读取或解析失败: {docs_err}")
    else:
        try:
            for r in raw_results["docs"]:
                d1_docs[str(r["doc_key"])] = json.loads(r.get("payload_json") or "null")
        except Exception as exc:
            mismatches.append(f"portal_kv_docs 读取或解析失败: {exc}")

    # Fast-path for d1_only production mode (0 KV HTTP scans, <2s D1 integrity + zero-plaintext-token audit)
    if is_d1_only_live:
        d1_total_bytes = sum(du + dd for du, dd in d1_mon.values())
        integrity_errors: list[str] = [m for m in mismatches if "portal_kv_docs 读取或解析失败" in m]
        for tbl_name, rows_map in (
            ("traffic_monthly_usage", d1_mon),
            ("traffic_daily_usage", d1_day),
            ("traffic_slot_usage", d1_slot),
        ):
            for k_row, (u_val, d_val) in rows_map.items():
                if u_val < 0 or d_val < 0:
                    integrity_errors.append(f"D1 {tbl_name} 存在负字节异常 {k_row}: ({u_val}, {d_val})")

        security_errors_fast: list[str] = []
        raw_hashes_fast = set(d1_sum.keys())
        prefs_raw_fast = json.dumps(d1_docs.get("site:user_prefs") or {}, ensure_ascii=False)
        for tk in (reg.get("whitelist") or {}).keys():
            if tk in raw_hashes_fast:
                security_errors_fast.append(
                    f"SECURITY VIOLATION: plaintext token found in D1 token_access_summary ({mask_secret(tk, 4, 2)})"
                )
            if tk and tk in prefs_raw_fast:
                security_errors_fast.append(
                    f"SECURITY VIOLATION: plaintext token found in D1 site:user_prefs ({mask_secret(tk, 4, 2)})"
                )

        reg_node_ids = {str(fid)[:8] for fid in (reg.get("vms") or {}).keys() if fid}
        zombie_nodes = sorted((set(d1_hb.keys()) | set(d1_nic_bl.keys())) - reg_node_ids)
        print("=" * 68)
        print(f" 🔍 Cloudflare D1 (sub-portal-db) 极速健康自检与安全审计 [STORAGE_MODE={storage_mode}]")
        print("=" * 68)
        print(f"  - 月度流量桶记录 : {len(d1_mon)} 条 (现网D1累计={d1_total_bytes:,} B)")
        print(f"  - 日维度流量记录 : {len(d1_day)} 条 | 半小时槽记录: {len(d1_slot)} 条")
        print(f"  - 节点心跳/快照  : 心跳 {len(d1_hb)} 台 | 网卡快照 {len(d1_nic)} 条 | 基线 {len(d1_nic_bl)} 台")
        if zombie_nodes:
            print(f"  - ⚠️ 僵尸节点提示 : D1 运行态表中存在脱离注册表的节点 ID ({', '.join(zombie_nodes)})，可核查并按需执行退订清理")
        print(f"  - Token 审计核验 : {len(d1_sum)} 条 D1 哈希记录 (库内零明文 Token 校验{'通过' if not security_errors_fast else '失败!'})")
        print(f"  - 站点文档核验   : D1 {len(d1_docs)} 条 ({', '.join(sorted(d1_docs.keys())) or '无'})")

        critical_errs = security_errors_fast + integrity_errors
        if critical_errs:
            print(f"\n❌ 检测到 {len(critical_errs)} 处 D1 安全/完整性错误:")
            for m in critical_errs:
                print(f"  - {m}")
            return 1
        print("\nℹ️ 当前处于 `d1_only` 纯 D1 生产模式：已自动跳过冻结冷备 PORTAL_KV 的冗余逐键扫描（如需跨库逐字节比对请加 --strict）。")
        print("✅ D1 现网主库结构完整性与零明文凭据安全审计 100% 通过！")
        print("=" * 68)
        return 0

    # 2. Reconcile monthly, daily, hourly traffic byte-for-byte (Bidirectional: KV -> D1 AND D1 -> KV)
    checked_mon = checked_day = checked_slot = 0
    kv_total_bytes = d1_total_bytes = 0
    seen_mon_keys: set[tuple[str, str, str]] = set()
    seen_day_keys: set[tuple[str, str, str]] = set()
    seen_slot_keys: set[tuple[str, str, str]] = set()
    kv_months_by_node: dict[str, set[str]] = {}
    kv_days_by_node: dict[str, set[str]] = {}
    kv_slots_by_node: dict[str, set[str]] = {}
    for nid, rec in sorted(kv_state["traffic"].items()):
        hb = d1_hb.get(nid)
        if not hb:
            mismatches.append(f"node_heartbeats 缺失节点 {nid}")
        else:
            if int(hb.get("bad_wal_count") or 0) != int(rec.get("bad_wal_count") or 0):
                mismatches.append(f"bad_wal 不一致 ({nid}): KV={rec.get('bad_wal_count')} D1={hb.get('bad_wal_count')}")

        for m_key, mb in (rec.get("months") or {}).items():
            if not re.match(r"^\d{4}-\d{2}$", str(m_key)) or not isinstance(mb, dict):
                continue
            kv_months_by_node.setdefault(nid, set()).add(str(m_key))
            for uid_k, uv in mb.items():
                checked_mon += 1
                seen_mon_keys.add((nid, m_key, uid_k))
                ku, kd = int((uv or {}).get("up") or 0), int((uv or {}).get("down") or 0)
                du, dd = d1_mon.get((nid, m_key, uid_k), (0, 0))
                kv_total_bytes += ku + kd
                d1_total_bytes += du + dd
                if (ku, kd) != (du, dd):
                    mismatches.append(f"MONTHLY mismatch ({nid}, {m_key}, {uid_k}): KV=({ku},{kd}) D1=({du},{dd})")

        for d_key, db in (rec.get("daily") or {}).items():
            if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(d_key)) or not isinstance(db, dict):
                continue
            kv_days_by_node.setdefault(nid, set()).add(str(d_key))
            for uid_k, uv in db.items():
                checked_day += 1
                seen_day_keys.add((nid, d_key, uid_k))
                ku, kd = int((uv or {}).get("up") or 0), int((uv or {}).get("down") or 0)
                du, dd = d1_day.get((nid, d_key, uid_k), (0, 0))
                if (ku, kd) != (du, dd):
                    mismatches.append(f"DAILY mismatch ({nid}, {d_key}, {uid_k}): KV=({ku},{kd}) D1=({du},{dd})")

        norm_slots: dict[tuple[str, str], list[int]] = {}
        for raw_hk, hb_map in (rec.get("hourly") or {}).items():
            sk = normalize_slot_key(raw_hk)
            if not sk or not isinstance(hb_map, dict):
                continue
            kv_slots_by_node.setdefault(nid, set()).add(sk)
            for uid_k, uv in hb_map.items():
                pair = norm_slots.setdefault((sk, uid_k), [0, 0])
                pair[0] += int((uv or {}).get("up") or 0)
                pair[1] += int((uv or {}).get("down") or 0)
        for (sk, uid_k), (ku, kd) in norm_slots.items():
            checked_slot += 1
            seen_slot_keys.add((nid, sk, uid_k))
            du, dd = d1_slot.get((nid, sk, uid_k), (0, 0))
            if (ku, kd) != (du, dd):
                mismatches.append(f"SLOT mismatch ({nid}, {sk}, {uid_k}): KV=({ku},{kd}) D1=({du},{dd})")

    # Reverse D1 -> KV check within per-node KV rolling retention windows (6 months, 45 days, 48 slots)
    cst = timezone(timedelta(hours=8))
    now_cst = datetime.now(cst)
    default_min_mon = (now_cst - timedelta(days=150)).strftime("%Y-%m")
    default_min_day = (now_cst - timedelta(days=44)).strftime("%Y-%m-%d")
    default_min_slot = (now_cst - timedelta(hours=23, minutes=30)).strftime("%Y-%m-%dT%H:%M")

    for k_mon, (du, dd) in sorted(d1_mon.items()):
        n_mons = kv_months_by_node.get(k_mon[0]) or set()
        min_mon_w = min(n_mons) if len(n_mons) >= 6 else default_min_mon
        if k_mon not in seen_mon_keys and (du > 0 or dd > 0) and k_mon[1] >= min_mon_w:
            d1_total_bytes += du + dd
            mismatches.append(f"EXTRA D1 MONTHLY row {k_mon}: KV=missing D1=({du},{dd})")
    for k_day, (du, dd) in sorted(d1_day.items()):
        n_days = kv_days_by_node.get(k_day[0]) or set()
        min_day_w = min(n_days) if len(n_days) >= 45 else default_min_day
        if k_day not in seen_day_keys and (du > 0 or dd > 0) and k_day[1] >= min_day_w:
            mismatches.append(f"EXTRA D1 DAILY row {k_day}: KV=missing D1=({du},{dd})")
    for k_slot, (du, dd) in sorted(d1_slot.items()):
        n_slots = kv_slots_by_node.get(k_slot[0]) or set()
        min_slot_w = min(n_slots) if len(n_slots) >= 48 else default_min_slot
        if k_slot not in seen_slot_keys and (du > 0 or dd > 0) and k_slot[1] >= min_slot_w:
            mismatches.append(f"EXTRA D1 SLOT row {k_slot}: KV=missing D1=({du},{dd})")
    for d_nid in sorted(d1_hb.keys()):
        if d_nid not in kv_state["traffic"]:
            mismatches.append(f"EXTRA D1 node_heartbeats row ({d_nid}): KV=missing")

    # 3. Reconcile NIC snapshots & baselines (Bidirectional)
    snaps, baselines = merge_kv_nic_state(kv_state["legacy_nic"], kv_state["per_node_nic"])
    cur_month_cst = now_cst.strftime("%Y-%m")
    seen_nic_keys: set[tuple[str, str]] = set()
    for (nid, m_key), sn in sorted(snaps.items()):
        seen_nic_keys.add((nid, m_key))
        d_sn = d1_nic.get((nid, m_key))
        if not d_sn:
            mismatches.append(f"NIC snapshot 缺失 ({nid}, {m_key})")
            continue
        for fld in ("net_in_bytes", "net_out_bytes", "net_total_bytes", "singbox_total_bytes"):
            kv_v = int(sn.get(fld) or 0)
            d1_v = int(d_sn.get(fld) or 0)
            if kv_v != d1_v:
                mismatches.append(f"NIC {fld} mismatch ({nid}, {m_key}): KV={kv_v} D1={d1_v}")
    for (nid, m_key), d_sn in sorted(d1_nic.items()):
        if (nid, m_key) not in seen_nic_keys and m_key >= cur_month_cst and int(d_sn.get("net_total_bytes") or 0) > 0:
            mismatches.append(f"EXTRA D1 NIC snapshot ({nid}, {m_key}): KV=missing D1={d_sn.get('net_total_bytes')}")
    for nid, bl in sorted(baselines.items()):
        d_bl = d1_nic_bl.get(nid)
        if not d_bl:
            mismatches.append(f"NIC baseline 缺失 ({nid})")
            continue
        if str(bl.get("month") or "") != str(d_bl.get("month_key") or ""):
            mismatches.append(f"NIC baseline month mismatch ({nid}): KV={bl.get('month')} D1={d_bl.get('month_key')}")
        for fld in ("base_in", "base_out", "carry_in", "carry_out", "last_raw_in", "last_raw_out"):
            if int(bl.get(fld) or 0) != int(d_bl.get(fld) or 0):
                mismatches.append(f"NIC baseline {fld} mismatch ({nid}): KV={bl.get(fld)} D1={d_bl.get(fld)}")

    # 4. Reconcile token access & submeta (via HMAC token_hash, Bidirectional)
    all_tokens = sorted(set(kv_state["tokens"].keys()) | set(kv_state["submetas"].keys()))
    seen_token_hashes: set[str] = set()
    for tk in all_tokens:
        t_hash = compute_d1_token_hash(hash_secret, tk)
        seen_token_hashes.add(t_hash)
        masked = mask_secret(tk, 4, 2)
        t_rec = kv_state["tokens"].get(tk) or {}
        s_rec = kv_state["submetas"].get(tk) or {}
        d_s = d1_sum.get(t_hash)
        if not d_s:
            mismatches.append(f"token_access_summary 缺失 {masked}")
            continue
        if int(t_rec.get("count") or 0) != int(d_s.get("visit_count") or 0):
            mismatches.append(f"Token {masked} visit_count mismatch: KV={t_rec.get('count')} D1={d_s.get('visit_count')}")
        kv_sub_at = max(str(s_rec.get("last_sub_at") or ""), str(t_rec.get("last_sub_at") or ""))
        d1_sub_at = str(d_s.get("last_sub_at") or "")
        if kv_sub_at != d1_sub_at:
            mismatches.append(f"Token {masked} last_sub_at mismatch: KV={kv_sub_at!r} D1={d1_sub_at!r}")
        kv_ip_map = {ip: int((info or {}).get("count") or 0) for ip, info in (t_rec.get("ips") or {}).items()}
        if kv_ip_map != (d1_ips.get(t_hash) or {}):
            mismatches.append(f"Token {masked} IPs mismatch: KV={len(kv_ip_map)} D1={len(d1_ips.get(t_hash) or {})}")
        kv_ua_map = {ua: int(c or 0) for ua, c in (t_rec.get("uas") or {}).items()}
        if kv_ua_map != (d1_uas.get(t_hash) or {}):
            mismatches.append(f"Token {masked} UAs mismatch: KV={len(kv_ua_map)} D1={len(d1_uas.get(t_hash) or {})}")
    for d_hash, d_s in sorted(d1_sum.items()):
        if d_hash not in seen_token_hashes and (int(d_s.get("visit_count") or 0) > 0 or str(d_s.get("last_sub_at") or "")):
            mismatches.append(f"EXTRA D1 token_access_summary row (hash={d_hash[:10]}...): KV=missing D1_visits={d_s.get('visit_count')}")

    # 4b. Reconcile portal_kv_docs (site:content, site:feedback, admin:session_meta) bidirectionally
    d1_only_derived_docs = {"site:nic_delta_ref"}
    kv_docs = kv_state.get("portal_docs") or {}
    all_doc_keys = sorted(set(kv_docs.keys()) | set(d1_docs.keys()))
    for dk in all_doc_keys:
        if dk in d1_only_derived_docs and dk not in kv_docs:
            continue
        if dk not in d1_docs:
            mismatches.append(f"portal_kv_docs 缺失文档 {dk} (仅存在于 PORTAL_KV)")
        elif dk not in kv_docs:
            mismatches.append(f"PORTAL_KV 缺失文档 {dk} (仅存在于 D1 portal_kv_docs)")
        elif kv_docs[dk] != d1_docs[dk]:
            mismatches.append(f"portal_kv_docs 内容不一致 ({dk})")

    # 5. Security check: verify ZERO plaintext tokens stored anywhere in D1 token_access_summary or site:user_prefs
    security_errors: list[str] = []
    raw_hashes = set(d1_sum.keys())
    prefs_raw_str = json.dumps(d1_docs.get("site:user_prefs") or {}, ensure_ascii=False)
    for tk in (reg.get("whitelist") or {}).keys():
        if tk in raw_hashes:
            msg = f"SECURITY VIOLATION: plaintext token found in D1 token_access_summary ({mask_secret(tk, 4, 2)})"
            mismatches.append(msg)
            security_errors.append(msg)
        if tk and tk in prefs_raw_str:
            msg = f"SECURITY VIOLATION: plaintext token found in D1 site:user_prefs ({mask_secret(tk, 4, 2)})"
            mismatches.append(msg)
            security_errors.append(msg)

    print("=" * 68)
    mode_banner = f" [STORAGE_MODE={storage_mode}]" if storage_mode else ""
    print(f" 🔍 PORTAL_KV vs Cloudflare D1 (sub-portal-db) 对账与安全核验报告{mode_banner}")
    print("=" * 68)
    print(f"  - 月度流量桶核验 : {checked_mon} 条 (冷备KV={kv_total_bytes:,} B vs 现网D1={d1_total_bytes:,} B, 增量差={d1_total_bytes - kv_total_bytes:+,} B)")
    print(f"  - 日维度流量核验 : {checked_day} 条")
    print(f"  - 半小时槽核验   : {checked_slot} 条")
    print(f"  - 网卡快照核验   : D1 {len(d1_nic)} 条 / 冷备KV {len(snaps)} 条")
    print(f"  - Token 审计核验 : {len(d1_sum)} 条 D1 哈希记录 (库内零明文 Token 校验{'通过' if not security_errors else '失败!'})")
    print(f"  - 站点文档核验   : D1 {len(d1_docs)} 条 ({', '.join(sorted(d1_docs.keys())) or '无'})")
    if mismatches:
        print(f"\n❌ 检测到 {len(mismatches)} 处差异:")
        for m in mismatches[:30]:
            print(f"  - {m}")
        return 1
    print("\n✅ 逐字节对账 100% 匹配（差异 = 0 B，零漏计、零双计）！")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PORTAL_KV vs Cloudflare D1 对账与安全核验工具")
    parser.add_argument("--strict", action="store_true", help="即使处于 d1_only 模式也强制要求 KV 与 D1 逐字节完全相等")
    args = parser.parse_args()
    try:
        sys.exit(reconcile(strict=args.strict))
    except Exception as exc:
        print(f"[Error] {exc}", file=sys.stderr)
        sys.exit(1)
