import { hmacSha256Hex, maskToken, timingSafeEqualStr } from "../security.js";
import {
  getCurrentMonthKey,
  getCurrentDateKey,
  getBeijingHalfHourKey,
  getRollingMinMonthKey,
  getMonthDateBounds,
  getBillingCycleStartDateKey
} from "../time_utils.js";

const TOKEN_AUDIT_HASH_PREFIX = "portal-token-audit-v1:";
const NIC_DELTA_REF_DOC_KEY = "site:nic_delta_ref";
const NIC_DELTA_MIN_SB_BYTES = 10 * 1024 * 1024;
const NIC_DELTA_MIN_WINDOW_MS = 10 * 60 * 1000;
const NIC_DELTA_ROLL_WINDOW_MS = 24 * 3600 * 1000;
const NIC_DELTA_MAX_AGE_MS = 7 * 86400 * 1000;

function updateNicDeltaRefEntry(prevEntry, monthKey, netTotal, sbTotal, nowIso) {
  const nNet = Math.max(0, Math.floor(Number(netTotal) || 0));
  const nSb = Math.max(0, Math.floor(Number(sbTotal) || 0));
  const nowMs = Date.parse(nowIso || "") || Date.now();
  const base = {
    month: String(monthKey || ""),
    prev_net: nNet,
    prev_sb: nSb,
    prev_at: nowIso,
    cur_net: nNet,
    cur_sb: nSb,
    cur_at: nowIso
  };
  if (!prevEntry || typeof prevEntry !== "object" || String(prevEntry.month || "") !== base.month) {
    return base;
  }
  const oldCurNet = Math.max(0, Math.floor(Number(prevEntry.cur_net) || 0));
  const oldCurSb = Math.max(0, Math.floor(Number(prevEntry.cur_sb) || 0));
  const oldPrevNet = Math.max(0, Math.floor(Number(prevEntry.prev_net) || 0));
  const oldPrevSb = Math.max(0, Math.floor(Number(prevEntry.prev_sb) || 0));
  const oldPrevMs = Date.parse(prevEntry.prev_at || "") || 0;
  const oldCurMs = Date.parse(prevEntry.cur_at || "") || 0;
  if (nNet < oldCurNet || nSb < oldCurSb || !oldPrevMs || nowMs < oldCurMs) {
    return base;
  }
  // Roll prev forward after 24h (or stale >7d) while keeping at least 30m separation
  if ((nowMs - oldPrevMs >= NIC_DELTA_ROLL_WINDOW_MS || nowMs - oldPrevMs > NIC_DELTA_MAX_AGE_MS) && (nowMs - oldCurMs >= 30 * 60 * 1000)) {
    return {
      month: base.month,
      prev_net: oldCurNet,
      prev_sb: oldCurSb,
      prev_at: String(prevEntry.cur_at || nowIso),
      cur_net: nNet,
      cur_sb: nSb,
      cur_at: nowIso
    };
  }
  return {
    month: base.month,
    prev_net: oldPrevNet,
    prev_sb: oldPrevSb,
    prev_at: String(prevEntry.prev_at || nowIso),
    cur_net: nNet,
    cur_sb: nSb,
    cur_at: nowIso
  };
}

function formatDeltaWindowZh(ms) {
  const mins = Math.max(1, Math.round(ms / 60000));
  if (mins < 60) return `${mins}m`;
  const hrs = mins / 60;
  return hrs >= 10 ? `${Math.round(hrs)}h` : `${hrs.toFixed(1).replace(/\.0$/, "")}h`;
}

function computeRecentLossRatio(entry, monthKey, curNetTotal, curSbTotal, curIso = "") {
  if (!entry || typeof entry !== "object" || String(entry.month || "") !== String(monthKey || "")) {
    return null;
  }
  const endNet = Math.max(0, Math.floor(Number(curNetTotal) || 0));
  const endSb = Math.max(0, Math.floor(Number(curSbTotal) || 0));
  const endMs = Date.parse(curIso || entry.cur_at || "") || 0;
  if (!endMs) return null;

  const prevMs = Date.parse(entry.prev_at || "") || 0;
  const prevNet = Math.max(0, Math.floor(Number(entry.prev_net) || 0));
  const prevSb = Math.max(0, Math.floor(Number(entry.prev_sb) || 0));
  const dt = endMs - prevMs;
  if (prevMs > 0 && dt >= NIC_DELTA_MIN_WINDOW_MS && dt <= NIC_DELTA_MAX_AGE_MS && endNet >= prevNet && (endSb - prevSb) >= NIC_DELTA_MIN_SB_BYTES) {
    const dNet = endNet - prevNet;
    const dSb = endSb - prevSb;
    return {
      ratio: dNet / (2 * dSb),
      windowLabel: formatDeltaWindowZh(dt),
      deltaNetBytes: dNet,
      deltaSbBytes: dSb,
      refAt: String(entry.prev_at || "")
    };
  }
  return null;
}

async function tokenHashForD1(hashSecret, token) {
  return hmacSha256Hex(hashSecret, TOKEN_AUDIT_HASH_PREFIX + String(token || ""));
}

async function d1IsBatchAlreadyRecorded(db, nodeId, reportId) {
  if (!db || !nodeId || !reportId) return false;
  try {
    const row = await db.prepare(
      "SELECT 1 AS ok FROM traffic_batches WHERE node_id = ? AND report_id = ?"
    ).bind(nodeId, reportId).first();
    return Boolean(row);
  } catch (e) {
    return false;
  }
}

const MAX_D1_HB_RIDS = 16;

async function d1RecordHeartbeat(db, {
  nodeId,
  reportId,
  hasBadWalField,
  parsedBadWal,
  monthKey,
  nowIso,
  needMonthTotal
}) {
  // Atomic CAS retry loop so concurrent heartbeats with distinct report_ids do not clobber last_hb_rid
  const maxAttempts = reportId ? 3 : 1;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    let prevRaw = "";
    let prevExists = false;
    let prevRidList = [];
    if (reportId) {
      const prev = await db.prepare("SELECT last_hb_rid FROM node_heartbeats WHERE node_id = ?").bind(nodeId).first();
      prevExists = Boolean(prev);
      prevRaw = String(prev?.last_hb_rid || "");
      prevRidList = prevRaw
        .split(",")
        .map(s => s.trim())
        .filter(Boolean);
      if (prevRidList.includes(reportId)) {
        return { duplicate: true, monthTotal: 0 };
      }
      if (attempt === 0 && await d1IsBatchAlreadyRecorded(db, nodeId, reportId)) {
        return { duplicate: true, monthTotal: 0 };
      }
    }
    const nextRidStore = reportId
      ? [...prevRidList, reportId].slice(-MAX_D1_HB_RIDS).join(",")
      : "";
    const stmts = [
      db.prepare(
        `INSERT INTO node_heartbeats (node_id, last_traffic_at, last_heartbeat_at, last_hb_rid, bad_wal_count, updated_at)
         VALUES (?, '', ?, ?, ?, ?)
         ON CONFLICT(node_id) DO UPDATE SET
           last_heartbeat_at = excluded.last_heartbeat_at,
           last_hb_rid = CASE WHEN excluded.last_hb_rid <> '' THEN excluded.last_hb_rid ELSE node_heartbeats.last_hb_rid END,
           bad_wal_count = CASE WHEN ? = 1 THEN excluded.bad_wal_count ELSE node_heartbeats.bad_wal_count END,
           updated_at = excluded.updated_at
         WHERE ? = '' OR (node_heartbeats.last_hb_rid = ? AND instr(',' || node_heartbeats.last_hb_rid || ',', ',' || ? || ',') = 0)`
      ).bind(
        nodeId,
        nowIso,
        nextRidStore,
        hasBadWalField ? parsedBadWal : 0,
        nowIso,
        hasBadWalField ? 1 : 0,
        reportId || "",
        prevRaw,
        reportId || ""
      )
    ];
    const monthTotIdx = needMonthTotal ? stmts.length : -1;
    if (needMonthTotal) {
      stmts.push(
        db.prepare(
          "SELECT COALESCE(SUM(up_bytes + down_bytes), 0) AS tot FROM traffic_monthly_usage WHERE node_id = ? AND month_key = ?"
        ).bind(nodeId, monthKey)
      );
    }
    const results = await db.batch(stmts);
    const changes = Number(results?.[0]?.meta?.changes || 0);
    if (reportId && changes === 0 && attempt < maxAttempts - 1) {
      continue;
    }
    if (reportId && changes === 0 && prevExists) {
      return { duplicate: true, monthTotal: 0 };
    }
    const monthTotal = monthTotIdx >= 0 ? Number(results[monthTotIdx]?.results?.[0]?.tot || 0) : 0;
    return { duplicate: false, monthTotal };
  }
  return { duplicate: true, monthTotal: 0 };
}

async function d1RecordTrafficBatch(db, {
  nodeId,
  reportId,
  collectedAtSec,
  nowIso,
  nowMs,
  monthKey,
  dayKey,
  slotKey,
  sanitized,
  totalDelta,
  hasBadWalField,
  parsedBadWal,
  needMonthTotal,
  sbAlive = true
}) {
  // Single atomic db.batch transaction: deduplication INSERT + monthly/daily/slot increments + heartbeat update.
  // If ANY statement fails, SQLite rolls back the entire batch so report_id is NOT poisoned in traffic_batches!
  const stmts = [
    db.prepare(
      "INSERT INTO traffic_batches (node_id, report_id, collected_at, accepted_at, total_bytes) VALUES (?, ?, ?, ?, ?)"
    ).bind(nodeId, reportId, collectedAtSec, nowIso, totalDelta)
  ];
  const entries = Object.entries(sanitized || {});
  const min30dSlotKey = getBeijingHalfHourKey(nowMs - 30 * 86400 * 1000);
  const writeSlot = slotKey >= min30dSlotKey;

  for (const [uid, delta] of entries) {
    stmts.push(
      db.prepare(
        `INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(node_id, month_key, uid_key) DO UPDATE SET
           up_bytes = traffic_monthly_usage.up_bytes + excluded.up_bytes,
           down_bytes = traffic_monthly_usage.down_bytes + excluded.down_bytes`
      ).bind(nodeId, monthKey, uid, delta.up, delta.down)
    );
    stmts.push(
      db.prepare(
        `INSERT INTO traffic_daily_usage (node_id, day_key, uid_key, up_bytes, down_bytes)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(node_id, day_key, uid_key) DO UPDATE SET
           up_bytes = traffic_daily_usage.up_bytes + excluded.up_bytes,
           down_bytes = traffic_daily_usage.down_bytes + excluded.down_bytes`
      ).bind(nodeId, dayKey, uid, delta.up, delta.down)
    );
    if (writeSlot) {
      stmts.push(
        db.prepare(
          `INSERT INTO traffic_slot_usage (node_id, slot_key, uid_key, up_bytes, down_bytes)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(node_id, slot_key, uid_key) DO UPDATE SET
             up_bytes = traffic_slot_usage.up_bytes + excluded.up_bytes,
             down_bytes = traffic_slot_usage.down_bytes + excluded.down_bytes`
        ).bind(nodeId, slotKey, uid, delta.up, delta.down)
      );
    }
  }

  const updateHbFlag = sbAlive !== false ? 1 : 0;
  stmts.push(
    db.prepare(
      `INSERT INTO node_heartbeats (node_id, last_traffic_at, last_heartbeat_at, last_hb_rid, bad_wal_count, updated_at)
       VALUES (?, ?, ?, '', ?, ?)
       ON CONFLICT(node_id) DO UPDATE SET
         last_traffic_at = excluded.last_traffic_at,
         last_heartbeat_at = CASE WHEN ? = 1 THEN excluded.last_heartbeat_at ELSE node_heartbeats.last_heartbeat_at END,
         bad_wal_count = CASE WHEN ? = 1 THEN excluded.bad_wal_count ELSE node_heartbeats.bad_wal_count END,
         updated_at = excluded.updated_at`
    ).bind(
      nodeId,
      nowIso,
      updateHbFlag ? nowIso : "",
      hasBadWalField ? parsedBadWal : 0,
      nowIso,
      updateHbFlag,
      hasBadWalField ? 1 : 0
    )
  );

  // 低概率随路滚动清理：>30 天半小时槽/批次去重记录，以及 >12 个月的历史日桶/月桶/网卡快照（覆盖 6 个月归档 + 双写安全缓冲，零额外 Cron Trigger）
  if ((nowMs % 47) === 0) {
    const cutoffBatchSec = Math.floor(nowMs / 1000) - 30 * 86400;
    const minArchiveMonthKey = getRollingMinMonthKey(11, nowMs);
    const minArchiveDayKey = `${minArchiveMonthKey}-01`;
    stmts.push(db.prepare("DELETE FROM traffic_slot_usage WHERE slot_key < ?").bind(min30dSlotKey));
    stmts.push(db.prepare("DELETE FROM traffic_batches WHERE collected_at < ?").bind(cutoffBatchSec));
    stmts.push(db.prepare("DELETE FROM traffic_daily_usage WHERE day_key < ?").bind(minArchiveDayKey));
    stmts.push(db.prepare("DELETE FROM traffic_monthly_usage WHERE month_key < ?").bind(minArchiveMonthKey));
    stmts.push(db.prepare("DELETE FROM node_nic_snapshots WHERE month_key < ?").bind(minArchiveMonthKey));
  }

  const monthTotIdx = needMonthTotal ? stmts.length : -1;
  if (needMonthTotal) {
    stmts.push(
      db.prepare(
        "SELECT COALESCE(SUM(up_bytes + down_bytes), 0) AS tot FROM traffic_monthly_usage WHERE node_id = ? AND month_key = ?"
      ).bind(nodeId, monthKey)
    );
  }

  try {
    const results = await db.batch(stmts);
    const monthTotal = monthTotIdx >= 0 ? Number(results[monthTotIdx]?.results?.[0]?.tot || 0) : 0;
    return { duplicate: false, monthTotal };
  } catch (err) {
    if (reportId && (
      /UNIQUE constraint failed/i.test(String(err?.message || err))
      || await d1IsBatchAlreadyRecorded(db, nodeId, reportId)
    )) {
      return { duplicate: true, monthTotal: 0 };
    }
    throw err;
  }
}

async function d1GetNodeTrafficRecord(db, nodeId, nowMs = Date.now(), targetMonth = "") {
  if (!db || !nodeId) return null;
  const minSlotKey = getBeijingHalfHourKey(nowMs - 24 * 3600 * 1000);
  const minDayKey = getCurrentDateKey(nowMs - 45 * 86400 * 1000);
  const minMonthKey = getRollingMinMonthKey(5, nowMs);
  const targetBounds = getMonthDateBounds(targetMonth);

  const monthStmt = (targetBounds && targetMonth < minMonthKey)
    ? db.prepare(
        "SELECT month_key, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage WHERE node_id = ? AND (month_key >= ? OR month_key = ?)"
      ).bind(nodeId, minMonthKey, targetMonth)
    : db.prepare(
        "SELECT month_key, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage WHERE node_id = ? AND month_key >= ?"
      ).bind(nodeId, minMonthKey);

  const dailyStmt = targetBounds
    ? db.prepare(
        "SELECT day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage WHERE node_id = ? AND (day_key >= ? OR (day_key >= ? AND day_key < ?))"
      ).bind(nodeId, minDayKey, targetBounds.dayStart, targetBounds.dayEndExclusive)
    : db.prepare(
        "SELECT day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage WHERE node_id = ? AND day_key >= ?"
      ).bind(nodeId, minDayKey);

  const [hbRes, monRes, dayRes, slotRes] = await db.batch([
    db.prepare("SELECT node_id, last_traffic_at, last_heartbeat_at, last_hb_rid, bad_wal_count FROM node_heartbeats WHERE node_id = ?").bind(nodeId),
    monthStmt,
    dailyStmt,
    db.prepare("SELECT slot_key, uid_key, up_bytes, down_bytes FROM traffic_slot_usage WHERE node_id = ? AND slot_key >= ?").bind(nodeId, minSlotKey)
  ]);

  const hb = hbRes?.results?.[0] || null;
  const monRows = monRes?.results || [];
  const dayRows = dayRes?.results || [];
  const slotRows = slotRes?.results || [];
  if (!hb && monRows.length === 0 && dayRows.length === 0 && slotRows.length === 0) {
    return null;
  }

  const rec = {
    node_id: nodeId,
    updated_at: hb?.last_traffic_at || "",
    last_heartbeat_at: hb?.last_heartbeat_at || hb?.last_traffic_at || "",
    bad_wal_count: hb ? Number(hb.bad_wal_count || 0) : 0,
    months: {},
    daily: {},
    hourly: {}
  };
  for (const r of monRows) {
    if (!rec.months[r.month_key]) rec.months[r.month_key] = {};
    rec.months[r.month_key][r.uid_key] = { up: Number(r.up_bytes || 0), down: Number(r.down_bytes || 0) };
  }
  for (const r of dayRows) {
    if (!rec.daily[r.day_key]) rec.daily[r.day_key] = {};
    rec.daily[r.day_key][r.uid_key] = { up: Number(r.up_bytes || 0), down: Number(r.down_bytes || 0) };
  }
  for (const r of slotRows) {
    if (!rec.hourly[r.slot_key]) rec.hourly[r.slot_key] = {};
    rec.hourly[r.slot_key][r.uid_key] = { up: Number(r.up_bytes || 0), down: Number(r.down_bytes || 0) };
  }
  return rec;
}

async function d1ListNodeTrafficRecords(db, vmsMeta = {}, nowMs = Date.now(), targetMonth = "") {
  const nodeIds = new Set(Object.keys(vmsMeta || {}));
  const records = {};
  if (!db) return { orderedIds: [...nodeIds].sort(), records };

  const minSlotKey = getBeijingHalfHourKey(nowMs - 24 * 3600 * 1000);
  const minDayKey = getCurrentDateKey(nowMs - 45 * 86400 * 1000);
  const minMonthKey = getRollingMinMonthKey(5, nowMs);
  const targetBounds = getMonthDateBounds(targetMonth);

  const monthStmt = (targetBounds && targetMonth < minMonthKey)
    ? db.prepare(
        "SELECT node_id, month_key, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage WHERE month_key >= ? OR month_key = ?"
      ).bind(minMonthKey, targetMonth)
    : db.prepare(
        "SELECT node_id, month_key, uid_key, up_bytes, down_bytes FROM traffic_monthly_usage WHERE month_key >= ?"
      ).bind(minMonthKey);

  const dailyStmt = targetBounds
    ? db.prepare(
        "SELECT node_id, day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage WHERE day_key >= ? OR (day_key >= ? AND day_key < ?)"
      ).bind(minDayKey, targetBounds.dayStart, targetBounds.dayEndExclusive)
    : db.prepare(
        "SELECT node_id, day_key, uid_key, up_bytes, down_bytes FROM traffic_daily_usage WHERE day_key >= ?"
      ).bind(minDayKey);

  const [hbRes, monRes, dayRes, slotRes] = await db.batch([
    db.prepare("SELECT node_id, last_traffic_at, last_heartbeat_at, last_hb_rid, bad_wal_count FROM node_heartbeats"),
    monthStmt,
    dailyStmt,
    db.prepare("SELECT node_id, slot_key, uid_key, up_bytes, down_bytes FROM traffic_slot_usage WHERE slot_key >= ?").bind(minSlotKey)
  ]);

  const ensureRec = (nid) => {
    nodeIds.add(nid);
    if (!records[nid]) {
      records[nid] = {
        node_id: nid,
        updated_at: "",
        last_heartbeat_at: "",
        bad_wal_count: 0,
        months: {},
        daily: {},
        hourly: {}
      };
    }
    return records[nid];
  };

  for (const hb of (hbRes?.results || [])) {
    const rec = ensureRec(hb.node_id);
    rec.updated_at = hb.last_traffic_at || "";
    rec.last_heartbeat_at = hb.last_heartbeat_at || hb.last_traffic_at || "";
    rec.bad_wal_count = Number(hb.bad_wal_count || 0);
  }
  for (const r of (monRes?.results || [])) {
    const rec = ensureRec(r.node_id);
    if (!rec.months[r.month_key]) rec.months[r.month_key] = {};
    rec.months[r.month_key][r.uid_key] = { up: Number(r.up_bytes || 0), down: Number(r.down_bytes || 0) };
  }
  for (const r of (dayRes?.results || [])) {
    const rec = ensureRec(r.node_id);
    if (!rec.daily[r.day_key]) rec.daily[r.day_key] = {};
    rec.daily[r.day_key][r.uid_key] = { up: Number(r.up_bytes || 0), down: Number(r.down_bytes || 0) };
  }
  for (const r of (slotRes?.results || [])) {
    const rec = ensureRec(r.node_id);
    if (!rec.hourly[r.slot_key]) rec.hourly[r.slot_key] = {};
    rec.hourly[r.slot_key][r.uid_key] = { up: Number(r.up_bytes || 0), down: Number(r.down_bytes || 0) };
  }

  return { orderedIds: [...nodeIds].sort(), records };
}

async function d1LoadNicSnapshot(db, targetMonth = "") {
  if (!db) return null;
  const effMonth = targetMonth || getCurrentMonthKey();
  const [snapRes, blRes] = await db.batch([
    db.prepare("SELECT * FROM node_nic_snapshots WHERE month_key = ?").bind(effMonth),
    db.prepare("SELECT * FROM node_nic_baselines")
  ]);
  const nodes = {};
  const baselines = {};
  let latestUpdatedAt = "";

  for (const r of (snapRes?.results || [])) {
    nodes[r.node_id] = {
      net_in_bytes: Number(r.net_in_bytes || 0),
      net_out_bytes: Number(r.net_out_bytes || 0),
      net_total_bytes: Number(r.net_total_bytes || 0),
      raw_net_in_bytes: Number(r.raw_net_in_bytes || 0),
      raw_net_out_bytes: Number(r.raw_net_out_bytes || 0),
      raw_net_total_bytes: Number(r.raw_net_in_bytes || 0) + Number(r.raw_net_out_bytes || 0),
      singbox_total_bytes: Number(r.singbox_total_bytes || 0),
      ram_used_mb: r.ram_used_mb !== null && r.ram_used_mb !== undefined ? Number(r.ram_used_mb) : null,
      ram_total_mb: r.ram_total_mb !== null && r.ram_total_mb !== undefined ? Number(r.ram_total_mb) : null,
      boot_ts: Number(r.boot_ts || 0),
      bad_wal_count: Number(r.bad_wal_count || 0),
      month_baselined: Boolean(r.month_baselined),
      source: r.source || "",
      expires_at: r.expires_at || "",
      captured_at: r.captured_at || ""
    };
    if (r.captured_at && (!latestUpdatedAt || r.captured_at > latestUpdatedAt)) {
      latestUpdatedAt = r.captured_at;
    }
  }
  for (const b of (blRes?.results || [])) {
    baselines[b.node_id] = {
      month: b.month_key,
      base_in: Number(b.base_in || 0),
      base_out: Number(b.base_out || 0),
      carry_in: Number(b.carry_in || 0),
      carry_out: Number(b.carry_out || 0),
      last_raw_in: Number(b.last_raw_in || 0),
      last_raw_out: Number(b.last_raw_out || 0),
      boot_ts: Number(b.boot_ts || 0)
    };
  }
  if (Object.keys(nodes).length === 0 && Object.keys(baselines).length === 0) {
    return null;
  }
  return {
    updated_at: latestUpdatedAt,
    month: effMonth,
    nodes,
    external_month_baselines: baselines
  };
}

async function d1MergeExternalNicSnapshotFromReport(db, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample = true) {
  if (!db || !nicPayload || typeof nicPayload !== "object") return;
  const curNowMonth = getCurrentMonthKey(nowMs);
  const isMidnightRollover = monthKey !== curNowMonth;
  let effMonthKey = monthKey;
  let effSbTotal = sbMonthTotal;
  if (isMidnightRollover) {
    if (!isRealtimeSample) return;
    effMonthKey = curNowMonth;
    effSbTotal = 0;
  }
  const rawIn = Math.floor(Number(nicPayload.rx));
  const rawOut = Math.floor(Number(nicPayload.tx));
  if (!Number.isFinite(rawIn) || !Number.isFinite(rawOut) || rawIn < 0 || rawOut < 0 || rawIn > 1e16 || rawOut > 1e16) {
    return;
  }
  const curBootTs = Math.max(0, Math.floor(Number(nicPayload.boot_ts) || 0));
  const ramUsed = Number.isFinite(Number(nicPayload.ram_used_mb)) && Number(nicPayload.ram_used_mb) >= 0 ? Math.round(Number(nicPayload.ram_used_mb)) : null;
  const ramTotal = Number.isFinite(Number(nicPayload.ram_total_mb)) && Number(nicPayload.ram_total_mb) > 0 ? Math.round(Number(nicPayload.ram_total_mb)) : null;
  const hasBadWalInNic = nicPayload.bad_wal !== undefined && nicPayload.bad_wal !== null && Number.isFinite(Number(nicPayload.bad_wal));

  const [snapRes, blRes, expRes] = await db.batch([
    db.prepare("SELECT captured_at, bad_wal_count, expires_at FROM node_nic_snapshots WHERE node_id = ? AND month_key = ?").bind(nodeId, effMonthKey),
    db.prepare("SELECT * FROM node_nic_baselines WHERE node_id = ?").bind(nodeId),
    db.prepare("SELECT expires_at FROM node_nic_snapshots WHERE node_id = ? AND expires_at <> '' ORDER BY month_key DESC LIMIT 1").bind(nodeId)
  ]);
  const existingSnap = snapRes?.results?.[0] || null;
  const bl = blRes?.results?.[0] || null;
  const inheritedExpiresAt = String(existingSnap?.expires_at || expRes?.results?.[0]?.expires_at || "");
  const badWal = hasBadWalInNic
    ? Math.max(0, Math.floor(Number(nicPayload.bad_wal)))
    : (existingSnap ? Math.max(0, Number(existingSnap.bad_wal_count || 0)) : 0);

  let baseIn = 0, baseOut = 0, carryIn = 0, carryOut = 0, effIn = rawIn, effOut = rawOut;
  let rebooted = false;
  let hadPriorBaseline = Boolean(bl);
  if (bl && String(bl.month_key || "") === effMonthKey) {
    baseIn = Math.max(0, Math.floor(Number(bl.base_in) || 0));
    baseOut = Math.max(0, Math.floor(Number(bl.base_out) || 0));
    carryIn = Math.max(0, Math.floor(Number(bl.carry_in) || 0));
    carryOut = Math.max(0, Math.floor(Number(bl.carry_out) || 0));
    const lastRawIn = Math.max(0, Math.floor(Number(bl.last_raw_in) || 0));
    const lastRawOut = Math.max(0, Math.floor(Number(bl.last_raw_out) || 0));
    const prevBootTs = Math.max(0, Math.floor(Number(bl.boot_ts) || 0));
    rebooted = rawIn < lastRawIn || rawOut < lastRawOut || (prevBootTs > 0 && curBootTs > prevBootTs + 60);
    if (rebooted) {
      carryIn += Math.max(0, lastRawIn - baseIn);
      carryOut += Math.max(0, lastRawOut - baseOut);
      baseIn = 0;
      baseOut = 0;
    }
    effIn = carryIn + Math.max(0, rawIn - baseIn);
    effOut = carryOut + Math.max(0, rawOut - baseOut);
  } else if (isMidnightRollover) {
    // 00:00~00:04 CST cross-month rollover: anchor new-month baseline at current counter so prev-month final window is never charged to new month
    baseIn = rawIn;
    baseOut = rawOut;
    carryIn = 0;
    carryOut = 0;
    effIn = 0;
    effOut = 0;
    hadPriorBaseline = true;
  } else if (bl) {
    const prevRawIn = Math.max(0, Math.floor(Number(bl.last_raw_in) || 0));
    const prevRawOut = Math.max(0, Math.floor(Number(bl.last_raw_out) || 0));
    const prevBootTs = Math.max(0, Math.floor(Number(bl.boot_ts) || 0));
    rebooted = rawIn < prevRawIn || rawOut < prevRawOut || (prevBootTs > 0 && curBootTs > prevBootTs + 60);
    if (!rebooted) {
      baseIn = prevRawIn;
      baseOut = prevRawOut;
    }
    effIn = Math.max(0, rawIn - baseIn);
    effOut = Math.max(0, rawOut - baseOut);
  }

  if (existingSnap && existingSnap.captured_at && bl?.month_key === effMonthKey
    && !rebooted && badWal === Number(existingSnap.bad_wal_count || 0)) {
    const capMs = Date.parse(existingSnap.captured_at);
    if (Number.isFinite(capMs) && (nowMs - capMs) < 20 * 60 * 1000) {
      const prevLastIn = Math.max(0, Math.floor(Number(bl.last_raw_in) || 0));
      const prevLastOut = Math.max(0, Math.floor(Number(bl.last_raw_out) || 0));
      if (rawIn > prevLastIn || rawOut > prevLastOut) {
        await db.prepare(
          "UPDATE node_nic_baselines SET last_raw_in = ?, last_raw_out = ?, boot_ts = ?, updated_at = ? WHERE node_id = ?"
        ).bind(rawIn, rawOut, curBootTs, nowIso, nodeId).run();
      }
      return;
    }
  }

  const monthBaselined = (hadPriorBaseline || baseIn > 0 || baseOut > 0 || carryIn > 0 || carryOut > 0) ? 1 : 0;
  const sbTot = Math.max(0, Math.floor(Number(effSbTotal) || 0));

  await db.batch([
    db.prepare(
      `INSERT INTO node_nic_baselines (node_id, month_key, base_in, base_out, carry_in, carry_out, last_raw_in, last_raw_out, boot_ts, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(node_id) DO UPDATE SET
         month_key = excluded.month_key,
         base_in = excluded.base_in,
         base_out = excluded.base_out,
         carry_in = excluded.carry_in,
         carry_out = excluded.carry_out,
         last_raw_in = excluded.last_raw_in,
         last_raw_out = excluded.last_raw_out,
         boot_ts = excluded.boot_ts,
         updated_at = excluded.updated_at`
    ).bind(nodeId, effMonthKey, baseIn, baseOut, carryIn, carryOut, rawIn, rawOut, curBootTs, nowIso),
    db.prepare(
      `INSERT INTO node_nic_snapshots (
         node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes,
         raw_net_in_bytes, raw_net_out_bytes, singbox_total_bytes,
         ram_used_mb, ram_total_mb, boot_ts, bad_wal_count, month_baselined,
         source, expires_at, captured_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'metrics_proc_net_dev', ?, ?)
       ON CONFLICT(node_id, month_key) DO UPDATE SET
         net_in_bytes = excluded.net_in_bytes,
         net_out_bytes = excluded.net_out_bytes,
         net_total_bytes = excluded.net_total_bytes,
         raw_net_in_bytes = excluded.raw_net_in_bytes,
         raw_net_out_bytes = excluded.raw_net_out_bytes,
         singbox_total_bytes = excluded.singbox_total_bytes,
         ram_used_mb = excluded.ram_used_mb,
         ram_total_mb = excluded.ram_total_mb,
         boot_ts = excluded.boot_ts,
         bad_wal_count = excluded.bad_wal_count,
         month_baselined = excluded.month_baselined,
         source = excluded.source,
         expires_at = CASE WHEN node_nic_snapshots.expires_at <> '' THEN node_nic_snapshots.expires_at ELSE excluded.expires_at END,
         captured_at = excluded.captured_at`
    ).bind(
      nodeId, effMonthKey, effIn, effOut, effIn + effOut,
      rawIn, rawOut, sbTot,
      ramUsed, ramTotal, curBootTs, badWal, monthBaselined,
      inheritedExpiresAt, nowIso
    )
  ]);

  // Best-effort CAS retry update of rolling NIC delta reference (non-fatal, avoids losing concurrent node anchors)
  for (let refTry = 0; refTry < 3; refTry++) {
    try {
      const refMeta = await d1LoadPortalDocWithMeta(db, NIC_DELTA_REF_DOC_KEY);
      const refDoc = (refMeta.value && typeof refMeta.value === "object") ? { ...refMeta.value } : { nodes: {} };
      const nodesMap = (refDoc.nodes && typeof refDoc.nodes === "object") ? { ...refDoc.nodes } : {};
      const prevEntry = Object.prototype.hasOwnProperty.call(nodesMap, nodeId) ? nodesMap[nodeId] : null;
      const nextEntry = updateNicDeltaRefEntry(prevEntry, effMonthKey, effIn + effOut, sbTot, nowIso);
      nodesMap[nodeId] = nextEntry;
      await d1SavePortalDoc(
        db,
        NIC_DELTA_REF_DOC_KEY,
        { nodes: nodesMap, updated_at: nowIso },
        nowIso,
        refMeta.exists ? refMeta.updatedAt : ""
      );
      break;
    } catch (refErr) {
      if (/DOC_CONFLICT|conflict/i.test(String(refErr?.code || refErr?.message || refErr)) && refTry < 2) {
        continue;
      }
      // Ignore non-fatal errors on secondary display metric
      break;
    }
  }
}

async function d1RecordAccess(db, hashSecret, token, {
  ip,
  country,
  city,
  ua,
  pathname,
  isSubEndpoint,
  isClientSubFetch,
  nowMs,
  nowIso
}) {
  if (!db || !hashSecret || !token) return;
  const isSafeObjKey = (k) => typeof k === "string" && k.length > 0 && k !== "__proto__" && k !== "constructor" && k !== "prototype";
  const safeIp = isSafeObjKey(ip) ? ip : "unknown";
  const safeUa = isSafeObjKey(ua) ? ua : "unknown";
  const recordSubMeta = isClientSubFetch !== undefined ? Boolean(isClientSubFetch) : Boolean(isSubEndpoint);
  const tokenHash = await tokenHashForD1(hashSecret, token);

  const [sumRes, cntRes, ipRes, uaCntRes] = await db.batch([
    db.prepare("SELECT * FROM token_access_summary WHERE token_hash = ?").bind(tokenHash),
    db.prepare("SELECT COUNT(*) AS cnt FROM token_access_ips WHERE token_hash = ?").bind(tokenHash),
    db.prepare("SELECT ip FROM token_access_ips WHERE token_hash = ? AND ip = ?").bind(tokenHash, safeIp),
    db.prepare("SELECT COUNT(*) AS cnt FROM token_access_uas WHERE token_hash = ?").bind(tokenHash)
  ]);
  const summary = sumRes?.results?.[0] || null;
  const existingIpCount = Number(cntRes?.results?.[0]?.cnt || 0);
  const existingUaCount = Number(uaCntRes?.results?.[0]?.cnt || 0);
  const isNewIp = !(ipRes?.results?.length > 0);
  const lastWrite = Number(summary?.last_kv_write_ms || 0);
  const lastSubWrite = Number(summary?.last_sub_write_ms || 0);
  const prevSubAtMs = summary?.last_sub_at ? (Date.parse(summary.last_sub_at) || 0) : 0;

  // 订阅拉取元信息 60s 独立节流刷新（仅真实代理客户端 UA 更新，基于 last_sub_at 时间戳节流，不污染 300s 主表节流游标 last_sub_write_ms）
  const updateSubOnly = recordSubMeta && (!prevSubAtMs || (nowMs - prevSubAtMs >= 60000));
  const allowNewIpBypass = isNewIp && existingIpCount < 15;
  const allowSubBypass = recordSubMeta && (!lastSubWrite || (nowMs - lastSubWrite >= 300000));
  const shouldWriteMain = allowNewIpBypass || allowSubBypass || (nowMs - lastWrite >= 300000);

  if (!shouldWriteMain) {
    if (updateSubOnly) {
      await db.prepare(
        `INSERT INTO token_access_summary (token_hash, visit_count, first_seen, last_seen, last_kv_write_ms, last_sub_at, last_sub_ua, last_sub_path, last_sub_write_ms)
         VALUES (?, 0, '', '', 0, ?, ?, ?, 0)
         ON CONFLICT(token_hash) DO UPDATE SET
           last_sub_at = excluded.last_sub_at,
           last_sub_ua = excluded.last_sub_ua,
           last_sub_path = excluded.last_sub_path`
      ).bind(tokenHash, nowIso, safeUa, pathname).run();
    }
    return;
  }

  const subFlag = recordSubMeta ? 1 : 0;
  const stmts = [
    db.prepare(
      `INSERT INTO token_access_summary (token_hash, visit_count, first_seen, last_seen, last_kv_write_ms, last_sub_at, last_sub_ua, last_sub_path, last_sub_write_ms)
       VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(token_hash) DO UPDATE SET
         visit_count = token_access_summary.visit_count + 1,
         first_seen = CASE WHEN token_access_summary.first_seen = '' THEN excluded.first_seen ELSE token_access_summary.first_seen END,
         last_seen = excluded.last_seen,
         last_kv_write_ms = excluded.last_kv_write_ms,
         last_sub_at = CASE WHEN ? = 1 THEN excluded.last_sub_at ELSE token_access_summary.last_sub_at END,
         last_sub_ua = CASE WHEN ? = 1 THEN excluded.last_sub_ua ELSE token_access_summary.last_sub_ua END,
         last_sub_path = CASE WHEN ? = 1 THEN excluded.last_sub_path ELSE token_access_summary.last_sub_path END,
         last_sub_write_ms = CASE WHEN ? = 1 THEN excluded.last_sub_write_ms ELSE token_access_summary.last_sub_write_ms END`
    ).bind(
      tokenHash, nowIso, nowIso, nowMs,
      subFlag ? nowIso : "",
      subFlag ? safeUa : "",
      subFlag ? pathname : "",
      subFlag ? nowMs : 0,
      subFlag,
      subFlag,
      subFlag,
      subFlag
    ),
    db.prepare(
      `INSERT INTO token_access_ips (token_hash, ip, country, city, ua, first_seen, last_seen, hit_count)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(token_hash, ip) DO UPDATE SET
         country = excluded.country,
         city = CASE WHEN excluded.city <> '' THEN excluded.city ELSE token_access_ips.city END,
         ua = excluded.ua,
         last_seen = excluded.last_seen,
         hit_count = token_access_ips.hit_count + 1`
    ).bind(tokenHash, safeIp, country, city, safeUa, nowIso, nowIso),
    db.prepare(
      `INSERT INTO token_access_uas (token_hash, ua, hit_count)
       VALUES (?, ?, 1)
       ON CONFLICT(token_hash, ua) DO UPDATE SET
         hit_count = token_access_uas.hit_count + 1`
    ).bind(tokenHash, safeUa)
  ];

  // 超限精确淘汰（保恰好 50 IP / 20 UA，与 kv_adapter.js 100% 对齐，避免 diff_kv_d1 出现 50 vs 46 差异）
  if (existingIpCount >= 50 && isNewIp) {
    const evictCnt = Math.max(1, existingIpCount - 49);
    stmts.push(
      db.prepare(
        `DELETE FROM token_access_ips WHERE token_hash = ? AND ip IN (
           SELECT ip FROM token_access_ips WHERE token_hash = ? AND ip <> ?
           ORDER BY hit_count ASC, last_seen ASC LIMIT ?
         )`
      ).bind(tokenHash, tokenHash, safeIp, evictCnt)
    );
  }
  if (existingUaCount >= 20) {
    stmts.push(
      db.prepare(
        `DELETE FROM token_access_uas WHERE token_hash = ? AND ua IN (
           SELECT ua FROM token_access_uas WHERE token_hash = ? AND ua <> ?
           ORDER BY hit_count DESC LIMIT -1 OFFSET 19
         )`
      ).bind(tokenHash, tokenHash, safeUa)
    );
  }

  await db.batch(stmts);
}

async function d1LoadTokenAuditMaps(db, hashSecret, tokens = []) {
  if (!db || !hashSecret || !Array.isArray(tokens) || tokens.length === 0) {
    return [tokens.map(() => null), tokens.map(() => null)];
  }
  const hashes = await Promise.all(tokens.map(tk => tokenHashForD1(hashSecret, tk)));
  const uniqueHashes = Array.from(new Set(hashes));
  const sumByHash = new Map();
  const ipsByHash = new Map();
  const uasByHash = new Map();

  // Chunk IN (...) queries (<=60 params per stmt) to stay safely under Cloudflare D1 / SQLite 100-bound-parameter limit
  const CHUNK_SIZE = 60;
  for (let i = 0; i < uniqueHashes.length; i += CHUNK_SIZE) {
    const chunk = uniqueHashes.slice(i, i + CHUNK_SIZE);
    const placeholders = chunk.map(() => "?").join(", ");
    const [sumRes, ipRes, uaRes] = await db.batch([
      db.prepare(`SELECT * FROM token_access_summary WHERE token_hash IN (${placeholders})`).bind(...chunk),
      db.prepare(`SELECT * FROM token_access_ips WHERE token_hash IN (${placeholders})`).bind(...chunk),
      db.prepare(`SELECT * FROM token_access_uas WHERE token_hash IN (${placeholders})`).bind(...chunk)
    ]);
    for (const r of (sumRes?.results || [])) sumByHash.set(r.token_hash, r);
    for (const r of (ipRes?.results || [])) {
      if (!ipsByHash.has(r.token_hash)) ipsByHash.set(r.token_hash, {});
      ipsByHash.get(r.token_hash)[r.ip] = {
        country: r.country || "XX",
        city: r.city || "",
        ua: r.ua || "",
        first_seen: r.first_seen || "",
        last_seen: r.last_seen || "",
        count: Number(r.hit_count || 0)
      };
    }
    for (const r of (uaRes?.results || [])) {
      if (!uasByHash.has(r.token_hash)) uasByHash.set(r.token_hash, {});
      uasByHash.get(r.token_hash)[r.ua] = Number(r.hit_count || 0);
    }
  }

  const tokenStatsList = [];
  const subMetaList = [];
  for (const h of hashes) {
    const s = sumByHash.get(h);
    const ips = ipsByHash.get(h) || {};
    const uas = uasByHash.get(h) || {};
    if (s && (Number(s.visit_count || 0) > 0 || Object.keys(ips).length > 0)) {
      tokenStatsList.push({
        count: Number(s.visit_count || 0),
        first_seen: s.first_seen || "",
        last_seen: s.last_seen || "",
        last_kv_write: Number(s.last_kv_write_ms || 0),
        last_sub_at: s.last_sub_at || "",
        last_sub_ua: s.last_sub_ua || "",
        last_sub_path: s.last_sub_path || "",
        last_sub_kv_write: Number(s.last_sub_write_ms || 0),
        ips,
        uas
      });
    } else {
      tokenStatsList.push(null);
    }
    if (s && s.last_sub_at) {
      subMetaList.push({
        last_sub_at: s.last_sub_at,
        last_sub_ua: s.last_sub_ua || "",
        last_sub_path: s.last_sub_path || "",
        last_sub_kv_write: Number(s.last_sub_write_ms || 0)
      });
    } else {
      subMetaList.push(null);
    }
  }
  return [tokenStatsList, subMetaList];
}

async function d1ResetTraffic(db, { targetUid, monthKey, relayPoolsMeta }) {
  if (!db) return [];
  const cleared = [];
  const bounds = getMonthDateBounds(monthKey);
  if (!bounds) return cleared;
  const { dayStart, dayEndExclusive, slotStart, slotEndExclusive } = bounds;

  if (targetUid === "__ALL__") {
    const stmts = [
      db.prepare("DELETE FROM traffic_monthly_usage WHERE month_key = ?").bind(monthKey),
      db.prepare("DELETE FROM traffic_daily_usage WHERE day_key >= ? AND day_key < ?").bind(dayStart, dayEndExclusive),
      db.prepare("DELETE FROM traffic_slot_usage WHERE slot_key >= ? AND slot_key < ?").bind(slotStart, slotEndExclusive),
      db.prepare("UPDATE node_nic_snapshots SET singbox_total_bytes = 0 WHERE month_key = ?").bind(monthKey)
    ];
    // Also clear prev-month tail of active cross-month billing-cycle relay pools (reset_day > 1)
    if (monthKey === getCurrentMonthKey() && relayPoolsMeta && typeof relayPoolsMeta === "object") {
      for (const pcfg of Object.values(relayPoolsMeta)) {
        const entryShort = String(pcfg?.entry_short_id || "");
        const exitKeys = Object.keys(pcfg?.exits || {});
        const resetDay = Math.max(1, Math.min(31, Math.floor(Number(pcfg?.reset_day || 1))));
        if (!entryShort || exitKeys.length === 0 || resetDay <= 1) continue;
        const cycleStart = getBillingCycleStartDateKey(resetDay);
        if (cycleStart < dayStart) {
          const cycleSlotStart = `${cycleStart}T00:00`;
          for (const ek of exitKeys) {
            stmts.push(
              db.prepare(
                "DELETE FROM traffic_daily_usage WHERE node_id = ? AND day_key >= ? AND day_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) = ?"
              ).bind(entryShort, cycleStart, dayStart, ek),
              db.prepare(
                "DELETE FROM traffic_slot_usage WHERE node_id = ? AND slot_key >= ? AND slot_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) = ?"
              ).bind(entryShort, cycleSlotStart, slotStart, ek)
            );
          }
        }
      }
    }
    await db.batch(stmts);
    cleared.push(`d1:all:${monthKey}`);
    return cleared;
  }
  if (targetUid.startsWith("__POOL_") && targetUid.endsWith("__")) {
    const pidTarget = targetUid.slice(7, -2);
    const pcfg = (relayPoolsMeta || {})[pidTarget];
    if (!pcfg) return cleared;
    const entryShort = String(pcfg.entry_short_id || "");
    const exitKeys = Object.keys(pcfg.exits || {});
    const resetDay = Math.max(1, Math.min(31, Math.floor(Number(pcfg.reset_day || 1))));
    const cycleStart = (resetDay > 1 && monthKey === getCurrentMonthKey())
      ? getBillingCycleStartDateKey(resetDay)
      : dayStart;
    const effDayStart = cycleStart;
    const effSlotStart = `${effDayStart}T00:00`;
    const stmts = [];
    for (const ek of exitKeys) {
      if (resetDay <= 1 || cycleStart <= dayStart) {
        stmts.push(
          db.prepare(
            "DELETE FROM traffic_monthly_usage WHERE node_id = ? AND month_key = ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) = ?"
          ).bind(entryShort, monthKey, ek)
        );
      }
      stmts.push(
        db.prepare(
          "DELETE FROM traffic_daily_usage WHERE node_id = ? AND day_key >= ? AND day_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) = ?"
        ).bind(entryShort, effDayStart, dayEndExclusive, ek),
        db.prepare(
          "DELETE FROM traffic_slot_usage WHERE node_id = ? AND slot_key >= ? AND slot_key < ? AND instr(uid_key, '.') > 0 AND substr(uid_key, instr(uid_key, '.') + 1) = ?"
        ).bind(entryShort, effSlotStart, slotEndExclusive, ek)
      );
    }
    if (stmts.length > 0) {
      await db.batch(stmts);
      cleared.push(`${entryShort}:pool:${pidTarget}`);
    }
    return cleared;
  }
  if (targetUid) {
    const dotPrefix = `${targetUid}.`;
    await db.batch([
      db.prepare(
        "DELETE FROM traffic_monthly_usage WHERE month_key = ? AND (uid_key = ? OR substr(uid_key, 1, length(?)) = ?)"
      ).bind(monthKey, targetUid, dotPrefix, dotPrefix),
      db.prepare(
        "DELETE FROM traffic_daily_usage WHERE day_key >= ? AND day_key < ? AND (uid_key = ? OR substr(uid_key, 1, length(?)) = ?)"
      ).bind(dayStart, dayEndExclusive, targetUid, dotPrefix, dotPrefix),
      db.prepare(
        "DELETE FROM traffic_slot_usage WHERE slot_key >= ? AND slot_key < ? AND (uid_key = ? OR substr(uid_key, 1, length(?)) = ?)"
      ).bind(slotStart, slotEndExclusive, targetUid, dotPrefix, dotPrefix)
    ]);
    cleared.push(`d1:${targetUid}`);
  }
  return cleared;
}

async function d1ResetTokenAccess(db, adminKey, { target, targetHash, whitelistMap, tokenHashSecret }) {
  const hashSecret = tokenHashSecret || adminKey;
  if (!db || !hashSecret) return { ok: true, cleared: [] };
  const cleared = [];
  if (target === "__ALL__") {
    const activeHashes = new Set(await Promise.all(Object.keys(whitelistMap || {}).map(tk => tokenHashForD1(hashSecret, tk))));
    const existingRows = (await db.prepare("SELECT token_hash FROM token_access_summary").all())?.results || [];
    const stmts = [
      db.prepare("DELETE FROM token_access_ips"),
      db.prepare("DELETE FROM token_access_uas"),
      db.prepare("UPDATE token_access_summary SET visit_count = 0, first_seen = '', last_seen = '', last_kv_write_ms = 0, last_sub_write_ms = 0")
    ];
    for (const r of existingRows) {
      if (!activeHashes.has(r.token_hash)) {
        stmts.push(db.prepare("DELETE FROM token_access_summary WHERE token_hash = ?").bind(r.token_hash));
      }
    }
    await db.batch(stmts);
    for (const tk of Object.keys(whitelistMap || {})) cleared.push(maskToken(tk));
    return { ok: true, cleared };
  }

  let matchedTk = null;
  if (targetHash && adminKey) {
    for (const tk of Object.keys(whitelistMap || {})) {
      const expectedHash = await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + tk);
      if (timingSafeEqualStr(targetHash, expectedHash)) {
        matchedTk = tk;
        break;
      }
    }
  } else if (Object.prototype.hasOwnProperty.call(whitelistMap || {}, target)) {
    matchedTk = target;
  }
  if (!matchedTk) return { ok: false, error: "Unknown token", cleared: [] };

  const d1Hash = await tokenHashForD1(hashSecret, matchedTk);
  await db.batch([
    db.prepare("DELETE FROM token_access_ips WHERE token_hash = ?").bind(d1Hash),
    db.prepare("DELETE FROM token_access_uas WHERE token_hash = ?").bind(d1Hash),
    db.prepare("UPDATE token_access_summary SET visit_count = 0, first_seen = '', last_seen = '', last_kv_write_ms = 0, last_sub_write_ms = 0 WHERE token_hash = ?").bind(d1Hash)
  ]);
  cleared.push(maskToken(matchedTk));
  return { ok: true, cleared };
}

async function d1EnsurePortalDocsTable(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS portal_kv_docs (doc_key TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL)"
  ).run();
}

async function d1LoadPortalDocWithMeta(db, docKey) {
  if (!db || !docKey) return { exists: false, value: null, updatedAt: "" };
  try {
    const row = await db.prepare("SELECT payload_json, updated_at FROM portal_kv_docs WHERE doc_key = ?").bind(docKey).first();
    if (!row || typeof row.payload_json !== "string") {
      return { exists: false, value: null, updatedAt: "" };
    }
    return {
      exists: true,
      value: JSON.parse(row.payload_json),
      updatedAt: String(row.updated_at || "")
    };
  } catch (err) {
    if (/no such table/i.test(String(err?.message || err))) {
      await d1EnsurePortalDocsTable(db);
      return { exists: false, value: null, updatedAt: "" };
    }
    throw err;
  }
}

const D1_PORTAL_DOC_CACHE_TTL_MS = 5_000;
const _d1PortalDocCache = new WeakMap();

function invalidateD1PortalDocCache(db, docKey = null) {
  if (!db || typeof db !== "object") return;
  if (!docKey) {
    _d1PortalDocCache.delete(db);
    return;
  }
  const bucket = _d1PortalDocCache.get(db);
  if (bucket) bucket.delete(docKey);
}

function getCachedD1PortalDoc(db, docKey, nowMs = Date.now()) {
  if (!db || typeof db !== "object" || !docKey) return null;
  const bucket = _d1PortalDocCache.get(db);
  if (!bucket) return null;
  const entry = bucket.get(docKey);
  if (!entry || nowMs >= entry.expiresAt) {
    if (entry) bucket.delete(docKey);
    return null;
  }
  return entry;
}

function setCachedD1PortalDoc(db, docKey, exists, value, updatedAt, nowMs = Date.now()) {
  if (!db || typeof db !== "object" || !docKey) return;
  let bucket = _d1PortalDocCache.get(db);
  if (!bucket) {
    bucket = new Map();
    _d1PortalDocCache.set(db, bucket);
  }
  bucket.set(docKey, {
    exists: Boolean(exists),
    value: value ?? null,
    updatedAt: String(updatedAt || ""),
    expiresAt: nowMs + D1_PORTAL_DOC_CACHE_TTL_MS
  });
}

async function d1LoadPortalDocsBatch(db, docKeys = [], { useCache = true, nowMs = Date.now() } = {}) {
  const out = {};
  if (!db || !Array.isArray(docKeys) || docKeys.length === 0) return out;
  const uniqueKeys = Array.from(new Set(docKeys.filter(k => typeof k === "string" && k.length > 0)));
  if (uniqueKeys.length === 0) return out;

  const missingKeys = [];
  for (const k of uniqueKeys) {
    if (useCache) {
      const hit = getCachedD1PortalDoc(db, k, nowMs);
      if (hit) {
        out[k] = { exists: hit.exists, value: hit.value, updatedAt: hit.updatedAt, fromD1: true };
        continue;
      }
    }
    missingKeys.push(k);
  }
  if (missingKeys.length === 0) return out;

  const placeholders = missingKeys.map(() => "?").join(", ");
  let rows = [];
  try {
    const res = await db.prepare(
      `SELECT doc_key, payload_json, updated_at FROM portal_kv_docs WHERE doc_key IN (${placeholders})`
    ).bind(...missingKeys).all();
    rows = res?.results || [];
  } catch (err) {
    if (/no such table/i.test(String(err?.message || err))) {
      await d1EnsurePortalDocsTable(db);
      for (const k of missingKeys) {
        if (useCache) setCachedD1PortalDoc(db, k, false, null, "", nowMs);
        out[k] = { exists: false, value: null, updatedAt: "", fromD1: true };
      }
      return out;
    }
    throw err;
  }

  const found = new Map();
  for (const row of rows) {
    const k = String(row?.doc_key || "");
    if (!k || typeof row?.payload_json !== "string") continue;
    try {
      const val = JSON.parse(row.payload_json);
      const upd = String(row.updated_at || "");
      found.set(k, { value: val, updatedAt: upd });
    } catch (e) {
      // Malformed JSON entry treated as missing without poisoning sibling documents
    }
  }
  for (const k of missingKeys) {
    if (found.has(k)) {
      const { value, updatedAt } = found.get(k);
      if (useCache) setCachedD1PortalDoc(db, k, true, value, updatedAt, nowMs);
      out[k] = { exists: true, value, updatedAt, fromD1: true };
    } else {
      if (useCache) setCachedD1PortalDoc(db, k, false, null, "", nowMs);
      out[k] = { exists: false, value: null, updatedAt: "", fromD1: true };
    }
  }
  return out;
}

async function d1LoadPortalDoc(db, docKey) {
  const res = await d1LoadPortalDocWithMeta(db, docKey);
  return res.value;
}

async function d1SavePortalDoc(db, docKey, obj, nowIso = new Date().toISOString(), expectedPrevUpdatedAt = undefined) {
  if (!db || !docKey) return;
  let effNowIso = nowIso;
  if (typeof expectedPrevUpdatedAt === "string" && expectedPrevUpdatedAt && effNowIso === expectedPrevUpdatedAt) {
    const baseMs = Date.parse(effNowIso);
    effNowIso = new Date((Number.isFinite(baseMs) ? baseMs : Date.now()) + 1).toISOString();
  }
  const payloadStr = JSON.stringify(obj);
  const runWrite = async () => {
    if (expectedPrevUpdatedAt === undefined) {
      await db.prepare(
        `INSERT INTO portal_kv_docs (doc_key, payload_json, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(doc_key) DO UPDATE SET
           payload_json = excluded.payload_json,
           updated_at = excluded.updated_at`
      ).bind(docKey, payloadStr, effNowIso).run();
      return;
    }
    if (expectedPrevUpdatedAt === "") {
      const res = await db.prepare(
        `INSERT OR IGNORE INTO portal_kv_docs (doc_key, payload_json, updated_at)
         VALUES (?, ?, ?)`
      ).bind(docKey, payloadStr, effNowIso).run();
      if (Number(res?.meta?.changes || 0) === 0) {
        const err = new Error("DOC_CONFLICT");
        err.code = "DOC_CONFLICT";
        throw err;
      }
      return;
    }
    const res = await db.prepare(
      `UPDATE portal_kv_docs SET payload_json = ?, updated_at = ?
       WHERE doc_key = ? AND updated_at = ?`
    ).bind(payloadStr, effNowIso, docKey, expectedPrevUpdatedAt).run();
    if (Number(res?.meta?.changes || 0) === 0) {
      const err = new Error("DOC_CONFLICT");
      err.code = "DOC_CONFLICT";
      throw err;
    }
  };
  try {
    await runWrite();
    invalidateD1PortalDocCache(db, docKey);
  } catch (err) {
    if (/no such table/i.test(String(err?.message || err))) {
      await d1EnsurePortalDocsTable(db);
      await runWrite();
      invalidateD1PortalDocCache(db, docKey);
      return;
    }
    throw err;
  }
}

export {
  TOKEN_AUDIT_HASH_PREFIX,
  NIC_DELTA_REF_DOC_KEY,
  updateNicDeltaRefEntry,
  computeRecentLossRatio,
  tokenHashForD1,
  d1RecordHeartbeat,
  d1RecordTrafficBatch,
  d1GetNodeTrafficRecord,
  d1ListNodeTrafficRecords,
  d1LoadNicSnapshot,
  d1MergeExternalNicSnapshotFromReport,
  d1RecordAccess,
  d1LoadTokenAuditMaps,
  d1ResetTraffic,
  d1ResetTokenAccess,
  d1LoadPortalDocWithMeta,
  d1LoadPortalDocsBatch,
  d1LoadPortalDoc,
  d1SavePortalDoc,
  invalidateD1PortalDocCache
};
