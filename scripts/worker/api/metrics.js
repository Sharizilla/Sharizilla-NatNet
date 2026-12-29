import {
  SECURITY_HEADERS,
  hmacSha256Hex,
  deriveNodeReportSecret,
  timingSafeEqualStr,
  readTextBodyLimited
} from "../security.js";
import {
  getCurrentMonthKey,
  getCurrentDateKey,
  getBeijingHalfHourKey,
  getMetricsEffectiveMs,
  normalizeTrafficSlotKey,
  getBillingCycleStartDateKey
} from "../time_utils.js";
import { formatQuotaInfoTag } from "../subs/grouping.js";
import {
  hasAnyStorage,
  getNodeTrafficRecord,
  recordHeartbeat,
  recordTrafficBatch,
  mergeExternalNicSnapshotFromReport
} from "../storage/index.js";

async function handleMetricsReport(request, env, runtimeCfg, ctx = null) {
  const notFound = () => new Response("404 Not Found", {
    status: 404,
    headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
  });
  const { reportSecret, vmsMeta } = runtimeCfg;
  if (request.method !== "POST" || !reportSecret || !hasAnyStorage(env)) {
    return notFound();
  }
  const nodeId = String(request.headers.get("X-Node-Id") || "").trim();
  const tsStr = String(request.headers.get("X-Timestamp") || "").trim();
  const sigHex = String(request.headers.get("X-Signature") || "").trim().toLowerCase();
  if (!/^[A-Za-z0-9_-]{4,40}$/.test(nodeId) || !/^\d{9,12}$/.test(tsStr) || !/^[0-9a-f]{64}$/.test(sigHex)) {
    return notFound();
  }
  if (!vmsMeta || typeof vmsMeta !== "object" || !Object.prototype.hasOwnProperty.call(vmsMeta, nodeId)) {
    return notFound();
  }
  const tsSec = Number(tsStr);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsSec) || Math.abs(nowSec - tsSec) > 300) {
    return notFound();
  }

  const bodyRes = await readTextBodyLimited(request, 32768);
  if (!bodyRes.ok || !bodyRes.text) {
    return notFound();
  }
  const rawBody = bodyRes.text;

  // Dual-verify HMAC: prefer per-node derived report key (zero lateral spoofing), falling back to legacy master REPORT_SECRET
  const nodeDerivedSecret = await deriveNodeReportSecret(reportSecret, nodeId);
  const expectedDerivedSig = await hmacSha256Hex(nodeDerivedSecret, `${nodeId}.${tsStr}.${rawBody}`);
  let sigOk = timingSafeEqualStr(sigHex, expectedDerivedSig);
  if (!sigOk) {
    const expectedLegacySig = await hmacSha256Hex(reportSecret, `${nodeId}.${tsStr}.${rawBody}`);
    sigOk = timingSafeEqualStr(sigHex, expectedLegacySig);
  }
  if (!sigOk) {
    return notFound();
  }

  let payload = null;
  try {
    payload = JSON.parse(rawBody);
  } catch (e) {
    return new Response(JSON.stringify({ ok: false, error: "Invalid JSON" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
    });
  }
  if (String(payload?.node_id || "") !== nodeId) {
    return new Response(JSON.stringify({ ok: false, error: "node_id mismatch" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
    });
  }
  const rawRid = typeof payload?.report_id === "string" ? payload.report_id.trim() : "";
  if (rawRid && !/^[A-Za-z0-9_-]{8,80}$/.test(rawRid)) {
    return new Response(JSON.stringify({ ok: false, error: "Invalid report_id format" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }
  const reportId = rawRid;

  const usersObj = payload?.users;
  if (!usersObj || typeof usersObj !== "object" || Array.isArray(usersObj)) {
    return new Response(JSON.stringify({ ok: false, error: "Missing users map" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
    });
  }
  const userEntries = Object.entries(usersObj);
  if (userEntries.length > 128) {
    return new Response(JSON.stringify({ ok: false, error: "Too many users in metrics batch" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  const BLOCKED_UID_KEYS = new Set(["__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty"]);
  const sanitized = Object.create(null);
  let totalDelta = 0;
  for (const [uid, rec] of userEntries) {
    if (!/^[A-Za-z0-9_.-]{1,32}$/.test(uid) || BLOCKED_UID_KEYS.has(uid)) continue;
    const up = Math.floor(Number(rec?.up || 0));
    const down = Math.floor(Number(rec?.down || 0));
    if (!Number.isFinite(up) || !Number.isFinite(down) || up < 0 || down < 0 || up > 1e15 || down > 1e15) {
      continue;
    }
    if (up > 0 || down > 0) {
      sanitized[uid] = { up, down };
      totalDelta += up + down;
    }
  }

  const isHeartbeat = payload?.heartbeat === true;
  if ((totalDelta > 0 || isHeartbeat) && !reportId) {
    return new Response(JSON.stringify({ ok: false, error: "Missing or invalid report_id" }), {
      status: 400,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }
  const rawBadWal = payload?.bad_wal !== undefined ? payload.bad_wal : payload?.nic?.bad_wal;
  const hasBadWalField = rawBadWal !== undefined && rawBadWal !== null && Number.isFinite(Number(rawBadWal));
  const parsedBadWal = hasBadWalField ? Math.max(0, Math.floor(Number(rawBadWal))) : null;
  const nowMs = Date.now();
  const rawCollectedAt = Number(payload?.collected_at);
  const maxReplayBackSec = 7 * 86400;
  const hasValidCollectedAt = Number.isFinite(rawCollectedAt)
    && rawCollectedAt >= (nowSec - maxReplayBackSec)
    && rawCollectedAt <= (nowSec + 300);
  const bucketRefMs = hasValidCollectedAt ? (Math.floor(rawCollectedAt) * 1000) : nowMs;
  const effMs = getMetricsEffectiveMs(bucketRefMs);
  const monthKey = getCurrentMonthKey(effMs);
  const dayKey = getCurrentDateKey(effMs);
  const slotKey = getBeijingHalfHourKey(effMs);
  const minKeepSlotKey = getBeijingHalfHourKey(nowMs - 24 * 3600 * 1000);
  const shouldWriteHourly = slotKey >= minKeepSlotKey;
  const nowIso = new Date(nowMs).toISOString();
  if (totalDelta === 0 && !isHeartbeat) {
    return new Response(JSON.stringify({ ok: true, skipped: true, month: monthKey, day: dayKey, slot: slotKey, hour: slotKey, node_id: nodeId }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  const hasNicPayload = Boolean(payload?.nic && typeof payload.nic === "object");
  const effNicPayload = hasNicPayload
    ? ((payload.nic.bad_wal === undefined && hasBadWalField) ? { ...payload.nic, bad_wal: parsedBadWal } : payload.nic)
    : null;
  const isRealtimeNicSample = !hasValidCollectedAt || Math.abs(nowMs - bucketRefMs) <= 10 * 60 * 1000;
  const sbAlive = payload?.sb_alive !== false;

  if (totalDelta === 0 && isHeartbeat) {
    let hbRes = null;
    try {
      hbRes = await recordHeartbeat(env, {
        nodeId,
        reportId,
        hasBadWalField,
        parsedBadWal,
        monthKey,
        nowIso,
        nowSec,
        needMonthTotal: hasNicPayload
      }, ctx);
    } catch (e) {
      console.error("Metrics recordHeartbeat storage error:", nodeId, e);
      return new Response(JSON.stringify({ ok: false, error: "Storage write conflict, please retry" }), {
        status: 503,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Retry-After": "3", "Cache-Control": "no-store" }
      });
    }
    if (hbRes?.duplicate) {
      return new Response(JSON.stringify({
        ok: true,
        duplicate: true,
        heartbeat: true,
        month: monthKey,
        day: dayKey,
        slot: slotKey,
        hour: slotKey,
        node_id: nodeId
      }), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
      });
    }
    if (hasNicPayload) {
      await mergeExternalNicSnapshotFromReport(env, nodeId, effNicPayload, hbRes?.monthTotal || 0, monthKey, nowIso, nowMs, isRealtimeNicSample, ctx);
    }
    return new Response(JSON.stringify({
      ok: true,
      heartbeat: true,
      month: monthKey,
      day: dayKey,
      slot: slotKey,
      node_id: nodeId
    }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  let batchRes = null;
  try {
    batchRes = await recordTrafficBatch(env, {
      nodeId,
      reportId,
      collectedAtSec: Math.floor(bucketRefMs / 1000),
      nowIso,
      nowMs,
      monthKey,
      dayKey,
      slotKey,
      minKeepSlotKey,
      shouldWriteHourly,
      sanitized,
      totalDelta,
      hasBadWalField,
      parsedBadWal,
      needMonthTotal: hasNicPayload,
      sbAlive
    }, ctx);
  } catch (e) {
    console.error("Metrics recordTrafficBatch storage error:", nodeId, e);
    return new Response(JSON.stringify({ ok: false, error: "Storage write conflict, please retry" }), {
      status: 503,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Retry-After": "3", "Cache-Control": "no-store" }
    });
  }
  if (batchRes?.duplicate) {
    return new Response(JSON.stringify({
      ok: true,
      duplicate: true,
      month: monthKey,
      day: dayKey,
      slot: slotKey,
      hour: slotKey,
      node_id: nodeId
    }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }
  if (hasNicPayload) {
    await mergeExternalNicSnapshotFromReport(env, nodeId, effNicPayload, batchRes?.monthTotal || 0, monthKey, nowIso, nowMs, isRealtimeNicSample, ctx);
  }
  return new Response(JSON.stringify({
    ok: true,
    month: monthKey,
    day: dayKey,
    slot: slotKey,
    hour: slotKey,
    collected_at: Math.floor(bucketRefMs / 1000),
    node_id: nodeId,
    accepted_users: Object.keys(sanitized).length
  }), {
    status: 200,
    headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function buildRelayPoolLookup(relayPoolsMeta = {}) {
  const byEntryExit = new Map();
  for (const [pid, pcfg] of Object.entries(relayPoolsMeta || {})) {
    const entryShort = String(pcfg?.entry_short_id || "");
    const exits = pcfg?.exits || {};
    for (const [ek, exMeta] of Object.entries(exits)) {
      if (entryShort && ek) {
        byEntryExit.set(`${entryShort}:${ek}`, {
          poolId: pid,
          exitKey: ek,
          exitTitle: exMeta?.title || ek
        });
      }
    }
  }
  return byEntryExit;
}


async function computeRelayPoolStats(env, runtimeCfg, preloadedRecords = null, targetMonthKey = "") {
  const relayPoolsMeta = runtimeCfg?.relayPoolsMeta || {};
  const poolIds = Object.keys(relayPoolsMeta);
  if (poolIds.length === 0) return {};
  const nowMs = Date.now();
  const currentMonthKey = getCurrentMonthKey(nowMs);
  const todayKey = getCurrentDateKey(nowMs);
  const monthKey = targetMonthKey || currentMonthKey;
  const statsMap = {};

  for (const pid of poolIds) {
    const pcfg = relayPoolsMeta[pid] || {};
    const entryShort = String(pcfg.entry_short_id || "");
    const exits = pcfg.exits || {};
    const quotaGb = Number(pcfg.quota_gb || 100);
    const resetDay = Math.max(1, Math.min(31, Math.floor(Number(pcfg.reset_day || 1))));
    const cycleStartKey = (resetDay > 1 && monthKey === currentMonthKey)
      ? getBillingCycleStartDateKey(resetDay, nowMs)
      : "";
    const offsetCycleStart = String(pcfg.offset_cycle_start || "").trim();
    const offsetMonth = String(pcfg.offset_month || "").trim();
    let matchesOffsetMonth = false;
    if (offsetCycleStart) {
      matchesOffsetMonth = Boolean(cycleStartKey && offsetCycleStart === cycleStartKey);
    } else if (!offsetMonth) {
      matchesOffsetMonth = true;
    } else if (resetDay > 1 && cycleStartKey) {
      matchesOffsetMonth = offsetMonth === cycleStartKey.slice(0, 7);
    } else {
      matchesOffsetMonth = offsetMonth === monthKey;
    }
    const offsetBytes = matchesOffsetMonth ? Number(pcfg.offset_bytes || 0) : 0;

    let rec = preloadedRecords ? preloadedRecords[entryShort] : null;
    if (!rec && env && entryShort) {
      try {
        rec = await getNodeTrafficRecord(env, entryShort, nowMs, monthKey);
      } catch (e) {}
    }

    let up = 0;
    let down = 0;
    const byExit = {};
    const accumulateBucket = (bucket) => {
      if (!bucket || typeof bucket !== "object") return;
      for (const [uidKey, uval] of Object.entries(bucket)) {
        const dotIdx = uidKey.indexOf(".");
        if (dotIdx <= 0) continue;
        const ek = uidKey.slice(dotIdx + 1);
        if (!Object.prototype.hasOwnProperty.call(exits, ek)) continue;
        const uUp = Number(uval?.up || 0);
        const uDn = Number(uval?.down || 0);
        up += uUp;
        down += uDn;
        const exTitle = exits[ek]?.title || ek;
        if (!byExit[exTitle]) byExit[exTitle] = { up: 0, down: 0 };
        byExit[exTitle].up += uUp;
        byExit[exTitle].down += uDn;
      }
    };

    const dailyMap = (rec?.daily && typeof rec.daily === "object" && !Array.isArray(rec.daily)) ? rec.daily : null;
    const useBillingCycleDaily = Boolean(resetDay > 1 && monthKey === currentMonthKey && dailyMap);
    if (useBillingCycleDaily) {
      for (const [dk, dayBucket] of Object.entries(dailyMap)) {
        if (/^\d{4}-\d{2}-\d{2}$/.test(dk) && dk >= cycleStartKey && dk <= todayKey) {
          accumulateBucket(dayBucket);
        }
      }
    } else {
      accumulateBucket(rec?.months?.[monthKey]);
    }

    const usedBytes = up + down + offsetBytes;
    const quotaBytes = quotaGb * 1024 * 1024 * 1024;
    const remainBytes = Math.max(0, quotaBytes - usedBytes);
    const pct = quotaBytes > 0 ? Math.min(999, (usedBytes / quotaBytes) * 100) : 0;
    const stat = {
      poolId: pid,
      label: pcfg.label || "落地IP",
      group: pcfg.group || "🌐 落地IP",
      entryShort,
      quotaGb,
      resetDay,
      quotaBytes,
      usedBytes,
      remainBytes,
      up,
      down,
      pct,
      updatedAt: rec?.updated_at || "",
      byExit
    };
    stat.infoTag = formatQuotaInfoTag(stat);
    statsMap[pid] = stat;
  }
  return statsMap;
}


export {
  handleMetricsReport,
  buildRelayPoolLookup,
  computeRelayPoolStats
};
