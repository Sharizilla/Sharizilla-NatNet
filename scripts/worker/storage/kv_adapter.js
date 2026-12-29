import { hmacSha256Hex, maskToken, timingSafeEqualStr } from "../security.js";
import { getCurrentMonthKey, getMonthDateBounds, normalizeTrafficSlotKey, getBillingCycleStartDateKey } from "../time_utils.js";

const NODE_NIC_SNAPSHOT_KV_KEY = "node:nic_snapshot";
const NODE_NIC_PER_NODE_KV_PREFIX = "nic:node:";
const MAX_RECENT_RIDS = 384;
const MAX_RECENT_HB_RIDS = 32;

async function kvLoadNicSnapshot(portalKv, nodeIds = [], targetMonth = "") {
  if (!portalKv) return null;
  const effMonth = targetMonth || getCurrentMonthKey();
  const uniqueIds = Array.from(new Set((Array.isArray(nodeIds) ? nodeIds : []).filter(Boolean)));
  const [legacyData, ...perNodeList] = await Promise.all([
    portalKv.get(NODE_NIC_SNAPSHOT_KV_KEY, "json").catch(() => null),
    ...uniqueIds.map(nid => portalKv.get(`${NODE_NIC_PER_NODE_KV_PREFIX}${nid}`, "json").catch(() => null))
  ]);

  const mergedNodes = {};
  const mergedBaselines = {};
  let latestUpdatedAt = "";
  let resolvedMonth = effMonth;

  if (legacyData && typeof legacyData === "object") {
    const legMonth = String(legacyData.month || "");
    if (!legMonth || legMonth === effMonth) {
      if (legacyData.nodes && typeof legacyData.nodes === "object") {
        for (const [nid, snap] of Object.entries(legacyData.nodes)) {
          if (snap && typeof snap === "object") mergedNodes[nid] = { ...snap };
        }
      }
      if (legacyData.updated_at) latestUpdatedAt = String(legacyData.updated_at);
      if (legMonth) resolvedMonth = legMonth;
    }
    if (legacyData.external_month_baselines && typeof legacyData.external_month_baselines === "object") {
      for (const [nid, bl] of Object.entries(legacyData.external_month_baselines)) {
        if (bl && typeof bl === "object") mergedBaselines[nid] = { ...bl };
      }
    }
  }

  for (let i = 0; i < uniqueIds.length; i++) {
    const nid = uniqueIds[i];
    const rec = perNodeList[i];
    if (!rec || typeof rec !== "object") continue;
    if (rec.baseline && typeof rec.baseline === "object") {
      mergedBaselines[nid] = { ...rec.baseline };
    }
    if (String(rec.month || "") !== effMonth) continue;
    const snap = rec.snapshot;
    if (snap && typeof snap === "object") {
      const existing = mergedNodes[nid];
      const newCapMs = Date.parse(snap.captured_at || rec.updated_at || "") || 0;
      const oldCapMs = Date.parse(existing?.captured_at || "") || 0;
      if (!existing || newCapMs >= oldCapMs) {
        mergedNodes[nid] = { ...snap };
      }
      const upd = String(rec.updated_at || snap.captured_at || "");
      if (upd && (!latestUpdatedAt || upd > latestUpdatedAt)) {
        latestUpdatedAt = upd;
      }
    }
  }

  if (Object.keys(mergedNodes).length === 0 && Object.keys(mergedBaselines).length === 0) {
    return null;
  }
  return {
    updated_at: latestUpdatedAt,
    month: resolvedMonth,
    nodes: mergedNodes,
    external_month_baselines: mergedBaselines
  };
}

async function kvGetNodeTrafficRecord(portalKv, nodeId) {
  if (!portalKv || !nodeId) return null;
  try {
    return await portalKv.get(`traffic:node:${nodeId}`, "json");
  } catch (e) {
    return null;
  }
}

async function kvListNodeTrafficRecords(portalKv, vmsMeta = {}) {
  const nodeIds = new Set(Object.keys(vmsMeta || {}));
  if (portalKv) {
    try {
      let cursor = undefined;
      do {
        const listed = await portalKv.list({ prefix: "traffic:node:", cursor });
        for (const item of (listed?.keys || [])) {
          const nid = String(item?.name || "").replace(/^traffic:node:/, "");
          if (nid) nodeIds.add(nid);
        }
        cursor = listed?.list_complete ? undefined : listed?.cursor;
      } while (cursor);
    } catch (e) {}
  }
  const orderedIds = [...nodeIds].sort();
  const records = {};
  if (portalKv && orderedIds.length > 0) {
    const vals = await Promise.all(orderedIds.map(nid => kvGetNodeTrafficRecord(portalKv, nid)));
    orderedIds.forEach((nid, i) => {
      if (vals[i]) records[nid] = vals[i];
    });
  }
  return { orderedIds, records };
}

async function kvRecordHeartbeat(portalKv, {
  nodeId,
  reportId,
  hasBadWalField,
  parsedBadWal,
  monthKey,
  nowIso
}) {
  const kvKey = `traffic:node:${nodeId}`;
  let existing = null;
  try {
    existing = await portalKv.get(kvKey, "json");
  } catch (e) {}
  if (!existing || typeof existing !== "object") {
    existing = { node_id: nodeId, updated_at: "", last_heartbeat_at: nowIso, months: {}, daily: {}, hourly: {}, recent_rids: [] };
  }
  const recentRids = Array.isArray(existing.recent_rids)
    ? existing.recent_rids.filter(x => typeof x === "string" && x.length > 0).slice(-MAX_RECENT_RIDS)
    : [];
  const recentHbRids = Array.isArray(existing.recent_hb_rids)
    ? existing.recent_hb_rids.filter(x => typeof x === "string" && x.length > 0).slice(-MAX_RECENT_HB_RIDS)
    : [];
  if (reportId && (existing.last_hb_rid === reportId || recentHbRids.includes(reportId) || recentRids.includes(reportId))) {
    return { duplicate: true, monthTotal: 0 };
  }
  existing.node_id = nodeId;
  existing.last_heartbeat_at = nowIso;
  if (hasBadWalField) existing.bad_wal_count = parsedBadWal;
  if (!existing.months || typeof existing.months !== "object") existing.months = {};
  if (!existing.daily || typeof existing.daily !== "object" || Array.isArray(existing.daily)) existing.daily = {};
  if (!existing.hourly || typeof existing.hourly !== "object" || Array.isArray(existing.hourly)) existing.hourly = {};
  if (reportId) {
    existing.last_hb_rid = reportId;
    recentHbRids.push(reportId);
    existing.recent_hb_rids = recentHbRids.slice(-MAX_RECENT_HB_RIDS);
  }
  await portalKv.put(kvKey, JSON.stringify(existing));

  const curMb = existing.months?.[monthKey] || {};
  let monthTotal = 0;
  for (const uv of Object.values(curMb)) {
    monthTotal += (Number(uv?.up) || 0) + (Number(uv?.down) || 0);
  }
  return { duplicate: false, monthTotal };
}

async function kvRecordTrafficBatch(portalKv, {
  nodeId,
  reportId,
  nowIso,
  monthKey,
  dayKey,
  slotKey,
  minKeepSlotKey,
  shouldWriteHourly,
  sanitized,
  hasBadWalField,
  parsedBadWal,
  sbAlive = true
}) {
  const kvKey = `traffic:node:${nodeId}`;
  let existing = null;
  try {
    existing = await portalKv.get(kvKey, "json");
  } catch (e) {}
  if (!existing || typeof existing !== "object") {
    existing = { node_id: nodeId, updated_at: "", last_heartbeat_at: nowIso, months: {}, daily: {}, hourly: {}, recent_rids: [] };
  }
  const recentRids = Array.isArray(existing.recent_rids)
    ? existing.recent_rids.filter(x => typeof x === "string" && x.length > 0).slice(-MAX_RECENT_RIDS)
    : [];
  if (reportId && recentRids.includes(reportId)) {
    return { duplicate: true, monthTotal: 0 };
  }
  if (!existing.months || typeof existing.months !== "object") existing.months = {};
  if (!existing.months[monthKey] || typeof existing.months[monthKey] !== "object") existing.months[monthKey] = {};
  const monthBucket = existing.months[monthKey];
  if (!existing.daily || typeof existing.daily !== "object" || Array.isArray(existing.daily)) existing.daily = {};
  if (!existing.daily[dayKey] || typeof existing.daily[dayKey] !== "object") existing.daily[dayKey] = {};
  const dayBucket = existing.daily[dayKey];
  if (!existing.hourly || typeof existing.hourly !== "object" || Array.isArray(existing.hourly)) existing.hourly = {};
  let slotBucket = null;
  if (shouldWriteHourly) {
    if (!existing.hourly[slotKey] || typeof existing.hourly[slotKey] !== "object") existing.hourly[slotKey] = {};
    slotBucket = existing.hourly[slotKey];
  }
  for (const [uid, delta] of Object.entries(sanitized || {})) {
    const cur = monthBucket[uid] || { up: 0, down: 0 };
    monthBucket[uid] = { up: (Number(cur.up) || 0) + delta.up, down: (Number(cur.down) || 0) + delta.down };
    const dCur = dayBucket[uid] || { up: 0, down: 0 };
    dayBucket[uid] = { up: (Number(dCur.up) || 0) + delta.up, down: (Number(dCur.down) || 0) + delta.down };
    if (slotBucket) {
      const sCur = slotBucket[uid] || { up: 0, down: 0 };
      slotBucket[uid] = { up: (Number(sCur.up) || 0) + delta.up, down: (Number(sCur.down) || 0) + delta.down };
    }
  }
  existing.node_id = nodeId;
  existing.updated_at = nowIso;
  if (sbAlive !== false) {
    existing.last_heartbeat_at = nowIso;
  }
  if (hasBadWalField) existing.bad_wal_count = parsedBadWal;
  if (reportId) {
    recentRids.push(reportId);
    existing.recent_rids = recentRids.slice(-MAX_RECENT_RIDS);
  }
  const monthKeys = Object.keys(existing.months).sort();
  while (monthKeys.length > 6) delete existing.months[monthKeys.shift()];
  const dailyKeys = Object.keys(existing.daily).filter(k => /^\d{4}-\d{2}-\d{2}$/.test(k)).sort();
  while (dailyKeys.length > 45) delete existing.daily[dailyKeys.shift()];
  for (const dk of Object.keys(existing.daily)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dk)) delete existing.daily[dk];
  }
  for (const hk of Object.keys(existing.hourly)) {
    const norm = normalizeTrafficSlotKey(hk);
    if (!norm || norm < minKeepSlotKey) delete existing.hourly[hk];
  }
  const remainSlotKeys = Object.keys(existing.hourly).sort((a, b) => normalizeTrafficSlotKey(a).localeCompare(normalizeTrafficSlotKey(b)));
  while (remainSlotKeys.length > 48) delete existing.hourly[remainSlotKeys.shift()];

  await portalKv.put(kvKey, JSON.stringify(existing));

  let monthTotal = 0;
  for (const uv of Object.values(monthBucket)) {
    monthTotal += (Number(uv?.up) || 0) + (Number(uv?.down) || 0);
  }
  return { duplicate: false, monthTotal };
}

async function kvMergeExternalNicSnapshotFromReport(portalKv, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample = true) {
  if (!portalKv || !nicPayload || typeof nicPayload !== "object") return;
  const curNowMonth = getCurrentMonthKey(nowMs);
  const isMidnightRollover = monthKey !== curNowMonth;
  let effMonthKey = monthKey;
  let effSbTotal = sbMonthTotal;
  if (isMidnightRollover) {
    if (!isRealtimeSample) return;
    // Midnight rollover (00:00~00:04 CST): traffic delta rolled back to previous month, while real-time NIC counter establishes new-month baseline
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
  const perNodeKey = `${NODE_NIC_PER_NODE_KV_PREFIX}${nodeId}`;

  try {
    let perRec = await portalKv.get(perNodeKey, "json");
    let existingNodeSnap = null;
    let bl = null;
    if (perRec && typeof perRec === "object") {
      if (String(perRec.month || "") === effMonthKey && perRec.snapshot && typeof perRec.snapshot === "object") {
        existingNodeSnap = perRec.snapshot;
      }
      if (perRec.baseline && typeof perRec.baseline === "object") {
        bl = { ...perRec.baseline };
      }
    } else {
      const legacyRaw = await portalKv.get(NODE_NIC_SNAPSHOT_KV_KEY, "json").catch(() => null);
      if (legacyRaw && typeof legacyRaw === "object") {
        const legMonth = String(legacyRaw.month || "");
        const legNode = legacyRaw.nodes?.[nodeId];
        if (legMonth === effMonthKey && legNode && typeof legNode === "object") existingNodeSnap = legNode;
        const legBl = legacyRaw.external_month_baselines?.[nodeId];
        if (legBl && typeof legBl === "object") {
          bl = { ...legBl };
        } else if (legNode && typeof legNode === "object" && legMonth && (legNode.source === "ssh_proc_net_dev" || legNode.source === "metrics_proc_net_dev")) {
          bl = {
            month: legMonth,
            base_in: 0,
            base_out: 0,
            carry_in: 0,
            carry_out: 0,
            last_raw_in: Math.max(0, Math.floor(Number(legNode.raw_net_in_bytes ?? legNode.net_in_bytes ?? 0))),
            last_raw_out: Math.max(0, Math.floor(Number(legNode.raw_net_out_bytes ?? legNode.net_out_bytes ?? 0))),
            boot_ts: Math.max(0, Math.floor(Number(legNode.boot_ts) || 0))
          };
        }
      }
    }

    const badWal = hasBadWalInNic
      ? Math.max(0, Math.floor(Number(nicPayload.bad_wal)))
      : (existingNodeSnap ? Math.max(0, Number(existingNodeSnap.bad_wal_count || 0)) : 0);

    let baseIn = 0, baseOut = 0, carryIn = 0, carryOut = 0, effIn = rawIn, effOut = rawOut;
    let rebooted = false;
    let hadPriorBaseline = Boolean(bl);
    if (bl && String(bl.month || "") === effMonthKey) {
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

    if (perRec && existingNodeSnap && existingNodeSnap.captured_at && bl?.month === effMonthKey
      && !rebooted && badWal === Number(existingNodeSnap.bad_wal_count || 0)) {
      const capMs = Date.parse(existingNodeSnap.captured_at);
      if (Number.isFinite(capMs) && (nowMs - capMs) < 20 * 60 * 1000) return;
    }

    const prevExpiresAt = (existingNodeSnap?.expires_at || perRec?.snapshot?.expires_at)
      ? String(existingNodeSnap?.expires_at || perRec?.snapshot?.expires_at)
      : "";
    await portalKv.put(perNodeKey, JSON.stringify({
      month: effMonthKey,
      node_id: nodeId,
      updated_at: nowIso,
      snapshot: {
        net_in_bytes: effIn,
        net_out_bytes: effOut,
        net_total_bytes: effIn + effOut,
        raw_net_in_bytes: rawIn,
        raw_net_out_bytes: rawOut,
        raw_net_total_bytes: rawIn + rawOut,
        singbox_total_bytes: Math.max(0, Math.floor(Number(effSbTotal) || 0)),
        ram_used_mb: ramUsed,
        ram_total_mb: ramTotal,
        boot_ts: curBootTs,
        bad_wal_count: badWal,
        month_baselined: Boolean(hadPriorBaseline || baseIn > 0 || baseOut > 0 || carryIn > 0 || carryOut > 0),
        source: "metrics_proc_net_dev",
        ...(prevExpiresAt ? { expires_at: prevExpiresAt } : {}),
        captured_at: nowIso
      },
      baseline: {
        month: effMonthKey,
        base_in: baseIn,
        base_out: baseOut,
        carry_in: carryIn,
        carry_out: carryOut,
        last_raw_in: rawIn,
        last_raw_out: rawOut,
        boot_ts: curBootTs
      }
    }));
  } catch (e) {}
}

async function kvRecordAccess(portalKv, token, {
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
  if (!portalKv) return;
  const isSafeObjKey = (k) => typeof k === "string" && k.length > 0 && k !== "__proto__" && k !== "constructor" && k !== "prototype";
  const safeIp = isSafeObjKey(ip) ? ip : "unknown";
  const safeUa = isSafeObjKey(ua) ? ua : "unknown";
  const recordSubMeta = isClientSubFetch !== undefined ? Boolean(isClientSubFetch) : Boolean(isSubEndpoint);
  if (recordSubMeta) {
    try {
      const subMetaKey = `submeta:${token}`;
      const prevSub = await portalKv.get(subMetaKey, "json");
      const prevSubWrite = Number(prevSub?.last_sub_kv_write || 0);
      if (!prevSub || (nowMs - prevSubWrite >= 60000)) {
        await portalKv.put(subMetaKey, JSON.stringify({
          last_sub_at: nowIso,
          last_sub_ua: safeUa,
          last_sub_path: pathname,
          last_sub_kv_write: nowMs
        }));
      }
    } catch (e) {}
  }

  const key = `token:${token}`;
  let data = await portalKv.get(key, "json");
  if (!data) {
    data = { count: 0, first_seen: nowIso, last_seen: nowIso, last_kv_write: 0, ips: {}, uas: {} };
  }
  if (!data.ips || typeof data.ips !== "object" || Array.isArray(data.ips)) data.ips = {};
  const existingIpCount = Object.keys(data.ips).length;
  const isNewIp = !Object.prototype.hasOwnProperty.call(data.ips, safeIp);
  const lastWrite = data.last_kv_write || 0;
  const lastSubWrite = data.last_sub_kv_write || 0;

  const allowNewIpBypass = isNewIp && existingIpCount < 15;
  const allowSubBypass = recordSubMeta && (!data.last_sub_at || !lastSubWrite || (nowMs - lastSubWrite >= 300000));
  if (!allowNewIpBypass && !allowSubBypass && (nowMs - lastWrite < 300000)) return;

  data.count = (Number(data.count) || 0) + 1;
  data.last_seen = nowIso;
  data.last_kv_write = nowMs;
  if (recordSubMeta) {
    data.last_sub_at = nowIso;
    data.last_sub_ua = safeUa;
    data.last_sub_path = pathname;
    data.last_sub_kv_write = nowMs;
  }
  if (isNewIp) {
    data.ips[safeIp] = { country, city, ua: safeUa, first_seen: nowIso, count: 0 };
  } else {
    data.ips[safeIp].country = country;
    if (city) data.ips[safeIp].city = city;
    data.ips[safeIp].ua = safeUa;
  }
  data.ips[safeIp].count = (Number(data.ips[safeIp].count) || 0) + 1;
  data.ips[safeIp].last_seen = nowIso;

  const ipEntries = Object.entries(data.ips);
  if (ipEntries.length > 50) {
    const candidates = ipEntries
      .filter(([k]) => k !== safeIp)
      .sort((a, b) => {
        const cDiff = (Number(a[1]?.count) || 0) - (Number(b[1]?.count) || 0);
        if (cDiff !== 0) return cDiff;
        return String(a[1]?.last_seen || "").localeCompare(String(b[1]?.last_seen || ""));
      });
    while (Object.keys(data.ips).length > 50 && candidates.length > 0) {
      delete data.ips[candidates.shift()[0]];
    }
  }
  if (!data.uas || typeof data.uas !== "object" || Array.isArray(data.uas)) data.uas = {};
  const prevUaCnt = Object.prototype.hasOwnProperty.call(data.uas, safeUa) ? (Number(data.uas[safeUa]) || 0) : 0;
  data.uas[safeUa] = prevUaCnt + 1;
  const uaEntries = Object.entries(data.uas);
  if (uaEntries.length > 20) {
    const uaCandidates = uaEntries
      .filter(([k]) => k !== safeUa)
      .sort((a, b) => (Number(a[1]) || 0) - (Number(b[1]) || 0));
    while (Object.keys(data.uas).length > 20 && uaCandidates.length > 0) {
      delete data.uas[uaCandidates.shift()[0]];
    }
  }
  await portalKv.put(key, JSON.stringify(data));
}

async function kvLoadTokenAuditMaps(portalKv, tokens = []) {
  if (!portalKv || !Array.isArray(tokens) || tokens.length === 0) {
    return [tokens.map(() => null), tokens.map(() => null)];
  }
  return Promise.all([
    Promise.all(tokens.map(tk => portalKv.get(`token:${tk}`, "json").catch(() => null))),
    Promise.all(tokens.map(tk => portalKv.get(`submeta:${tk}`, "json").catch(() => null)))
  ]);
}

async function kvResetTraffic(portalKv, { targetUid, monthKey, vmsMeta, relayPoolsMeta, poolLookup }) {
  if (!portalKv) return [];
  const cleared = [];
  const { orderedIds, records } = await kvListNodeTrafficRecords(portalKv, vmsMeta);
  const monthDayPrefix = `${monthKey}-`;
  if (targetUid === "__ALL__") {
    // Sync singbox_total_bytes = 0 on same-month NIC snapshots to match D1 & audit.py
    for (const nid of orderedIds) {
      try {
        const pnKey = `${NODE_NIC_PER_NODE_KV_PREFIX}${nid}`;
        const pnRec = await portalKv.get(pnKey, "json");
        if (pnRec && typeof pnRec === "object" && String(pnRec.month || "") === monthKey && pnRec.snapshot && typeof pnRec.snapshot === "object") {
          pnRec.snapshot.singbox_total_bytes = 0;
          await portalKv.put(pnKey, JSON.stringify(pnRec));
        }
      } catch (e) {}
    }
    try {
      const legSnap = await portalKv.get(NODE_NIC_SNAPSHOT_KV_KEY, "json");
      if (legSnap && typeof legSnap === "object" && String(legSnap.month || "") === monthKey && legSnap.nodes && typeof legSnap.nodes === "object") {
        let legChanged = false;
        for (const sn of Object.values(legSnap.nodes)) {
          if (sn && typeof sn === "object" && sn.singbox_total_bytes) {
            sn.singbox_total_bytes = 0;
            legChanged = true;
          }
        }
        if (legChanged) await portalKv.put(NODE_NIC_SNAPSHOT_KV_KEY, JSON.stringify(legSnap));
      }
    } catch (e) {}
  }
  const bounds = getMonthDateBounds(monthKey);
  if (!bounds) return cleared;
  const { dayStart, dayEndExclusive } = bounds;
  const curMonthNow = getCurrentMonthKey();

  for (const nid of orderedIds) {
    const rec = records[nid];
    if (!rec || typeof rec !== "object") continue;
    const mBucket = rec?.months?.[monthKey];
    const hourlyMap = (rec?.hourly && typeof rec.hourly === "object" && !Array.isArray(rec.hourly)) ? rec.hourly : null;
    const dailyMap = (rec?.daily && typeof rec.daily === "object" && !Array.isArray(rec.daily)) ? rec.daily : null;
    const hasMonth = Boolean(mBucket && typeof mBucket === "object");
    const hasHourly = Boolean(hourlyMap && Object.keys(hourlyMap).some(hk => normalizeTrafficSlotKey(hk).startsWith(monthDayPrefix)));
    const hasDaily = Boolean(dailyMap && Object.keys(dailyMap).some(dk => dk.startsWith(monthDayPrefix)));

    if (targetUid === "__ALL__") {
      let modified = false;
      if (hasMonth) { rec.months[monthKey] = {}; modified = true; }
      if (hasHourly) {
        for (const hk of Object.keys(hourlyMap)) {
          if (normalizeTrafficSlotKey(hk).startsWith(monthDayPrefix)) { delete hourlyMap[hk]; modified = true; }
        }
      }
      if (hasDaily) {
        for (const dk of Object.keys(dailyMap)) {
          if (dk.startsWith(monthDayPrefix)) { delete dailyMap[dk]; modified = true; }
        }
      }
      // Also clear prev-month tail of active cross-month billing-cycle relay pools hosted on this node
      if (monthKey === curMonthNow && relayPoolsMeta && typeof relayPoolsMeta === "object") {
        for (const [pid, pcfg] of Object.entries(relayPoolsMeta)) {
          if (String(pcfg?.entry_short_id || "") !== nid) continue;
          const resetDay = Math.max(1, Math.min(31, Math.floor(Number(pcfg?.reset_day || 1))));
          if (resetDay <= 1) continue;
          const cycleStartDay = getBillingCycleStartDateKey(resetDay);
          if (cycleStartDay >= dayStart) continue;
          const matchCrossPoolKey = (k) => {
            const dotIdx = k.indexOf(".");
            return dotIdx > 0 && poolLookup.get(`${nid}:${k.slice(dotIdx + 1)}`)?.poolId === pid;
          };
          if (dailyMap) {
            for (const [dayK, db] of Object.entries(dailyMap)) {
              if (dayK < cycleStartDay || dayK >= dayStart || !db || typeof db !== "object") continue;
              for (const dk of Object.keys(db).filter(matchCrossPoolKey)) { delete db[dk]; modified = true; }
              if (Object.keys(db).length === 0) delete dailyMap[dayK];
            }
          }
          if (hourlyMap) {
            for (const [hk, hb] of Object.entries(hourlyMap)) {
              const normDay = normalizeTrafficSlotKey(hk).slice(0, 10);
              if (!normDay || normDay < cycleStartDay || normDay >= dayStart || !hb || typeof hb !== "object") continue;
              for (const dk of Object.keys(hb).filter(matchCrossPoolKey)) { delete hb[dk]; modified = true; }
              if (Object.keys(hb).length === 0) delete hourlyMap[hk];
            }
          }
        }
      }
      if (modified) {
        await portalKv.put(`traffic:node:${nid}`, JSON.stringify(rec));
        cleared.push(`${nid}:${monthKey}`);
      }
    } else if (targetUid.startsWith("__POOL_") && targetUid.endsWith("__")) {
      const pidTarget = targetUid.slice(7, -2);
      const pcfg = (relayPoolsMeta || {})[pidTarget];
      if (!pcfg || String(pcfg.entry_short_id || "") !== nid) continue;
      const resetDay = Math.max(1, Math.min(31, Math.floor(Number(pcfg?.reset_day || 1))));
      const cycleStartDay = (resetDay > 1 && monthKey === curMonthNow)
        ? getBillingCycleStartDateKey(resetDay)
        : dayStart;
      const isPoolDayInScope = (dk) => dk >= cycleStartDay && dk < dayEndExclusive;
      const matchPoolKey = (k) => {
        const dotIdx = k.indexOf(".");
        return dotIdx > 0 && poolLookup.get(`${nid}:${k.slice(dotIdx + 1)}`)?.poolId === pidTarget;
      };
      let modified = false;
      if (hasMonth && (resetDay <= 1 || cycleStartDay <= dayStart)) {
        for (const dk of Object.keys(mBucket).filter(matchPoolKey)) { delete mBucket[dk]; modified = true; }
      }
      if (dailyMap) {
        for (const [dayK, db] of Object.entries(dailyMap)) {
          if (!isPoolDayInScope(dayK) || !db || typeof db !== "object") continue;
          for (const dk of Object.keys(db).filter(matchPoolKey)) { delete db[dk]; modified = true; }
          if (Object.keys(db).length === 0) delete dailyMap[dayK];
        }
      }
      if (hourlyMap) {
        for (const [hk, hb] of Object.entries(hourlyMap)) {
          const normDay = normalizeTrafficSlotKey(hk).slice(0, 10);
          if (!normDay || !isPoolDayInScope(normDay) || !hb || typeof hb !== "object") continue;
          for (const dk of Object.keys(hb).filter(matchPoolKey)) { delete hb[dk]; modified = true; }
          if (Object.keys(hb).length === 0) delete hourlyMap[hk];
        }
      }
      if (modified) {
        await portalKv.put(`traffic:node:${nid}`, JSON.stringify(rec));
        cleared.push(`${nid}:pool:${pidTarget}`);
      }
    } else if (targetUid) {
      if (!hasMonth && !hasHourly && !hasDaily) continue;
      const matchUidKey = (k) => k === targetUid || k.startsWith(`${targetUid}.`);
      let modified = false;
      if (hasMonth) {
        for (const dk of Object.keys(mBucket).filter(matchUidKey)) { delete mBucket[dk]; modified = true; }
      }
      if (hasDaily) {
        for (const [dayK, db] of Object.entries(dailyMap)) {
          if (!dayK.startsWith(monthDayPrefix) || !db || typeof db !== "object") continue;
          for (const dk of Object.keys(db).filter(matchUidKey)) { delete db[dk]; modified = true; }
          if (Object.keys(db).length === 0) delete dailyMap[dayK];
        }
      }
      if (hasHourly) {
        for (const [hk, hb] of Object.entries(hourlyMap)) {
          if (!normalizeTrafficSlotKey(hk).startsWith(monthDayPrefix) || !hb || typeof hb !== "object") continue;
          for (const dk of Object.keys(hb).filter(matchUidKey)) { delete hb[dk]; modified = true; }
          if (Object.keys(hb).length === 0) delete hourlyMap[hk];
        }
      }
      if (modified) {
        await portalKv.put(`traffic:node:${nid}`, JSON.stringify(rec));
        cleared.push(`${nid}:${targetUid}`);
      }
    }
  }
  return cleared;
}

async function kvResetTokenAccess(portalKv, adminKey, { target, targetHash, whitelistMap }) {
  if (!portalKv) return { ok: true, cleared: [] };
  const cleared = [];
  if (target === "__ALL__") {
    const keySet = new Set(Object.keys(whitelistMap || {}).map(tk => `token:${tk}`));
    try {
      let cursor = undefined;
      do {
        const listed = await portalKv.list({ prefix: "token:", cursor });
        for (const item of (listed?.keys || [])) {
          if (item?.name) keySet.add(item.name);
        }
        cursor = listed?.list_complete ? undefined : listed?.cursor;
      } while (cursor);
    } catch (e) {}
    await Promise.all([...keySet].map(k => portalKv.delete(k)));
    for (const k of keySet) cleared.push(maskToken(k.replace(/^token:/, "")));
    try {
      const orphanSubKeys = [];
      let subCursor = undefined;
      do {
        const listedSub = await portalKv.list({ prefix: "submeta:", cursor: subCursor });
        for (const item of (listedSub?.keys || [])) {
          const name = String(item?.name || "");
          const tk = name.replace(/^submeta:/, "");
          if (name && tk && !Object.prototype.hasOwnProperty.call(whitelistMap || {}, tk)) {
            orphanSubKeys.push(name);
          }
        }
        subCursor = listedSub?.list_complete ? undefined : listedSub?.cursor;
      } while (subCursor);
      if (orphanSubKeys.length > 0) {
        await Promise.all(orphanSubKeys.map(k => portalKv.delete(k)));
        for (const k of orphanSubKeys) cleared.push("submeta:" + maskToken(k.replace(/^submeta:/, "")));
      }
    } catch (e) {}
    return { ok: true, cleared };
  }

  if (targetHash) {
    let matchedTk = null;
    for (const tk of Object.keys(whitelistMap || {})) {
      const expectedHash = await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + tk);
      if (timingSafeEqualStr(targetHash, expectedHash)) {
        matchedTk = tk;
        break;
      }
    }
    if (!matchedTk) return { ok: false, error: "Unknown token", cleared: [] };
    await portalKv.delete(`token:${matchedTk}`);
    cleared.push(maskToken(matchedTk));
    return { ok: true, cleared };
  }
  if (Object.prototype.hasOwnProperty.call(whitelistMap || {}, target)) {
    await portalKv.delete(`token:${target}`);
    cleared.push(maskToken(target));
    return { ok: true, cleared };
  }
  return { ok: false, error: "Unknown token", cleared: [] };
}

async function kvLoadPortalDoc(portalKv, docKey) {
  if (!portalKv || !docKey) return null;
  return portalKv.get(docKey, "json");
}

async function kvSavePortalDoc(portalKv, docKey, obj) {
  if (!portalKv || !docKey) return;
  await portalKv.put(docKey, JSON.stringify(obj));
}

export {
  NODE_NIC_SNAPSHOT_KV_KEY,
  NODE_NIC_PER_NODE_KV_PREFIX,
  kvLoadNicSnapshot,
  kvGetNodeTrafficRecord,
  kvListNodeTrafficRecords,
  kvRecordHeartbeat,
  kvRecordTrafficBatch,
  kvMergeExternalNicSnapshotFromReport,
  kvRecordAccess,
  kvLoadTokenAuditMaps,
  kvResetTraffic,
  kvResetTokenAccess,
  kvLoadPortalDoc,
  kvSavePortalDoc
};
