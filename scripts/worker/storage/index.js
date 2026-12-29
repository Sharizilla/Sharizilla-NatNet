import { STORAGE_MODE } from "../build_env.js";
import {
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
} from "./kv_adapter.js";
import {
  NIC_DELTA_REF_DOC_KEY,
  computeRecentLossRatio,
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
  d1SavePortalDoc
} from "./d1_adapter.js";

function resolveStorageConfig(env) {
  const kv = env?.PORTAL_KV || null;
  const db = env?.PORTAL_DB || null;
  const rawMode = String(env?.STORAGE_MODE || STORAGE_MODE || "kv_only").trim();
  const effMode = db ? rawMode : "kv_only";
  return {
    kv,
    db,
    mode: effMode,
    readFromD1: effMode === "dual_write_d1_read" || effMode === "d1_only",
    writeToKv: Boolean(kv) && effMode !== "d1_only",
    writeToD1: Boolean(db) && effMode !== "kv_only"
  };
}

function hasAnyStorage(env) {
  const cfg = resolveStorageConfig(env);
  return Boolean(cfg.readFromD1 ? cfg.db : cfg.kv);
}

async function loadNicSnapshot(env, nodeIds = [], targetMonth = "") {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    return d1LoadNicSnapshot(cfg.db, targetMonth);
  }
  return kvLoadNicSnapshot(cfg.kv, nodeIds, targetMonth);
}

async function getNodeTrafficRecord(env, nodeId, nowMs = Date.now(), targetMonth = "") {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    return d1GetNodeTrafficRecord(cfg.db, nodeId, nowMs, targetMonth);
  }
  return kvGetNodeTrafficRecord(cfg.kv, nodeId);
}

async function listNodeTrafficRecords(env, vmsMeta = {}, nowMs = Date.now(), targetMonth = "") {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    return d1ListNodeTrafficRecords(cfg.db, vmsMeta, nowMs, targetMonth);
  }
  return kvListNodeTrafficRecords(cfg.kv, vmsMeta);
}

async function runSecondaryWrite(ctx, label, fn) {
  const task = Promise.resolve().then(fn).catch(e => {
    console.error(label, e);
  });
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(task);
    return;
  }
  await task;
}

async function recordHeartbeat(env, params, ctx = null) {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    const primary = await d1RecordHeartbeat(cfg.db, params);
    if (!primary.duplicate && cfg.writeToKv && cfg.kv) {
      await runSecondaryWrite(ctx, "Dual-write KV heartbeat error:", () => kvRecordHeartbeat(cfg.kv, params));
    }
    return primary;
  }
  const primary = await kvRecordHeartbeat(cfg.kv, params);
  if (!primary.duplicate && cfg.writeToD1 && cfg.db) {
    await runSecondaryWrite(ctx, "Dual-write D1 heartbeat error:", () => d1RecordHeartbeat(cfg.db, params));
  }
  return primary;
}

async function recordTrafficBatch(env, params, ctx = null) {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    const primary = await d1RecordTrafficBatch(cfg.db, params);
    if (!primary.duplicate && cfg.writeToKv && cfg.kv) {
      await runSecondaryWrite(ctx, "Dual-write KV traffic batch error:", () => kvRecordTrafficBatch(cfg.kv, params));
    }
    return primary;
  }
  const primary = await kvRecordTrafficBatch(cfg.kv, params);
  if (!primary.duplicate && cfg.writeToD1 && cfg.db) {
    await runSecondaryWrite(ctx, "Dual-write D1 traffic batch error:", () => d1RecordTrafficBatch(cfg.db, params));
  }
  return primary;
}

async function mergeExternalNicSnapshotFromReport(env, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample = true, ctx = null) {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    try {
      await d1MergeExternalNicSnapshotFromReport(cfg.db, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample);
    } catch (e) {
      console.error("D1 NIC snapshot error:", e);
    }
    if (cfg.writeToKv && cfg.kv) {
      await runSecondaryWrite(
        ctx,
        "Dual-write KV NIC snapshot error:",
        () => kvMergeExternalNicSnapshotFromReport(cfg.kv, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample)
      );
    }
    return;
  }
  if (cfg.writeToKv && cfg.kv) {
    await kvMergeExternalNicSnapshotFromReport(cfg.kv, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample);
  }
  if (cfg.writeToD1 && cfg.db) {
    await runSecondaryWrite(
      ctx,
      "Dual-write D1 NIC snapshot error:",
      () => d1MergeExternalNicSnapshotFromReport(cfg.db, nodeId, nicPayload, sbMonthTotal, monthKey, nowIso, nowMs, isRealtimeSample)
    );
  }
}

async function recordAccessStorage(env, hashSecret, token, info) {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    try {
      await d1RecordAccess(cfg.db, hashSecret, token, info);
    } catch (e) {
      console.error("D1 recordAccess error:", e);
    }
    if (cfg.writeToKv && cfg.kv) {
      try {
        await kvRecordAccess(cfg.kv, token, info);
      } catch (e) {
        console.error("Dual-write KV recordAccess error:", e);
      }
    }
    return;
  }
  if (cfg.writeToKv && cfg.kv) {
    try {
      await kvRecordAccess(cfg.kv, token, info);
    } catch (e) {
      console.error("KV recordAccess error:", e);
    }
  }
  if (cfg.writeToD1 && cfg.db) {
    try {
      await d1RecordAccess(cfg.db, hashSecret, token, info);
    } catch (e) {
      console.error("Dual-write D1 recordAccess error:", e);
    }
  }
}

async function loadTokenAuditMaps(env, hashSecret, tokens = []) {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    return d1LoadTokenAuditMaps(cfg.db, hashSecret, tokens);
  }
  return kvLoadTokenAuditMaps(cfg.kv, tokens);
}

async function resetTrafficStorage(env, params) {
  const cfg = resolveStorageConfig(env);
  let cleared = [];
  if (cfg.readFromD1 && cfg.db) {
    cleared = await d1ResetTraffic(cfg.db, params);
    if (cfg.writeToKv && cfg.kv) {
      try {
        await kvResetTraffic(cfg.kv, params);
      } catch (e) {
        console.error("Dual-write KV resetTraffic error:", e);
      }
    }
    return cleared;
  }
  if (cfg.writeToKv && cfg.kv) {
    cleared = await kvResetTraffic(cfg.kv, params);
  }
  if (cfg.writeToD1 && cfg.db) {
    try {
      await d1ResetTraffic(cfg.db, params);
    } catch (e) {
      console.error("Dual-write D1 resetTraffic error:", e);
    }
  }
  return cleared;
}

async function resetTokenAccessStorage(env, adminKey, params) {
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    const res = await d1ResetTokenAccess(cfg.db, adminKey, params);
    if (res.ok && cfg.writeToKv && cfg.kv) {
      try {
        await kvResetTokenAccess(cfg.kv, adminKey, params);
      } catch (e) {
        console.error("Dual-write KV resetTokenAccess error:", e);
      }
    }
    return res;
  }
  const res = await kvResetTokenAccess(cfg.kv, adminKey, params);
  if (res.ok && cfg.writeToD1 && cfg.db) {
    try {
      await d1ResetTokenAccess(cfg.db, adminKey, params);
    } catch (e) {
      console.error("Dual-write D1 resetTokenAccess error:", e);
    }
  }
  return res;
}

async function loadPortalDocWithMeta(env, docKey) {
  if (env && typeof env.get === "function" && !env.PORTAL_KV && !env.PORTAL_DB) {
    const val = await kvLoadPortalDoc(env, docKey);
    return { exists: val !== null && val !== undefined, value: val ?? null, updatedAt: "", fromD1: false };
  }
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    const d1Res = await d1LoadPortalDocWithMeta(cfg.db, docKey);
    if (d1Res.exists) return { ...d1Res, fromD1: true };
    if (cfg.kv && cfg.mode !== "d1_only") {
      const kvVal = await kvLoadPortalDoc(cfg.kv, docKey);
      return { exists: kvVal !== null && kvVal !== undefined, value: kvVal ?? null, updatedAt: "", fromD1: false };
    }
    return { exists: false, value: null, updatedAt: "", fromD1: true };
  }
  const kvVal = await kvLoadPortalDoc(cfg.kv, docKey);
  return { exists: kvVal !== null && kvVal !== undefined, value: kvVal ?? null, updatedAt: "", fromD1: false };
}

async function loadPortalDocsBatch(env, docKeys = [], { useCache = true } = {}) {
  const out = {};
  if (!env || !Array.isArray(docKeys) || docKeys.length === 0) return out;
  const uniqueKeys = Array.from(new Set(docKeys.filter(k => typeof k === "string" && k.length > 0)));
  if (uniqueKeys.length === 0) return out;
  if (typeof env.get === "function" && !env.PORTAL_KV && !env.PORTAL_DB) {
    const vals = await Promise.all(uniqueKeys.map(k => kvLoadPortalDoc(env, k)));
    for (let i = 0; i < uniqueKeys.length; i++) out[uniqueKeys[i]] = vals[i] ?? null;
    return out;
  }
  const cfg = resolveStorageConfig(env);
  if (cfg.readFromD1 && cfg.db) {
    const batchMeta = await d1LoadPortalDocsBatch(cfg.db, uniqueKeys, { useCache });
    const kvFallbackKeys = [];
    for (const k of uniqueKeys) {
      const m = batchMeta[k];
      if (m && m.exists) {
        out[k] = m.value;
      } else if (cfg.kv && cfg.mode !== "d1_only") {
        kvFallbackKeys.push(k);
      } else {
        out[k] = null;
      }
    }
    if (kvFallbackKeys.length > 0) {
      const kvVals = await Promise.all(kvFallbackKeys.map(k => kvLoadPortalDoc(cfg.kv, k)));
      for (let i = 0; i < kvFallbackKeys.length; i++) out[kvFallbackKeys[i]] = kvVals[i] ?? null;
    }
    return out;
  }
  const kvVals = await Promise.all(uniqueKeys.map(k => kvLoadPortalDoc(cfg.kv, k)));
  for (let i = 0; i < uniqueKeys.length; i++) out[uniqueKeys[i]] = kvVals[i] ?? null;
  return out;
}

async function loadPortalDoc(env, docKey) {
  const res = await loadPortalDocWithMeta(env, docKey);
  return res.value;
}

async function savePortalDoc(env, docKey, obj, opts = {}) {
  if (env && typeof env.put === "function" && !env.PORTAL_KV && !env.PORTAL_DB) {
    await kvSavePortalDoc(env, docKey, obj);
    return;
  }
  const cfg = resolveStorageConfig(env);
  const nowIso = new Date().toISOString();
  const expectedPrevUpdatedAt = opts && Object.prototype.hasOwnProperty.call(opts, "expectedPrevUpdatedAt")
    ? opts.expectedPrevUpdatedAt
    : undefined;
  if (cfg.readFromD1 && cfg.db) {
    await d1SavePortalDoc(cfg.db, docKey, obj, nowIso, expectedPrevUpdatedAt);
    if (cfg.writeToKv && cfg.kv) {
      try {
        await kvSavePortalDoc(cfg.kv, docKey, obj);
      } catch (e) {
        console.error("Dual-write KV savePortalDoc error:", docKey, e);
      }
    }
    return;
  }
  if (cfg.writeToKv && cfg.kv) {
    await kvSavePortalDoc(cfg.kv, docKey, obj);
  }
  if (cfg.writeToD1 && cfg.db) {
    try {
      await d1SavePortalDoc(cfg.db, docKey, obj, nowIso);
    } catch (e) {
      console.error("Dual-write D1 savePortalDoc error:", docKey, e);
    }
  }
}

const ADMIN_SESSION_META_DOC_KEY = "admin:session_meta";
const ADMIN_REVOKE_CACHE_TTL_MS = 10_000;
const _adminRevokedCache = new WeakMap();

function _resolveRevokeCacheTarget(env) {
  if (!env || typeof env !== "object") return null;
  return env.PORTAL_DB || env.PORTAL_KV || env;
}

function getCachedAdminRevokedBeforeMs(env, nowMs = Date.now()) {
  const target = _resolveRevokeCacheTarget(env);
  if (!target) return null;
  const entry = _adminRevokedCache.get(target);
  if (!entry || typeof entry !== "object") return null;
  if (!Number.isFinite(entry.expiresAt) || nowMs >= entry.expiresAt) return null;
  return Math.max(0, Number(entry.ts || 0));
}

function clearCachedAdminRevokedBeforeMs(env) {
  const target = _resolveRevokeCacheTarget(env);
  if (target) _adminRevokedCache.delete(target);
}

async function getAdminRevokedBeforeMs(env, nowMs = Date.now()) {
  if (!hasAnyStorage(env)) return 0;
  const target = _resolveRevokeCacheTarget(env);
  if (target) {
    const entry = _adminRevokedCache.get(target);
    if (entry && typeof entry === "object" && nowMs < entry.expiresAt) {
      return Math.max(0, Number(entry.ts || 0));
    }
  }
  const doc = await loadPortalDoc(env, ADMIN_SESSION_META_DOC_KEY);
  const ts = Math.max(0, Number(doc?.revoked_before_ms || 0));
  if (target) {
    _adminRevokedCache.set(target, { ts, expiresAt: nowMs + ADMIN_REVOKE_CACHE_TTL_MS });
  }
  return ts;
}

async function revokeAdminSessionsNow(env, nowMs = Date.now()) {
  if (!hasAnyStorage(env)) return 0;
  const ts = Math.max(1, Math.floor(Number(nowMs) || Date.now()));
  await savePortalDoc(env, ADMIN_SESSION_META_DOC_KEY, {
    revoked_before_ms: ts,
    updated_at: new Date(ts).toISOString()
  });
  const target = _resolveRevokeCacheTarget(env);
  if (target) {
    _adminRevokedCache.set(target, { ts, expiresAt: ts + ADMIN_REVOKE_CACHE_TTL_MS });
  }
  return ts;
}

export {
  NODE_NIC_SNAPSHOT_KV_KEY,
  NODE_NIC_PER_NODE_KV_PREFIX,
  ADMIN_SESSION_META_DOC_KEY,
  NIC_DELTA_REF_DOC_KEY,
  computeRecentLossRatio,
  resolveStorageConfig,
  hasAnyStorage,
  loadNicSnapshot,
  getNodeTrafficRecord,
  listNodeTrafficRecords,
  recordHeartbeat,
  recordTrafficBatch,
  mergeExternalNicSnapshotFromReport,
  recordAccessStorage,
  loadTokenAuditMaps,
  resetTrafficStorage,
  resetTokenAccessStorage,
  loadPortalDocWithMeta,
  loadPortalDocsBatch,
  loadPortalDoc,
  savePortalDoc,
  getCachedAdminRevokedBeforeMs,
  clearCachedAdminRevokedBeforeMs,
  getAdminRevokedBeforeMs,
  revokeAdminSessionsNow
};
