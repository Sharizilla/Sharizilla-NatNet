import { getCurrentDateKey } from "../time_utils.js";
import { loadPortalDoc, loadPortalDocWithMeta, savePortalDoc } from "../storage/index.js";

const SITE_CONTENT_KV_KEY = "site:content";
const ALLOWED_NOTICE_LEVELS = new Set(["info", "success", "warn", "danger"]);

function getDefaultSiteContent() {
  return {
    announcement: {
      title: "网站公告",
      level: "info",
      content: "当前全线节点运行稳定（顶层优选原生 BBR：日本 / 美西 + 备用 Brutal / AnyTLS + 日美跨洲中转落地）。\n若客户端升级后出现异常，请先尝试更新订阅或切换备用节点；iOS 端如遇 Sing-box 兼容问题可先使用 Shadowrocket。",
      updated_at: ""
    },
    changelog_limit: 4,
    changelogs: [
      {
        id: "init-20261203",
        date: "2026-12-03",
        tag: "新增",
        text: "控制台上线网站公告与更新日志双栏面板，支持后台实时维护；管理会话加固为 7 天有效并支持服务端全局吊销",
        created_at: "2026-12-03T00:50:00.000Z"
      },
      {
        id: "init-20261202",
        date: "2026-12-02",
        tag: "优化",
        text: "Sing-box 与 Clash 订阅支持专属 IPv6 直连白名单及四大运营商 IPv6 精准放行",
        created_at: "2026-12-02T11:10:00.000Z"
      },
      {
        id: "init-20261201",
        date: "2026-12-01",
        tag: "升级",
        text: "全线节点升级 sing-box-lite 1.14.12，支持 Hy2 多端口跳跃、AnyTLS 备用与跨洲链式中转",
        created_at: "2026-12-01T08:00:00.000Z"
      }
    ],
    updated_at: ""
  };
}

function normalizeSiteContent(raw) {
  const def = getDefaultSiteContent();
  const src = (raw && typeof raw === "object") ? raw : {};
  const rawAnn = (src.announcement && typeof src.announcement === "object") ? src.announcement : {};
  const levelRaw = String(rawAnn.level || def.announcement.level).trim().toLowerCase();
  const level = ALLOWED_NOTICE_LEVELS.has(levelRaw) ? levelRaw : "info";
  const title = (typeof rawAnn.title === "string" ? rawAnn.title.trim() : def.announcement.title).slice(0, 40) || "网站公告";
  const content = (typeof rawAnn.content === "string" ? rawAnn.content.replace(/\r\n/g, "\n").trim() : def.announcement.content).slice(0, 2000);
  const annUpdatedAt = typeof rawAnn.updated_at === "string" ? rawAnn.updated_at.slice(0, 40) : "";

  const limitNum = Number.parseInt(src.changelog_limit, 10);
  const changelog_limit = Number.isFinite(limitNum) ? Math.min(10, Math.max(1, limitNum)) : def.changelog_limit;

  const rawLogs = Array.isArray(src.changelogs) ? src.changelogs : def.changelogs;
  const seenIds = new Set();
  const changelogs = [];
  for (let i = 0; i < rawLogs.length; i++) {
    const item = rawLogs[i];
    if (!item || typeof item !== "object") continue;
    const text = String(item.text || "").replace(/\s+/g, " ").trim().slice(0, 300);
    if (!text) continue;
    const rawDate = String(item.date || "").trim();
    const date = /^\d{4}-\d{2}-\d{2}$/.test(rawDate) ? rawDate : getCurrentDateKey();
    const tag = String(item.tag || "更新").trim().slice(0, 12) || "更新";
    let id = String(item.id || "").trim().slice(0, 48);
    if (!id || seenIds.has(id)) {
      id = `log-${date}-${i}-${Math.random().toString(36).slice(2, 6)}`;
    }
    seenIds.add(id);
    const created_at = typeof item.created_at === "string" && item.created_at ? item.created_at.slice(0, 40) : `${date}T00:00:00+08:00`;
    const entry = { id, date, tag, text, created_at };
    if (typeof item.require_sub_refresh === "boolean") {
      entry.require_sub_refresh = item.require_sub_refresh;
    }
    changelogs.push(entry);
  }
  changelogs.sort((a, b) => {
    const dCmp = b.date.localeCompare(a.date);
    if (dCmp !== 0) return dCmp;
    return b.created_at.localeCompare(a.created_at);
  });

  return {
    announcement: { title, level, content, updated_at: annUpdatedAt },
    changelog_limit,
    changelogs: changelogs.slice(0, 50),
    updated_at: typeof src.updated_at === "string" ? src.updated_at.slice(0, 40) : ""
  };
}

async function loadSiteContent(envOrKv, { strict = false } = {}) {
  if (!envOrKv) return getDefaultSiteContent();
  try {
    const stored = await loadPortalDoc(envOrKv, SITE_CONTENT_KV_KEY);
    if (stored && typeof stored === "object") {
      return normalizeSiteContent(stored);
    }
  } catch (e) {
    if (strict) throw e;
  }
  return getDefaultSiteContent();
}

async function loadSiteContentWithMeta(envOrKv) {
  if (!envOrKv) return { doc: getDefaultSiteContent(), updatedAt: "", fromD1: false };
  const meta = await loadPortalDocWithMeta(envOrKv, SITE_CONTENT_KV_KEY);
  const doc = (meta.value && typeof meta.value === "object")
    ? normalizeSiteContent(meta.value)
    : getDefaultSiteContent();
  return { doc, updatedAt: meta.exists ? meta.updatedAt : "", fromD1: meta.fromD1 };
}

async function saveSiteContent(envOrKv, contentObj, opts = {}) {
  if (!envOrKv) return;
  await savePortalDoc(envOrKv, SITE_CONTENT_KV_KEY, contentObj, opts);
}

const SITE_FEEDBACK_KV_KEY = "site:feedback";
const ALLOWED_FB_CATEGORIES = new Set(["node", "rule", "bug", "other"]);
const ALLOWED_FB_PLATFORMS = new Set(["all", "ios", "android", "windows", "macos"]);
const ALLOWED_FB_STATUSES = new Set(["open", "progress", "adopted", "done", "closed"]);

function getDefaultSiteFeedback() {
  return {
    display_limit: 3,
    items: [],
    updated_at: ""
  };
}

function normalizeSiteFeedback(raw) {
  const def = getDefaultSiteFeedback();
  const src = (raw && typeof raw === "object") ? raw : {};
  const limNum = Number.parseInt(src.display_limit, 10);
  const display_limit = Number.isFinite(limNum) ? Math.min(8, Math.max(1, limNum)) : def.display_limit;

  const rawItems = Array.isArray(src.items) ? src.items : [];
  const seenIds = new Set();
  const items = [];
  for (let i = 0; i < rawItems.length; i++) {
    const it = rawItems[i];
    if (!it || typeof it !== "object") continue;
    const text = String(it.text || "").replace(/\s+/g, " ").trim().slice(0, 300);
    if (!text) continue;
    const catRaw = String(it.category || "other").trim().toLowerCase();
    const category = ALLOWED_FB_CATEGORIES.has(catRaw) ? catRaw : "other";
    const platRaw = String(it.platform || "all").trim().toLowerCase();
    const platform = ALLOWED_FB_PLATFORMS.has(platRaw) ? platRaw : "all";
    const statRaw = String(it.status || "open").trim().toLowerCase();
    const status = ALLOWED_FB_STATUSES.has(statRaw) ? statRaw : "open";
    const author = String(it.author || "专属授权").trim().slice(0, 40) || "专属授权";
    const author_uid = String(it.author_uid || "").trim().slice(0, 32);
    const reply = String(it.reply || "").replace(/\s+/g, " ").trim().slice(0, 300);
    const created_at = typeof it.created_at === "string" && it.created_at ? it.created_at.slice(0, 40) : new Date().toISOString();
    const replied_at = typeof it.replied_at === "string" && it.replied_at ? it.replied_at.slice(0, 40) : "";
    let id = String(it.id || "").trim().slice(0, 48);
    if (!id || seenIds.has(id)) {
      id = `fb-${i}-${Math.random().toString(36).slice(2, 7)}`;
    }
    seenIds.add(id);
    items.push({ id, category, platform, author, author_uid, text, status, reply, created_at, replied_at });
  }
  items.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));

  return {
    display_limit,
    items: items.slice(0, 60),
    updated_at: typeof src.updated_at === "string" ? src.updated_at.slice(0, 40) : ""
  };
}

async function loadSiteFeedback(envOrKv, { strict = false } = {}) {
  if (!envOrKv) return getDefaultSiteFeedback();
  try {
    const stored = await loadPortalDoc(envOrKv, SITE_FEEDBACK_KV_KEY);
    if (stored && typeof stored === "object") {
      return normalizeSiteFeedback(stored);
    }
  } catch (e) {
    if (strict) throw e;
  }
  return getDefaultSiteFeedback();
}

async function loadSiteFeedbackWithMeta(envOrKv) {
  if (!envOrKv) return { doc: getDefaultSiteFeedback(), updatedAt: "", fromD1: false };
  const meta = await loadPortalDocWithMeta(envOrKv, SITE_FEEDBACK_KV_KEY);
  const doc = (meta.value && typeof meta.value === "object")
    ? normalizeSiteFeedback(meta.value)
    : getDefaultSiteFeedback();
  return { doc, updatedAt: meta.exists ? meta.updatedAt : "", fromD1: meta.fromD1 };
}

async function saveSiteFeedback(envOrKv, fbObj, opts = {}) {
  if (!envOrKv) return;
  await savePortalDoc(envOrKv, SITE_FEEDBACK_KV_KEY, fbObj, opts);
}

function toPublicSiteFeedback(fb) {
  const norm = normalizeSiteFeedback(fb);
  return {
    display_limit: norm.display_limit,
    items: norm.items.map(it => ({
      id: it.id,
      category: it.category,
      platform: it.platform,
      author: it.author,
      text: it.text,
      status: it.status,
      reply: it.reply,
      created_at: it.created_at,
      replied_at: it.replied_at
    }))
  };
}


const SITE_USER_PREFS_KV_KEY = "site:user_prefs";
const ALLOWED_PORTAL_THEMES = new Set(["classic", "flora"]);
const ALLOWED_FLORA_DIMS = new Set(["celadon", "mercury", "telemetry", "prism", "magma", "chimera"]);
const _FORBIDDEN_PREF_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function getDefaultSingleUserPref() {
  return {
    theme: "classic",
    dim: "prism",
    sound: false,
    updated_at: ""
  };
}

function normalizeSingleUserPref(raw) {
  const def = getDefaultSingleUserPref();
  const src = (raw && typeof raw === "object" && !Array.isArray(raw)) ? raw : {};
  const themeRaw = String(src.theme || def.theme).trim().toLowerCase();
  const theme = ALLOWED_PORTAL_THEMES.has(themeRaw) ? themeRaw : def.theme;
  const dimRaw = String(src.dim || def.dim).trim().toLowerCase();
  const dim = ALLOWED_FLORA_DIMS.has(dimRaw) ? dimRaw : def.dim;
  const sound = Boolean(src.sound);
  const updated_at = typeof src.updated_at === "string" ? src.updated_at.slice(0, 40) : "";
  return { theme, dim, sound, updated_at };
}

const MAX_USER_PREFS_COUNT = 512;

function normalizeSiteUserPrefs(raw) {
  const src = (raw && typeof raw === "object" && !Array.isArray(raw)) ? raw : {};
  const rawUsers = (src.users && typeof src.users === "object" && !Array.isArray(src.users)) ? src.users : {};
  const normalizedEntries = [];
  for (const [uidKey, val] of Object.entries(rawUsers)) {
    const cleanKey = String(uidKey || "").trim();
    if (!cleanKey || _FORBIDDEN_PREF_KEYS.has(cleanKey) || !/^[A-Za-z0-9_:-]{1,36}$/.test(cleanKey)) {
      continue;
    }
    normalizedEntries.push([cleanKey, normalizeSingleUserPref(val)]);
  }
  // Retain most-recently-updated accounts when exceeding cap so active submissions are never silently dropped
  if (normalizedEntries.length > MAX_USER_PREFS_COUNT) {
    normalizedEntries.sort((a, b) => String(b[1].updated_at || "").localeCompare(String(a[1].updated_at || "")));
    normalizedEntries.length = MAX_USER_PREFS_COUNT;
  }
  const users = {};
  for (const [k, v] of normalizedEntries) {
    users[k] = v;
  }
  return {
    users,
    updated_at: typeof src.updated_at === "string" ? src.updated_at.slice(0, 40) : ""
  };
}

function resolveUserPrefKey(token, accountsMap, fallbackMask = "") {
  const accUid = String(accountsMap?.[token]?.uid || "").trim();
  if (accUid && !_FORBIDDEN_PREF_KEYS.has(accUid) && /^[A-Za-z0-9_:-]{1,36}$/.test(accUid)) {
    return accUid;
  }
  const safeMask = String(fallbackMask || "").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 28);
  return safeMask ? `anon_${safeMask}` : "anon_default";
}

function getUserThemePref(prefsObj, userKey) {
  const norm = normalizeSiteUserPrefs(prefsObj);
  if (userKey && Object.prototype.hasOwnProperty.call(norm.users, userKey)) {
    return norm.users[userKey];
  }
  return getDefaultSingleUserPref();
}

async function loadSiteUserPrefs(envOrKv, { strict = false } = {}) {
  if (!envOrKv) return { users: {}, updated_at: "" };
  try {
    const stored = await loadPortalDoc(envOrKv, SITE_USER_PREFS_KV_KEY);
    if (stored && typeof stored === "object") {
      return normalizeSiteUserPrefs(stored);
    }
  } catch (e) {
    if (strict) throw e;
  }
  return { users: {}, updated_at: "" };
}

async function loadSiteUserPrefsWithMeta(envOrKv) {
  if (!envOrKv) return { doc: { users: {}, updated_at: "" }, updatedAt: "", fromD1: false };
  const meta = await loadPortalDocWithMeta(envOrKv, SITE_USER_PREFS_KV_KEY);
  const doc = (meta.value && typeof meta.value === "object")
    ? normalizeSiteUserPrefs(meta.value)
    : { users: {}, updated_at: "" };
  return { doc, updatedAt: meta.exists ? meta.updatedAt : "", fromD1: meta.fromD1 };
}

async function saveSiteUserPrefs(envOrKv, prefsObj, opts = {}) {
  if (!envOrKv) return;
  await savePortalDoc(envOrKv, SITE_USER_PREFS_KV_KEY, normalizeSiteUserPrefs(prefsObj), opts);
}

async function mutatePortalDocWithCas(env, loadWithMetaFn, saveFn, mutateFn, maxAttempts = 3) {
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const { doc, updatedAt, fromD1 } = await loadWithMetaFn(env);
    const outcome = await mutateFn(doc);
    if (outcome?.earlyResponse) {
      return outcome;
    }
    try {
      await saveFn(env, outcome.nextDoc, fromD1 ? { expectedPrevUpdatedAt: updatedAt } : {});
      return outcome;
    } catch (err) {
      if (err?.code === "DOC_CONFLICT" && attempt + 1 < maxAttempts) {
        continue;
      }
      throw err;
    }
  }
  const err = new Error("DOC_CONFLICT");
  err.code = "DOC_CONFLICT";
  throw err;
}


export {
  SITE_CONTENT_KV_KEY,
  ALLOWED_NOTICE_LEVELS,
  getDefaultSiteContent,
  normalizeSiteContent,
  loadSiteContent,
  loadSiteContentWithMeta,
  saveSiteContent,
  SITE_FEEDBACK_KV_KEY,
  ALLOWED_FB_CATEGORIES,
  ALLOWED_FB_PLATFORMS,
  ALLOWED_FB_STATUSES,
  getDefaultSiteFeedback,
  normalizeSiteFeedback,
  loadSiteFeedback,
  loadSiteFeedbackWithMeta,
  saveSiteFeedback,
  toPublicSiteFeedback,
  SITE_USER_PREFS_KV_KEY,
  ALLOWED_PORTAL_THEMES,
  ALLOWED_FLORA_DIMS,
  getDefaultSingleUserPref,
  normalizeSingleUserPref,
  normalizeSiteUserPrefs,
  resolveUserPrefKey,
  getUserThemePref,
  loadSiteUserPrefs,
  loadSiteUserPrefsWithMeta,
  saveSiteUserPrefs,
  mutatePortalDocWithCas
};
