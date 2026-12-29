function getCurrentMonthKey(nowMs = Date.now()) {
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  const y = cst.getUTCFullYear();
  const m = String(cst.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

function getCurrentDateKey(nowMs = Date.now()) {
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  const y = cst.getUTCFullYear();
  const m = String(cst.getUTCMonth() + 1).padStart(2, "0");
  const d = String(cst.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function getBeijingHalfHourKey(nowMs = Date.now()) {
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  const y = cst.getUTCFullYear();
  const m = String(cst.getUTCMonth() + 1).padStart(2, "0");
  const d = String(cst.getUTCDate()).padStart(2, "0");
  const h = String(cst.getUTCHours()).padStart(2, "0");
  const half = cst.getUTCMinutes() < 30 ? "00" : "30";
  return `${y}-${m}-${d}T${h}:${half}`;
}

function getMetricsEffectiveMs(nowMs = Date.now()) {
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  // 整点或半点前 5 分钟（如 crond/timer HH:00:01 / HH:30:01 上报上一半小时累计用量）统一回拨 6 分钟，确保 slotKey 与跨月 monthKey 同步归入上一半小时
  return (cst.getUTCMinutes() % 30) < 5 ? (nowMs - 6 * 60 * 1000) : nowMs;
}

function getMetricsSlotKey(nowMs = Date.now()) {
  return getBeijingHalfHourKey(getMetricsEffectiveMs(nowMs));
}

function normalizeTrafficSlotKey(rawKey) {
  const s = String(rawKey || "").trim();
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:(00|30)$/.test(s)) return s;
  // 向下兼容旧版 1h 粒度键 (YYYY-MM-DDTHH -> YYYY-MM-DDTHH:00)
  if (/^\d{4}-\d{2}-\d{2}T\d{2}$/.test(s)) return `${s}:00`;
  return "";
}

function getRolling12HourSlotKeys(nowMs = Date.now()) {
  const keys = [];
  const slotMs = 30 * 60 * 1000;
  const baseSlotMs = Math.floor((nowMs + 8 * 3600 * 1000) / slotMs) * slotMs - 8 * 3600 * 1000;
  for (let i = 23; i >= 0; i--) {
    keys.push(getBeijingHalfHourKey(baseSlotMs - i * slotMs));
  }
  return keys;
}

function getRolling24HourSlotKeys(nowMs = Date.now()) {
  const keys = [];
  const slotMs = 30 * 60 * 1000;
  const baseSlotMs = Math.floor((nowMs + 8 * 3600 * 1000) / slotMs) * slotMs - 8 * 3600 * 1000;
  for (let i = 47; i >= 0; i--) {
    keys.push(getBeijingHalfHourKey(baseSlotMs - i * slotMs));
  }
  return keys;
}

const MONTH_KEY_RE = /^(\d{4})-(0[1-9]|1[0-2])$/;

function getMonthDayKeys(monthKey, nowMs = Date.now()) {
  const m = MONTH_KEY_RE.exec(String(monthKey || ""));
  if (!m) return [];
  const year = parseInt(m[1], 10);
  const mon = parseInt(m[2], 10);
  const daysInMonth = new Date(Date.UTC(year, mon, 0)).getUTCDate();
  const curMonth = getCurrentMonthKey(nowMs);
  const cstNow = new Date(nowMs + 8 * 3600 * 1000);
  const maxDay = (monthKey === curMonth) ? Math.min(daysInMonth, cstNow.getUTCDate()) : daysInMonth;
  const keys = [];
  for (let d = 1; d <= maxDay; d++) {
    keys.push(`${m[1]}-${m[2]}-${String(d).padStart(2, "0")}`);
  }
  return keys;
}

function formatRelativeTimeZh(isoStr, nowMs = Date.now()) {
  if (!isoStr) return "暂无记录";
  const ts = Date.parse(isoStr);
  if (!Number.isFinite(ts)) return "未知";
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) return "刚刚";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) {
    const h = Math.floor(diffSec / 3600);
    const m = Math.floor((diffSec % 3600) / 60);
    return m > 0 ? `${h} 小时 ${m} 分前` : `${h} 小时前`;
  }
  return `${Math.floor(diffSec / 86400)} 天前`;
}

function formatUaClientHint(rawUa) {
  const s = String(rawUa || "").trim();
  if (!s || s === "unknown") return "";
  const extractSingboxClientVer = (prefix) => {
    const direct = s.match(new RegExp(`\\b${prefix}[\\/\\s]+([0-9]+(?:\\.[0-9]+)*)`, "i"));
    if (direct && direct[1]) return direct[1];
    const nested = s.match(new RegExp(`\\b${prefix}\\b[^)]*?sing-box[\\/\\s]+([0-9]+(?:\\.[0-9]+)*)`, "i"));
    return nested && nested[1] ? nested[1] : "";
  };
  if (/\bSFI\b/i.test(s)) {
    const v = extractSingboxClientVer("SFI");
    return v ? `📱 SFI ${v}` : "📱 SFI";
  }
  if (/\bSFW\b/i.test(s)) {
    const v = extractSingboxClientVer("SFW");
    return v ? `🖥️ SFW ${v}` : "🖥️ SFW";
  }
  if (/\bSFA\b/i.test(s)) {
    const v = extractSingboxClientVer("SFA");
    return v ? `🤖 SFA ${v}` : "🤖 SFA";
  }
  if (/\bSFL\b/i.test(s)) {
    const v = extractSingboxClientVer("SFL");
    return v ? `🐧 SFL ${v}` : "🐧 SFL";
  }
  if (/\bSFM\b/i.test(s)) {
    const v = extractSingboxClientVer("SFM");
    return v ? `🍎 SFM ${v}` : "🍎 SFM";
  }
  if (/shadowrocket/i.test(s)) {
    const v = s.match(/Shadowrocket[\/\s]?([0-9.]+)/i);
    return v ? `🚀 Shadowrocket ${v[1]}` : "🚀 Shadowrocket";
  }
  if (/sing-box/i.test(s)) {
    const v = s.match(/sing-box[\/\s]?([0-9.]+)/i);
    return v ? `📦 sing-box ${v[1]}` : "📦 sing-box";
  }
  if (/clash|mihomo|flclash|verge/i.test(s)) {
    const v = s.match(/(?:clash-verge|clash\.meta|mihomo|flclash|clash)[\/\s]?v?([0-9.]+)?/i);
    return v && v[1] ? `⚡ Clash ${v[1]}` : "⚡ Clash";
  }
  if (/v2ray[a-z]*|nekobox|nekoray|v2box|hiddify|karing|streisand|homeproxy|openclash|passwall/i.test(s)) {
    const m = s.match(/(v2rayNG|v2rayN|v2rayA|v2ray|NekoBox|NekoRay|V2Box|Hiddify|Karing|Streisand|HomeProxy|OpenClash|PassWall)[\/\s]?v?([0-9.]+)?/i);
    return m ? `🔌 ${m[1]}${m[2] ? " " + m[2] : ""}` : "🔌 ProxyClient";
  }
  if (/python-requests|python-urllib|curl/i.test(s)) {
    const m = s.match(/(python-requests|python-urllib|curl)[\/\s]?([0-9.]+)?/i);
    return m ? `🧪 ${m[1]}${m[2] ? "/" + m[2] : ""}` : "🧪 CLI";
  }
  if (/mozilla\/5\.0/i.test(s)) {
    if (/iphone|ipad/i.test(s)) return "🌐 Safari/iOS";
    if (/android/i.test(s)) return "🌐 Android 浏览器";
    if (/edg(?:a|ios)?\//i.test(s)) return "🌐 Edge";
    if (/firefox\//i.test(s)) return "🌐 Firefox";
    if (/chrome\//i.test(s)) return "🌐 Chrome";
    if (/safari\//i.test(s) && /macintosh/i.test(s)) return "🌐 Safari/macOS";
    return "🌐 浏览器";
  }
  return s.split(" ")[0].slice(0, 22);
}


function formatTrafficBytes(bytes) {
  let n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let idx = 0;
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024;
    idx++;
  }
  return idx === 0 ? `${Math.round(n)} B` : `${n.toFixed(n >= 100 ? 1 : 2)} ${units[idx]}`;
}


const PROXY_CLIENT_UA_RE = /(sing-box|\bsfi\b|\bsfw\b|\bsfa\b|\bsfl\b|\bsfm\b|clash|mihomo|flclash|verge|shadowrocket|v2ray|nekobox|nekoray|hiddify|karing|stash|loon|surge|quantumult|surfboard|passwall|openclash|homeproxy|v2box|streisand)/i;
const CLI_PROBE_UA_RE = /^(?:narwhal-|curl(?:[\/\s]|$)|python-requests|python-urllib|go-http-client|wget(?:[\/\s]|$)|okhttp\/|node-fetch|undici)/i;
const MOBILE_SINGBOX_UA_RE = /(\bsfi\b|\bsft\b|\bsfa\b|iphone|ipad|ipod|appletv|android|harmonyos|mobile)/i;
const DESKTOP_SINGBOX_UA_RE = /(\bsfw\b|\bsfm\b|\bsfl\b|gui\.for\.singbox|\bv2rayn\b|\bnekoray\b|(?:sing-box|hiddify|nekobox|karing)[^\r\n]*(?:windows|win32|win64|darwin|macos|mac os|linux)|(?:windows nt|windows|macintosh|darwin|macos|x11;\s*linux|linux)[^\r\n]*(?:sing-box|hiddify|nekobox|nekoray|v2rayn|karing))/i;

function isProxyClientUa(rawUa) {
  const s = String(rawUa || "").trim();
  if (!s || s === "unknown") return false;
  if (CLI_PROBE_UA_RE.test(s)) return false;
  return PROXY_CLIENT_UA_RE.test(s);
}

function isDesktopSingboxRequest(rawUa, searchParams = null, isServerSafe = false) {
  if (searchParams && typeof searchParams.get === "function") {
    const plat = String(searchParams.get("platform") || "").trim().toLowerCase();
    if (plat === "mobile" || plat === "ios" || plat === "tvos" || plat === "android") return false;
    if (plat === "desktop" || plat === "windows" || plat === "win" || plat === "macos" || plat === "mac" || plat === "linux" || plat === "server") return true;
    const pr = String(searchParams.get("process_rules") || "").trim().toLowerCase();
    if (pr === "0" || pr === "false" || pr === "off") return false;
    if (pr === "1" || pr === "true" || pr === "on") return true;
  }
  if (isServerSafe) return true;
  const s = String(rawUa || "").trim();
  if (!s || s === "unknown") return false;
  if (MOBILE_SINGBOX_UA_RE.test(s)) return false;
  return DESKTOP_SINGBOX_UA_RE.test(s);
}

function getRollingMinMonthKey(monthsBack = 5, nowMs = Date.now()) {
  const back = Math.max(0, Math.floor(Number(monthsBack) || 0));
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  let totalMonths = cst.getUTCFullYear() * 12 + cst.getUTCMonth() - back;
  if (totalMonths < 0) totalMonths = 0;
  const y = Math.floor(totalMonths / 12);
  const m = (totalMonths % 12) + 1;
  return `${String(y).padStart(4, "0")}-${String(m).padStart(2, "0")}`;
}

function getMonthDateBounds(monthKey) {
  const m = MONTH_KEY_RE.exec(String(monthKey || ""));
  if (!m) return null;
  let year = parseInt(m[1], 10);
  let mon = parseInt(m[2], 10);
  const dayStart = `${m[1]}-${m[2]}-01`;
  let nextYear = year;
  let nextMon = mon + 1;
  if (nextMon > 12) {
    nextMon = 1;
    nextYear += 1;
  }
  const dayEndExclusive = `${String(nextYear).padStart(4, "0")}-${String(nextMon).padStart(2, "0")}-01`;
  return {
    dayStart,
    dayEndExclusive,
    slotStart: `${dayStart}T00:00`,
    slotEndExclusive: `${dayEndExclusive}T00:00`
  };
}

function getBillingCycleStartDateKey(resetDay, nowMs = Date.now()) {
  const rd = Math.max(1, Math.min(31, Math.floor(Number(resetDay) || 1)));
  const cst = new Date(nowMs + 8 * 3600 * 1000);
  let y = cst.getUTCFullYear();
  let m = cst.getUTCMonth() + 1;
  const d = cst.getUTCDate();
  const curMonthDays = new Date(Date.UTC(y, m, 0)).getUTCDate();
  const curEffectiveResetDay = Math.min(rd, curMonthDays);
  if (d < curEffectiveResetDay) {
    m -= 1;
    if (m <= 0) { m = 12; y -= 1; }
  }
  const daysInMonth = new Date(Date.UTC(y, m, 0)).getUTCDate();
  const clampedDay = Math.min(rd, daysInMonth);
  return `${y}-${String(m).padStart(2, "0")}-${String(clampedDay).padStart(2, "0")}`;
}


export {
  MONTH_KEY_RE,
  getCurrentMonthKey,
  getCurrentDateKey,
  getBeijingHalfHourKey,
  getMetricsEffectiveMs,
  getMetricsSlotKey,
  normalizeTrafficSlotKey,
  getRolling12HourSlotKeys,
  getRolling24HourSlotKeys,
  getRollingMinMonthKey,
  getMonthDayKeys,
  getMonthDateBounds,
  formatRelativeTimeZh,
  formatUaClientHint,
  isProxyClientUa,
  isDesktopSingboxRequest,
  formatTrafficBytes,
  getBillingCycleStartDateKey
};
