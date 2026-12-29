import { recordAccessStorage } from "../storage/index.js";
import { isProxyClientUa } from "../time_utils.js";

function getSubnetPrefix(ip) {
  const s = String(ip || "").trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    return s.split(".").slice(0, 3).join(".") + ".0/24";
  }
  if (s.includes(":")) {
    const clean = s.split("%")[0].toLowerCase();
    const halves = clean.split("::");
    if (halves.length <= 2) {
      const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
      const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
      const missing = halves.length === 2 ? Math.max(0, 8 - left.length - right.length) : 0;
      const full = [...left, ...Array(missing).fill("0"), ...right].map(g => parseInt(g || "0", 16).toString(16));
      if (full.length >= 4 && full.every(x => x !== "NaN")) {
        return full.slice(0, 4).join(":") + "::/64";
      }
    }
    return s.split(":").slice(0, 4).join(":") + "::/64";
  }
  return s;
}

function analyzeTokenStats(stats, nowMs) {
  const count = stats?.count || 0;
  const ipsObj = stats?.ips || {};
  const entries = Object.entries(ipsObj).map(([ip, info]) => ({
    ip,
    country: info?.country || "XX",
    city: info?.city || "",
    ua: info?.ua || "",
    count: info?.count || 0,
    last_seen: info?.last_seen || "",
    ts: Date.parse(info?.last_seen || "") || 0,
  })).sort((a, b) => b.ts - a.ts);

  const dayMs = 86400 * 1000;
  const ips24h = entries.filter(e => e.ts > 0 && (nowMs - e.ts) <= dayMs);
  const ips7d = entries.filter(e => e.ts > 0 && (nowMs - e.ts) <= 7 * dayMs);
  const subnets24h = new Set(ips24h.map(e => getSubnetPrefix(e.ip))).size;
  const nonCn7d = ips7d.filter(e => {
    const c = String(e.country || "").toUpperCase();
    return c !== "" && c !== "CN" && c !== "XX";
  });

  let level = "ok";
  let reason = "";
  if (ips24h.length >= 8 || subnets24h >= 6 || nonCn7d.length >= 3) {
    level = "high";
    reason = nonCn7d.length >= 3 ? `近7天${nonCn7d.length}个境外IP` : `24h多网段(${subnets24h})`;
  } else if (ips24h.length >= 5 || subnets24h >= 4 || nonCn7d.length >= 1) {
    level = "warn";
    reason = nonCn7d.length >= 1 ? `含7d境外IP(${nonCn7d[0].country})` : `24h跨网段(${subnets24h})`;
  }

  return { count, entries, ips24h, ips7d, subnets24h, nonCn7d, level, reason };
}


const SUBSCRIPTION_ENDPOINTS = new Set(["/sing-box.json", "/sing-box-global.json", "/clash.yaml", "/shadowrocket.yaml", "/sub.txt"]);

async function recordAccess(token, request, pathname, env, hashSecret = "") {
  try {
    if (!env) return;
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const country = String(request?.cf?.country || request.headers.get("cf-ipcountry") || "XX").toUpperCase();
    const city = String(request?.cf?.city || "");
    const ua = (request.headers.get("user-agent") || "unknown").slice(0, 200);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const isSubEndpoint = SUBSCRIPTION_ENDPOINTS.has(pathname);
    const isClientSubFetch = isSubEndpoint && isProxyClientUa(ua);
    await recordAccessStorage(env, hashSecret, token, {
      ip,
      country,
      city,
      ua,
      pathname,
      isSubEndpoint,
      isClientSubFetch,
      nowMs,
      nowIso
    });
  } catch (err) {
    console.error("Storage recordAccess error:", err);
  }
}


export {
  SUBSCRIPTION_ENDPOINTS,
  getSubnetPrefix,
  analyzeTokenStats,
  recordAccess
};
