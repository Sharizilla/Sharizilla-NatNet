import { CUSTOM_HOSTNAME } from "./build_env.js";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow"
};

const HTML_SECURITY_HEADERS = {
  ...SECURITY_HEADERS,
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function maskToken(tk) {
  const s = String(tk ?? "");
  if (s.length <= 6) return "***";
  return s.slice(0, 4) + "****" + s.slice(-2);
}

function isAdminToken(token, accountsMap) {
  if (!token || !accountsMap || !Object.prototype.hasOwnProperty.call(accountsMap, token)) {
    return false;
  }
  return accountsMap[token]?.uid === "u_admin";
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(String(str ?? ""));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function toUrlSafeBase64(str) {
  return utf8ToBase64(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function buildSubscriptionHeaders(profileTitle, filename, contentType, extraHeaders = {}) {
  return {
    ...SECURITY_HEADERS,
    "Content-Type": contentType,
    "Cache-Control": "no-cache, no-store, must-revalidate",
    "profile-title": `base64:${utf8ToBase64(profileTitle)}`,
    "profile-update-interval": "24",
    "profile-web-page-url": `https://${CUSTOM_HOSTNAME}/`,
    "Content-Disposition": `attachment; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(filename)}`,
    ...extraHeaders
  };
}

function getCookieValue(cookieHeader, name) {
  if (!cookieHeader || !name) return null;
  const parts = String(cookieHeader).split(";");
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    const eqIdx = seg.indexOf("=");
    if (eqIdx <= 0) continue;
    const k = seg.slice(0, eqIdx).trim();
    if (k !== name) continue;
    const val = seg.slice(eqIdx + 1).trim();
    if (val) return val;
  }
  return null;
}

const _HMAC_KEY_CACHE = new Map();
async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const secStr = String(secret ?? "");
  if (!secStr) {
    throw new Error("Empty HMAC secret");
  }
  let key = _HMAC_KEY_CACHE.get(secStr);
  if (!key) {
    key = await crypto.subtle.importKey(
      "raw",
      enc.encode(secStr),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    if (_HMAC_KEY_CACHE.size >= 8) {
      const oldestKey = _HMAC_KEY_CACHE.keys().next().value;
      if (oldestKey !== undefined) _HMAC_KEY_CACHE.delete(oldestKey);
    }
    _HMAC_KEY_CACHE.set(secStr, key);
  }
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(String(message ?? "")));
  return Array.from(new Uint8Array(sig))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function safeJsonForScript(v) {
  return JSON.stringify(v === undefined ? null : v).replace(/[<>&\u2028\u2029]/g, ch => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}


async function readTextBodyLimited(request, maxBytes = 32768) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null && clHeader !== "") {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, status: 413, error: "Payload Too Large" };
    }
  }
  if (!request.body) {
    return { ok: true, text: "" };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch (e) {}
        return { ok: false, status: 413, error: "Payload Too Large" };
      }
      chunks.push(value);
    }
  } catch (e) {
    return { ok: false, status: 400, error: "Body Read Error" };
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(combined) };
}


async function readJsonBodyLimited(request, maxBytes = 16384) {
  const res = await readTextBodyLimited(request, maxBytes);
  if (!res.ok) {
    return { ok: false, status: res.status || 400, error: res.error || "Invalid JSON" };
  }
  try {
    const parsed = JSON.parse(res.text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "Invalid JSON" };
    }
    return { ok: true, data: parsed };
  } catch (e) {
    return { ok: false, status: 400, error: "Invalid JSON" };
  }
}

async function deriveNodeReportSecret(masterSecret, nodeId) {
  return hmacSha256Hex(masterSecret, "narwhal-node-report-v1:" + String(nodeId || ""));
}

async function signAdminSessionToken(adminKey, nowMs = Date.now(), ttlMs = 7 * 86400 * 1000) {
  const iatMs = Math.floor(Number(nowMs) || Date.now());
  const expMs = iatMs + Math.max(60000, Math.floor(Number(ttlMs) || 7 * 86400 * 1000));
  const sig = await hmacSha256Hex(adminKey, `portal-admin-session-v3:${iatMs}.${expMs}`);
  return { token: `${iatMs}.${expMs}.${sig}`, iatMs, expMs };
}

async function verifyAdminCookieSignature(request, adminKey) {
  if (!adminKey) return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
  const cookieVal = getCookieValue(request.headers.get("Cookie"), "admin_session");
  if (!cookieVal || !cookieVal.includes(".")) {
    return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
  }
  const parts = cookieVal.split(".");
  const nowMs = Date.now();
  if (parts.length === 3) {
    const iatMs = Number(parts[0]);
    const expMs = Number(parts[1]);
    const sig = parts[2] || "";
    if (!Number.isFinite(iatMs) || !Number.isFinite(expMs) || nowMs >= expMs) {
      return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
    }
    const expectedSig = await hmacSha256Hex(adminKey, `portal-admin-session-v3:${iatMs}.${expMs}`);
    if (!timingSafeEqualStr(sig, expectedSig)) {
      return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
    }
    return { valid: true, iatMs, expMs, isLegacy2Part: false };
  }
  if (parts.length === 2) {
    const expMs = Number(parts[0]);
    const sig = parts[1] || "";
    if (!Number.isFinite(expMs) || nowMs >= expMs) {
      return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
    }
    const expectedSig = await hmacSha256Hex(adminKey, "portal-admin-session-v3:" + String(expMs));
    if (!timingSafeEqualStr(sig, expectedSig)) {
      return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
    }
    return { valid: true, iatMs: 0, expMs, isLegacy2Part: true };
  }
  return { valid: false, iatMs: 0, expMs: 0, isLegacy2Part: false };
}

async function verifyAdminCookie(request, adminKey, revokedBeforeMs = 0) {
  const parsed = await verifyAdminCookieSignature(request, adminKey);
  if (!parsed.valid) return false;
  const revCutoff = Math.max(0, Number(revokedBeforeMs) || 0);
  if (revCutoff > 0 && (parsed.isLegacy2Part || parsed.iatMs <= revCutoff)) return false;
  return true;
}


export {
  SECURITY_HEADERS,
  HTML_SECURITY_HEADERS,
  escapeHtml,
  maskToken,
  isAdminToken,
  utf8ToBase64,
  toUrlSafeBase64,
  buildSubscriptionHeaders,
  getCookieValue,
  hmacSha256Hex,
  deriveNodeReportSecret,
  timingSafeEqualStr,
  safeJsonForScript,
  readTextBodyLimited,
  readJsonBodyLimited,
  signAdminSessionToken,
  verifyAdminCookieSignature,
  verifyAdminCookie
};
