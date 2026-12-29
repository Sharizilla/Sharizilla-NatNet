import { getRuntimeConfig, resolveNodesForToken } from "./config.js";
import { ALLOWED_PATHS } from "./rules.js";
import {
  SECURITY_HEADERS,
  HTML_SECURITY_HEADERS,
  maskToken,
  isAdminToken,
  utf8ToBase64,
  buildSubscriptionHeaders,
  getCookieValue,
  hmacSha256Hex,
  timingSafeEqualStr,
  readJsonBodyLimited,
  signAdminSessionToken,
  verifyAdminCookieSignature
} from "./security.js";
import {
  MONTH_KEY_RE,
  getCurrentMonthKey,
  getCurrentDateKey,
  isDesktopSingboxRequest
} from "./time_utils.js";
import { getDirectUriLinks } from "./subs/uri.js";
import { generateSingboxJson, generateSingboxGlobalJson } from "./subs/singbox.js";
import { generateShadowrocketYaml, generateClashYaml } from "./subs/clash.js";
import {
  hasAnyStorage,
  resetTrafficStorage,
  resetTokenAccessStorage,
  loadPortalDocsBatch,
  getCachedAdminRevokedBeforeMs,
  getAdminRevokedBeforeMs,
  revokeAdminSessionsNow
} from "./storage/index.js";
import {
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
  normalizeSiteUserPrefs,
  resolveUserPrefKey,
  getUserThemePref,
  loadSiteUserPrefs,
  loadSiteUserPrefsWithMeta,
  saveSiteUserPrefs,
  mutatePortalDocWithCas
} from "./api/content.js";
import { recordAccess } from "./api/access.js";
import {
  handleMetricsReport,
  buildRelayPoolLookup,
  computeRelayPoolStats
} from "./api/metrics.js";
import {
  CLIENT_DOWNLOAD_PREFIX,
  getCachedSingboxVersionInfo,
  shouldRefreshSingboxVersionCache,
  resolveSingboxClientVersion,
  handleClientDownload
} from "./api/downloads.js";
import { renderHtml } from "./ui/portal_page.js";
import { getFloraAssetCss, getFloraAssetJs } from "./ui/flora_theme.js";
import { renderAdminDashboard } from "./ui/admin_page.js";

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx);
  }
};


async function handleRequest(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;

  // 0. 非白名单静态路径（如 /favicon.ico）先于 Secret JSON 解析与 KV 读取直接 404
  if (!ALLOWED_PATHS.has(path)) {
    return new Response("404 Not Found", {
      status: 404,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8"
      }
    });
  }

  const runtimeCfg = getRuntimeConfig(env);
  const { whitelistMap, adminKey, tokenHashPepper, nodes, accountsMap, vmsMeta } = runtimeCfg;
  const serviceUnavailable = (msg = "Storage temporarily unavailable, please retry") => new Response(
    JSON.stringify({ ok: false, error: msg }),
    {
      status: 503,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Retry-After": "1", "Cache-Control": "no-store" }
    }
  );
  const verifyAdminSession = async ({ allowCachedHit = false } = {}) => {
    const parsed = await verifyAdminCookieSignature(request, adminKey);
    if (!parsed.valid) return { ok: false, storageError: false };
    try {
      let revCutoff = allowCachedHit ? getCachedAdminRevokedBeforeMs(env) : null;
      if (revCutoff === null) {
        revCutoff = await getAdminRevokedBeforeMs(env);
      }
      if (revCutoff > 0 && (parsed.isLegacy2Part || parsed.iatMs <= revCutoff)) {
        return { ok: false, storageError: false };
      }
      return { ok: true, storageError: false };
    } catch (e) {
      console.error("Admin session revocation lookup failed (Fail-Closed):", e);
      return { ok: false, storageError: true };
    }
  };
  const requireAdminOrReject = async (opts = {}) => {
    const st = await verifyAdminSession(opts);
    if (st.ok) return null;
    if (st.storageError) {
      return serviceUnavailable("Admin session verification unavailable");
    }
    return new Response("404 Not Found", {
      status: 404,
      headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
    });
  };

  // 0b. 服务端小鸡单向上报流量增量接口（独立 REPORT_SECRET HMAC 鉴权，非法一律隐身 404）
  if (path === "/api/metrics") {
    return handleMetricsReport(request, env, runtimeCfg, ctx);
  }

  // 1. 隐藏管理员审计看板路由与重置接口
  if (path === "/admin/reset") {
    const authErr = await requireAdminOrReject();
    if (authErr) return authErr;
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Admin-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }

    const parsedReset = await readJsonBodyLimited(request, 16384);
    if (!parsedReset.ok) {
      return new Response(JSON.stringify({ ok: false, error: parsedReset.error }), {
        status: parsedReset.status,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const body = parsedReset.data;

    const scope = String(body?.scope || "access");
    if (scope !== "access" && scope !== "traffic") {
      return new Response(JSON.stringify({ ok: false, error: "Unsupported reset scope" }), {
        status: 400,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    if (scope === "traffic") {
      const targetUid = String(body?.uid || "").trim();
      if (!targetUid) {
        return new Response(JSON.stringify({ ok: false, error: "Missing uid" }), {
          status: 400,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
        });
      }
      let cleared = [];
      if (hasAnyStorage(env)) {
        const monthKey = getCurrentMonthKey();
        const poolLookup = buildRelayPoolLookup(runtimeCfg.relayPoolsMeta);
        try {
          cleared = await resetTrafficStorage(env, {
            targetUid,
            monthKey,
            vmsMeta,
            relayPoolsMeta: runtimeCfg.relayPoolsMeta,
            poolLookup
          });
        } catch (err) {
          console.error("Admin traffic reset failed:", err);
          return new Response(JSON.stringify({ ok: false, error: "Storage temporarily unavailable" }), {
            status: 503,
            headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
          });
        }
      }
      return new Response(JSON.stringify({ ok: true, cleared }), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
      });
    }

    const target = String(body?.token || "");
    const targetHash = String(body?.token_hash || "");
    let cleared = [];
    if (hasAnyStorage(env)) {
      let resetRes;
      try {
        resetRes = await resetTokenAccessStorage(env, adminKey, {
          target,
          targetHash,
          whitelistMap,
          tokenHashSecret: tokenHashPepper || adminKey
        });
      } catch (err) {
        console.error("Admin access reset failed:", err);
        return new Response(JSON.stringify({ ok: false, error: "Storage temporarily unavailable" }), {
          status: 503,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
        });
      }
      if (!resetRes.ok) {
        return new Response(JSON.stringify({ ok: false, error: resetRes.error || "Unknown token" }), {
          status: 400,
          headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
        });
      }
      cleared = resetRes.cleared || [];
    }

    return new Response(JSON.stringify({ ok: true, cleared }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  if (path === "/admin/content") {
    const authErr = await requireAdminOrReject();
    if (authErr) return authErr;
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Admin-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    if (!hasAnyStorage(env)) {
      return new Response(JSON.stringify({ ok: false, error: "Storage binding unavailable" }), {
        status: 500,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    const parsedContent = await readJsonBodyLimited(request, 16384);
    if (!parsedContent.ok) {
      return new Response(JSON.stringify({ ok: false, error: parsedContent.error }), {
        status: parsedContent.status,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const body = parsedContent.data;
    const action = String(body?.action || "");

    let outcome = null;
    try {
      outcome = await mutatePortalDocWithCas(env, loadSiteContentWithMeta, saveSiteContent, (current) => {
        const nowMsContent = Date.now();
        const nowIso = new Date(nowMsContent).toISOString();
        const todayKey = getCurrentDateKey(nowMsContent);
        const resolveChangelogCreatedAt = (dateStr) => {
          if (/^\d{4}-\d{2}-\d{2}$/.test(dateStr) && dateStr < todayKey) {
            const backfilledMs = Date.parse(`${dateStr}T00:00:00+08:00`);
            if (Number.isFinite(backfilledMs)) {
              return new Date(backfilledMs).toISOString();
            }
          }
          return nowIso;
        };

        if (action === "save_announcement") {
          const levelRaw = String(body?.level ?? "info").trim().toLowerCase();
          current.announcement = {
            title: String(body?.title ?? "").trim().slice(0, 40) || "网站公告",
            level: ALLOWED_NOTICE_LEVELS.has(levelRaw) ? levelRaw : "info",
            content: String(body?.content ?? "").replace(/\r\n/g, "\n").trim().slice(0, 2000),
            updated_at: nowIso
          };
        } else if (action === "save_changelog_limit") {
          const lim = Number.parseInt(body?.changelog_limit, 10);
          if (!Number.isFinite(lim) || lim < 1 || lim > 10) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "展示条数需在 1-10 之间" }), {
                status: 400,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          current.changelog_limit = lim;
        } else if (action === "add_changelog") {
          const text = String(body?.text ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
          if (!text) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "更新内容不能为空" }), {
                status: 400,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          const rawDate = String(body?.date ?? "").trim();
          const date = /^\d{4}-\d{2}-\d{2}$/.test(rawDate) ? rawDate : todayKey;
          const tag = String(body?.tag ?? "更新").trim().slice(0, 12) || "更新";
          const id = "cl-" + nowMsContent.toString(36) + "-" + Math.random().toString(36).slice(2, 6);
          const newLog = { id, date, tag, text, created_at: resolveChangelogCreatedAt(date) };
          if (typeof body?.require_sub_refresh === "boolean") {
            newLog.require_sub_refresh = body.require_sub_refresh;
          }
          current.changelogs.unshift(newLog);
        } else if (action === "update_changelog") {
          const id = String(body?.id ?? "").trim();
          const idx = current.changelogs.findIndex(x => x.id === id);
          if (idx === -1) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "未找到对应日志条目" }), {
                status: 404,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          const text = String(body?.text ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
          if (!text) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "更新内容不能为空" }), {
                status: 400,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          const rawDate = String(body?.date ?? "").trim();
          const prevDate = String(current.changelogs[idx].date || "");
          const date = /^\d{4}-\d{2}-\d{2}$/.test(rawDate) ? rawDate : prevDate;
          const tag = String(body?.tag ?? "更新").trim().slice(0, 12) || "更新";
          const prevCreatedAt = String(current.changelogs[idx].created_at || "");
          const prevCreatedMs = Date.parse(prevCreatedAt);
          const hasFutureSkewOnPastDate = date < todayKey
            && Number.isFinite(prevCreatedMs)
            && getCurrentDateKey(prevCreatedMs) > date;
          const shouldRecalibrateCreatedAt = (date !== prevDate) || hasFutureSkewOnPastDate;
          const updatedLog = {
            ...current.changelogs[idx],
            date,
            tag,
            text,
            ...(shouldRecalibrateCreatedAt ? { created_at: resolveChangelogCreatedAt(date) } : {})
          };
          if (typeof body?.require_sub_refresh === "boolean") {
            updatedLog.require_sub_refresh = body.require_sub_refresh;
          }
          current.changelogs[idx] = updatedLog;
        } else if (action === "delete_changelog") {
          const id = String(body?.id ?? "").trim();
          const beforeLen = current.changelogs.length;
          current.changelogs = current.changelogs.filter(x => x.id !== id);
          if (current.changelogs.length === beforeLen) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "未找到对应日志条目" }), {
                status: 404,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
        } else {
          return {
            earlyResponse: new Response(JSON.stringify({ ok: false, error: "Unsupported action" }), {
              status: 400,
              headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
            })
          };
        }

        current.updated_at = nowIso;
        return { nextDoc: normalizeSiteContent(current) };
      });
    } catch (e) {
      console.error("/admin/content storage error:", e);
      return serviceUnavailable("存储读取或并发写入失败，请稍后重试");
    }
    if (outcome?.earlyResponse) return outcome.earlyResponse;

    return new Response(JSON.stringify({ ok: true, content: outcome.nextDoc }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  if (path === "/admin/feedback") {
    const authErr = await requireAdminOrReject();
    if (authErr) return authErr;
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Admin-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    if (!hasAnyStorage(env)) {
      return new Response(JSON.stringify({ ok: false, error: "Storage binding unavailable" }), {
        status: 500,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    const parsedAdminFb = await readJsonBodyLimited(request, 16384);
    if (!parsedAdminFb.ok) {
      return new Response(JSON.stringify({ ok: false, error: parsedAdminFb.error }), {
        status: parsedAdminFb.status,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const body = parsedAdminFb.data;
    const action = String(body?.action || "");

    let outcomeFb = null;
    try {
      outcomeFb = await mutatePortalDocWithCas(env, loadSiteFeedbackWithMeta, saveSiteFeedback, (currentFb) => {
        const nowIso = new Date().toISOString();
        if (action === "save_limit") {
          const lim = Number.parseInt(body?.display_limit, 10);
          if (!Number.isFinite(lim) || lim < 1 || lim > 8) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "展示条数需在 1-8 之间" }), {
                status: 400,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          currentFb.display_limit = lim;
        } else if (action === "update_feedback") {
          const id = String(body?.id ?? "").trim();
          const idx = currentFb.items.findIndex(x => x.id === id);
          if (idx === -1) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "未找到对应留言" }), {
                status: 404,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          const statRaw = String(body?.status ?? currentFb.items[idx].status).trim().toLowerCase();
          if (!ALLOWED_FB_STATUSES.has(statRaw)) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "无效的状态值" }), {
                status: 400,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
          const reply = String(body?.reply ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
          currentFb.items[idx] = {
            ...currentFb.items[idx],
            status: statRaw,
            reply,
            replied_at: reply ? nowIso : ""
          };
        } else if (action === "delete_feedback") {
          const id = String(body?.id ?? "").trim();
          const beforeLen = currentFb.items.length;
          currentFb.items = currentFb.items.filter(x => x.id !== id);
          if (currentFb.items.length === beforeLen) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "未找到对应留言" }), {
                status: 404,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
              })
            };
          }
        } else {
          return {
            earlyResponse: new Response(JSON.stringify({ ok: false, error: "Unsupported action" }), {
              status: 400,
              headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
            })
          };
        }

        currentFb.updated_at = nowIso;
        return { nextDoc: normalizeSiteFeedback(currentFb) };
      });
    } catch (e) {
      console.error("/admin/feedback storage error:", e);
      return serviceUnavailable("存储读取或并发写入失败，请稍后重试");
    }
    if (outcomeFb?.earlyResponse) return outcomeFb.earlyResponse;

    return new Response(JSON.stringify({ ok: true, feedback: outcomeFb.nextDoc }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  if (path === "/admin/logout") {
    const authErr = await requireAdminOrReject();
    if (authErr) return authErr;
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Admin-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    try {
      await revokeAdminSessionsNow(env, Date.now());
    } catch (err) {
      console.error("Admin logout revoke failed:", err);
      return new Response(JSON.stringify({ ok: false, error: "Storage temporarily unavailable" }), {
        status: 503,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
      });
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Set-Cookie": "admin_session=; Path=/admin; Max-Age=0; SameSite=Lax; Secure; HttpOnly"
      }
    });
  }

  if (path === "/admin/token-link") {
    const authErr = await requireAdminOrReject();
    if (authErr) return authErr;
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Admin-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const parsedLink = await readJsonBodyLimited(request, 4096);
    if (!parsedLink.ok) {
      return new Response(JSON.stringify({ ok: false, error: parsedLink.error }), {
        status: parsedLink.status,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const targetHash = String(parsedLink.data?.token_hash || "");
    let matchedTk = null;
    if (targetHash) {
      for (const tk of Object.keys(whitelistMap)) {
        const expectedHash = await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + tk);
        if (timingSafeEqualStr(targetHash, expectedHash)) {
          matchedTk = tk;
          break;
        }
      }
    }
    if (!matchedTk) {
      return new Response(JSON.stringify({ ok: false, error: "Unknown token" }), {
        status: 400,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    return new Response(JSON.stringify({ ok: true, url: `${url.origin}/?token=${encodeURIComponent(matchedTk)}` }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  if (path === "/admin") {
    const queryKey = url.searchParams.get("key");
    let authorized = false;
    let viaQuery = false;

    if (queryKey && adminKey && request.method === "GET") {
      const expectedKeyHash = await hmacSha256Hex(adminKey, "portal-admin-key-v2:" + adminKey);
      const queryHash = await hmacSha256Hex(adminKey, "portal-admin-key-v2:" + queryKey);
      if (timingSafeEqualStr(queryHash, expectedKeyHash)) {
        authorized = true;
        viaQuery = true;
      }
    } else if (!queryKey) {
      const st = await verifyAdminSession({ allowCachedHit: request.method === "HEAD" });
      if (st.storageError) {
        return serviceUnavailable("Admin session verification unavailable");
      }
      authorized = st.ok;
    }

    if (!authorized) {
      return new Response("404 Not Found", {
        status: 404,
        headers: {
          ...SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8"
        }
      });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }
      });
    }

    const reqMonth = (url.searchParams.get("month") || "").trim();
    if (viaQuery) {
      const ttlMs = 7 * 86400 * 1000;
      const { token: sessionToken } = await signAdminSessionToken(adminKey, Date.now(), ttlMs);
      const loc = MONTH_KEY_RE.test(reqMonth) ? `/admin?month=${encodeURIComponent(reqMonth)}` : "/admin";
      return new Response(null, {
        status: 302,
        headers: {
          ...SECURITY_HEADERS,
          "Location": loc,
          "Cache-Control": "no-store",
          "Set-Cookie": `admin_session=${sessionToken}; Path=/admin; Max-Age=604800; SameSite=Lax; Secure; HttpOnly`
        }
      });
    }

    if (request.method === "HEAD") {
      return new Response(null, {
        status: 200,
        headers: {
          ...HTML_SECURITY_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }

    const adminHtml = await renderAdminDashboard(url.origin, env, runtimeCfg, reqMonth);
    return new Response(adminHtml, {
      headers: {
        ...HTML_SECURITY_HEADERS,
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }

  // 2. 提取用户 Token（优先 URL query，其次 Cookie）
  const queryToken = url.searchParams.get("token");
  const rawCookieToken = getCookieValue(request.headers.get("Cookie"), "sub_token");
  let cookieToken = rawCookieToken;
  if (rawCookieToken) {
    try { cookieToken = decodeURIComponent(rawCookieToken); } catch (e) {}
  }
  const token = queryToken || cookieToken;

  if (!token || !Object.prototype.hasOwnProperty.call(whitelistMap, token)) {
    return new Response("404 Not Found", {
      status: 404,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8"
      }
    });
  }

  const isAdminUser = isAdminToken(token, accountsMap);

  // 轻量延迟探针端点（仅 Cookie/Token 鉴权，不触发 KV 写入）
  if (path === "/ping") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    return new Response("ok", {
      status: 200,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }

  // 千面之花静态引擎资源（受白名单 Cookie/Token 鉴权保护，支持强缓存按需懒加载，不写访问日志）
  if (path === "/assets/flora.css" || path === "/assets/flora.js") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const isCss = path === "/assets/flora.css";
    const body = request.method === "HEAD" ? null : (isCss ? getFloraAssetCss() : getFloraAssetJs());
    return new Response(body, {
      status: 200,
      headers: {
        ...SECURITY_HEADERS,
        "Content-Type": isCss ? "text/css; charset=utf-8" : "application/javascript; charset=utf-8",
        "Cache-Control": "private, max-age=31536000, immutable"
      }
    });
  }

  // Sing-box 客户端鉴权流式加速下载（零内存缓冲、零 D1/KV 读写、锁定 1.14.x 稳定线、仅白名单官方资产）
  if (path.startsWith(CLIENT_DOWNLOAD_PREFIX)) {
    return handleClientDownload(request, url, SECURITY_HEADERS);
  }

  // 白名单账号专属 UI 主题与「千面之花」视觉维度记忆接口（按 uid 落盘 D1 portal_kv_docs，零明文 Token）
  if (path === "/api/prefs") {
    const prefUserKey = resolveUserPrefKey(token, accountsMap, maskToken(token));
    if (request.method === "GET") {
      const prefsDoc = hasAnyStorage(env) ? await loadSiteUserPrefs(env) : { users: {}, updated_at: "" };
      return new Response(JSON.stringify({ ok: true, uid: prefUserKey, pref: getUserThemePref(prefsDoc, prefUserKey) }), {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
      });
    }
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "GET, POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Portal-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    if (!hasAnyStorage(env)) {
      return new Response(JSON.stringify({ ok: false, error: "Storage binding unavailable" }), {
        status: 500,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const parsedPref = await readJsonBodyLimited(request, 2048);
    if (!parsedPref.ok) {
      return new Response(JSON.stringify({ ok: false, error: parsedPref.error }), {
        status: parsedPref.status,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const body = parsedPref.data;
    if (body?.theme !== undefined && !ALLOWED_PORTAL_THEMES.has(String(body.theme).trim().toLowerCase())) {
      return new Response(JSON.stringify({ ok: false, error: "Unsupported theme" }), {
        status: 400,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    if (body?.dim !== undefined && !ALLOWED_FLORA_DIMS.has(String(body.dim).trim().toLowerCase())) {
      return new Response(JSON.stringify({ ok: false, error: "Unsupported flora dimension" }), {
        status: 400,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    let prefOutcome = null;
    try {
      prefOutcome = await mutatePortalDocWithCas(env, loadSiteUserPrefsWithMeta, saveSiteUserPrefs, (currentPrefs) => {
        const prevUserPref = getUserThemePref(currentPrefs, prefUserKey);
        const nowIso = new Date().toISOString();
        const nextSingle = {
          theme: body?.theme !== undefined ? String(body.theme).trim().toLowerCase() : prevUserPref.theme,
          dim: body?.dim !== undefined ? String(body.dim).trim().toLowerCase() : prevUserPref.dim,
          sound: typeof body?.sound === "boolean" ? body.sound : prevUserPref.sound,
          updated_at: nowIso
        };
        currentPrefs.users[prefUserKey] = nextSingle;
        currentPrefs.updated_at = nowIso;
        return { nextDoc: currentPrefs, nextSingle };
      });
    } catch (e) {
      console.error("/api/prefs storage error:", e);
      return serviceUnavailable("存储读取或并发写入失败，请稍后重试");
    }
    return new Response(JSON.stringify({ ok: true, uid: prefUserKey, pref: prefOutcome.nextSingle }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  // 白名单用户需求/分流/Bug 留言提交接口
  if (path === "/api/feedback") {
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...SECURITY_HEADERS, "Allow": "POST", "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    const reqOrigin = request.headers.get("Origin");
    if (request.headers.get("X-Portal-Action") !== "1" || reqOrigin !== url.origin) {
      return new Response("Forbidden", {
        status: 403,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }
      });
    }
    if (!hasAnyStorage(env)) {
      return new Response(JSON.stringify({ ok: false, error: "Storage binding unavailable" }), {
        status: 500,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    const parsedUserFb = await readJsonBodyLimited(request, 4096);
    if (!parsedUserFb.ok) {
      return new Response(JSON.stringify({ ok: false, error: parsedUserFb.error }), {
        status: parsedUserFb.status,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }
    const body = parsedUserFb.data;

    const text = String(body?.text ?? "").replace(/\s+/g, " ").trim().slice(0, 300);
    if (!text) {
      return new Response(JSON.stringify({ ok: false, error: "反馈内容不能为空" }), {
        status: 400,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    const catRaw = String(body?.category ?? "other").trim().toLowerCase();
    const category = ALLOWED_FB_CATEGORIES.has(catRaw) ? catRaw : "other";
    const platRaw = String(body?.platform ?? "all").trim().toLowerCase();
    const platform = ALLOWED_FB_PLATFORMS.has(platRaw) ? platRaw : "all";
    const accUid = String(accountsMap?.[token]?.uid || "");
    const authorUid = accUid || (isAdminUser ? "admin" : maskToken(token));
    const authorLabel = isAdminUser ? "管理员" : (accUid ? `专属授权 [${accUid}]` : "专属授权");

    let userFbOutcome = null;
    try {
      userFbOutcome = await mutatePortalDocWithCas(env, loadSiteFeedbackWithMeta, saveSiteFeedback, (currentFb) => {
        const nowMs = Date.now();
        const lastByUser = currentFb.items.find(x => x.author_uid === authorUid);
        if (lastByUser) {
          const lastTs = Date.parse(lastByUser.created_at || "") || 0;
          if (lastTs > 0 && (nowMs - lastTs) < 30000) {
            return {
              earlyResponse: new Response(JSON.stringify({ ok: false, error: "提交过于频繁，请 30 秒后再试" }), {
                status: 429,
                headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
              })
            };
          }
        }

        const nowIso = new Date(nowMs).toISOString();
        const newItem = {
          id: "fb-" + nowMs.toString(36) + "-" + Math.random().toString(36).slice(2, 6),
          category,
          platform,
          author: authorLabel,
          author_uid: authorUid,
          text,
          status: "open",
          reply: "",
          created_at: nowIso,
          replied_at: ""
        };
        currentFb.items.unshift(newItem);
        // 限制单账号在队列中最多保留 15 条，防止恶意刷屏把其他用户留言挤出 60 条上限
        let sameAuthorCnt = 0;
        currentFb.items = currentFb.items.filter(x => {
          if (x.author_uid !== authorUid) return true;
          sameAuthorCnt++;
          return sameAuthorCnt <= 15;
        });
        currentFb.updated_at = nowIso;
        return { nextDoc: normalizeSiteFeedback(currentFb) };
      });
    } catch (e) {
      console.error("/api/feedback storage error:", e);
      return serviceUnavailable("存储读取或并发写入失败，请稍后重试");
    }
    if (userFbOutcome?.earlyResponse) return userFbOutcome.earlyResponse;

    return new Response(JSON.stringify({ ok: true, feedback: toPublicSiteFeedback(userFbOutcome.nextDoc) }), {
      status: 200,
      headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { ...SECURITY_HEADERS, "Allow": "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }
    });
  }

  // 控制台 UI 首次携带 ?token= 访问时，先 302 种下 HttpOnly Cookie 重定向至 /（由落地 GET / 记录一次 KV，消除 302 双重 KV 读取）
  if ((path === "/" || path === "/index.html") && queryToken) {
    return new Response(null, {
      status: 302,
      headers: {
        ...SECURITY_HEADERS,
        "Location": "/",
        "Cache-Control": "no-store",
        "Set-Cookie": `sub_token=${encodeURIComponent(token)}; Path=/; Max-Age=2592000; SameSite=Lax; Secure; HttpOnly`
      }
    });
  }

  const accessHashSecret = tokenHashPepper || adminKey;
  const scheduleRecord = () => {
    if (request.method !== "GET") return;
    if (ctx && ctx.waitUntil) {
      ctx.waitUntil(recordAccess(token, request, path, env, accessHashSecret));
    } else {
      recordAccess(token, request, path, env, accessHashSecret);
    }
  };

  const userNodes = resolveNodesForToken(nodes, token, accountsMap, isAdminUser);
  const directBypassNodes = isAdminUser ? nodes : userNodes;
  const userHasPoolNodes = userNodes.some(n => Boolean(n?.pool));
  const loadPoolStatsIfNeeded = () => (userHasPoolNodes ? computeRelayPoolStats(env, runtimeCfg) : Promise.resolve({}));

  // 3. Base64 通用订阅源（v2rayN/NekoBox 下发纯直连；识别 Shadowrocket UA 自动输出含 dialer-proxy 链式中转 YAML，支持 ?format=base64 强制直连）
  if (path === "/sub.txt") {
    scheduleRecord();
    const ua = request.headers.get("user-agent") || "";
    const forceFormat = (url.searchParams.get("format") || "").toLowerCase();
    if (forceFormat !== "base64" && /shadowrocket/i.test(ua)) {
      const poolStats = await loadPoolStatsIfNeeded();
      const srYaml = generateShadowrocketYaml(userNodes, poolStats);
      return new Response(srYaml, {
        headers: buildSubscriptionHeaders("私有极速网关", "sub-shadowrocket.yaml", "text/yaml; charset=utf-8", { "Vary": "User-Agent" })
      });
    }
    const links = getDirectUriLinks(userNodes).join("\n") + "\n";
    const b64 = utf8ToBase64(links);
    return new Response(b64, {
      headers: buildSubscriptionHeaders("私有极速网关", "sub.txt", "text/plain; charset=utf-8", { "Vary": "User-Agent" })
    });
  }

  // 3b. Shadowrocket (小火箭) 专属原生 proxies YAML 订阅源（含 Hy2 跳跃 + dialer-proxy 链式中转，不覆写本地规则）
  if (path === "/shadowrocket.yaml") {
    scheduleRecord();
    const poolStats = await loadPoolStatsIfNeeded();
    const srYaml = generateShadowrocketYaml(userNodes, poolStats);
    return new Response(srYaml, {
      headers: buildSubscriptionHeaders("私有极速网关", "shadowrocket.yaml", "text/yaml; charset=utf-8")
    });
  }

  // 4. Sing-box 订阅源 (JSON，支持 ?mode=server 输出服务器纯 IPv4 tun0 安全模式；桌面/服务器 UA 自动注入防加密 BT 进程规则，移动端 SFI/SFA 零 process_name)
  if (path === "/sing-box.json") {
    scheduleRecord();
    const modeParam = (url.searchParams.get("mode") || "").toLowerCase();
    const isServerSafe = modeParam === "server" || modeParam === "linux-server";
    const reqUa = request.headers.get("user-agent") || "";
    const enableProcessRules = isDesktopSingboxRequest(reqUa, url.searchParams, isServerSafe);
    const latestClientVersion = isServerSafe ? "" : (getCachedSingboxVersionInfo().version || "");
    const json = generateSingboxJson(userNodes, {}, {
      serverSafe: isServerSafe,
      enableProcessRules,
      directBypassNodes,
      userAgent: reqUa,
      latestClientVersion
    });
    const profileTitle = isServerSafe ? "私有极速网关·Server" : "私有极速网关";
    return new Response(json, {
      headers: buildSubscriptionHeaders(profileTitle, "sing-box.json", "application/json; charset=utf-8", { "Vary": "User-Agent" })
    });
  }

  // 4b. Sing-box 全局无分流接管订阅源 (JSON，前后端均锁定仅管理员身份可访问；鉴权拒绝不写 KV)
  if (path === "/sing-box-global.json") {
    if (!isAdminUser) {
      return new Response("404 Not Found", {
        status: 404,
        headers: {
          ...SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8"
        }
      });
    }
    scheduleRecord();
    const modeParam = (url.searchParams.get("mode") || "").toLowerCase();
    const isServerSafe = modeParam === "server" || modeParam === "linux-server";
    const enableProcessRules = isDesktopSingboxRequest(request.headers.get("user-agent") || "", url.searchParams, isServerSafe);
    const json = generateSingboxGlobalJson(userNodes, {}, { serverSafe: isServerSafe, enableProcessRules, directBypassNodes });
    return new Response(json, {
      headers: buildSubscriptionHeaders("私有网关·全局接管", "sing-box-global.json", "application/json; charset=utf-8", { "Vary": "User-Agent" })
    });
  }

  // 5. Clash 订阅源 (YAML)
  if (path === "/clash.yaml") {
    scheduleRecord();
    const poolStats = await loadPoolStatsIfNeeded();
    const yaml = generateClashYaml(userNodes, poolStats, { directBypassNodes });
    return new Response(yaml, {
      headers: buildSubscriptionHeaders("私有极速网关", "clash.yaml", "application/yaml; charset=utf-8")
    });
  }

  // 6. 控制台 UI（已通过 HttpOnly Cookie 鉴权）
  if (request.method === "HEAD") {
    return new Response(null, {
      status: 200,
      headers: {
        ...HTML_SECURITY_HEADERS,
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache, no-store, must-revalidate"
      }
    });
  }
  scheduleRecord();
  const prefUserKey = resolveUserPrefKey(token, accountsMap, maskToken(token));
  const [poolStats, siteDocs] = await Promise.all([
    loadPoolStatsIfNeeded(),
    hasAnyStorage(env)
      ? loadPortalDocsBatch(env, [SITE_CONTENT_KV_KEY, SITE_FEEDBACK_KV_KEY, SITE_USER_PREFS_KV_KEY]).catch(() => ({}))
      : Promise.resolve({})
  ]);
  const rawContent = siteDocs?.[SITE_CONTENT_KV_KEY];
  const rawFeedback = siteDocs?.[SITE_FEEDBACK_KV_KEY];
  const rawUserPrefs = siteDocs?.[SITE_USER_PREFS_KV_KEY];
  const siteContent = (rawContent && typeof rawContent === "object")
    ? normalizeSiteContent(rawContent)
    : getDefaultSiteContent();
  const siteFeedback = (rawFeedback && typeof rawFeedback === "object")
    ? normalizeSiteFeedback(rawFeedback)
    : getDefaultSiteFeedback();
  const siteUserPrefs = (rawUserPrefs && typeof rawUserPrefs === "object")
    ? normalizeSiteUserPrefs(rawUserPrefs)
    : { users: {}, updated_at: "" };
  const userPref = getUserThemePref(siteUserPrefs, prefUserKey);
  if (shouldRefreshSingboxVersionCache() && ctx && ctx.waitUntil) {
    ctx.waitUntil(resolveSingboxClientVersion().catch(() => {}));
  }
  const clientVersionInfo = getCachedSingboxVersionInfo();
  const html = renderHtml(token, url.origin, request, runtimeCfg, poolStats, siteContent, siteFeedback, userPref, clientVersionInfo);
  return new Response(html, {
    headers: {
      ...HTML_SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache, no-store, must-revalidate"
    }
  });
}
