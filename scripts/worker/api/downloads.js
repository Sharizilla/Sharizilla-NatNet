const SINGBOX_REPO = "SagerNet/sing-box";
const SINGBOX_SUPPORTED_MINOR = "1.14";
const SINGBOX_FALLBACK_VERSION = "1.14.12";
const SINGBOX_VERSION_CACHE_TTL_MS = 6 * 3600 * 1000;
const SINGBOX_ERROR_CACHE_TTL_MS = 10 * 60 * 1000;
const SINGBOX_VERSION_PROBE_TIMEOUT_MS = 2500;
const SINGBOX_DOWNLOAD_BASE = `https://github.com/${SINGBOX_REPO}/releases/download`;
const SINGBOX_LATEST_RELEASE_URL = `https://github.com/${SINGBOX_REPO}/releases/latest`;
const SINGBOX_RELEASES_PAGE_URL = `https://github.com/${SINGBOX_REPO}/releases`;

const STABLE_VERSION_RE = /^v?(\d+)\.(\d+)\.(\d+)$/;
const TAG_LOCATION_RE = /\/releases\/tag\/([^/?#]+)/i;

const CLIENT_DOWNLOAD_TARGETS = Object.freeze({
  "win-x64": Object.freeze({
    id: "win-x64",
    label: "Windows (x64)",
    approxSize: "约 126 MB",
    recommended: true,
    filename: (v) => `SFW-${v}-x64.exe`
  }),
  "win-arm64": Object.freeze({
    id: "win-arm64",
    label: "Windows (ARM64)",
    approxSize: "约 119 MB",
    recommended: false,
    filename: (v) => `SFW-${v}-arm64.exe`
  }),
  "android-arm64": Object.freeze({
    id: "android-arm64",
    label: "Android (arm64-v8a)",
    approxSize: "约 36 MB",
    recommended: true,
    filename: (v) => `SFA-${v}-arm64-v8a.apk`
  }),
  "android-universal": Object.freeze({
    id: "android-universal",
    label: "Android (通用版)",
    approxSize: "约 125 MB",
    recommended: false,
    filename: (v) => `SFA-${v}-universal.apk`
  }),
  "macos-apple": Object.freeze({
    id: "macos-apple",
    label: "macOS (Apple 芯片)",
    approxSize: "约 47 MB",
    recommended: false,
    filename: (v) => `SFM-${v}-Apple.pkg`
  }),
  "macos-intel": Object.freeze({
    id: "macos-intel",
    label: "macOS (Intel)",
    approxSize: "约 55 MB",
    recommended: false,
    filename: (v) => `SFM-${v}-Intel.pkg`
  })
});

const CLIENT_DOWNLOAD_PREFIX = "/download/sing-box/";
const CLIENT_DOWNLOAD_PATHS = Object.freeze(
  Object.keys(CLIENT_DOWNLOAD_TARGETS).map((id) => `${CLIENT_DOWNLOAD_PREFIX}${id}`)
);

let _versionCache = null;

function clearSingboxVersionCache() {
  _versionCache = null;
}

function getFallbackSingboxVersionInfo() {
  return {
    version: SINGBOX_FALLBACK_VERSION,
    supportedMinor: SINGBOX_SUPPORTED_MINOR,
    source: "fallback",
    guarded: false,
    upstreamVersion: "",
    checkedAtMs: 0
  };
}

function getCachedSingboxVersionInfo(nowMs = Date.now()) {
  if (!_versionCache) return getFallbackSingboxVersionInfo();
  return { ..._versionCache.info };
}

function _parseStableSemver(rawTag) {
  const m = STABLE_VERSION_RE.exec(String(rawTag || "").trim());
  if (!m) return null;
  const major = m[1];
  const minor = m[2];
  const patch = m[3];
  return {
    version: `${major}.${minor}.${patch}`,
    minorLine: `${major}.${minor}`
  };
}

function _extractTagFromLocation(locationHeader) {
  const loc = String(locationHeader || "").trim();
  if (!loc) return "";
  const m = TAG_LOCATION_RE.exec(loc);
  if (!m) return "";
  try {
    return decodeURIComponent(m[1]).trim();
  } catch (e) {
    return m[1].trim();
  }
}

async function _fetchWithOptionalTimeout(fetchImpl, url, init, timeoutMs) {
  if (!timeoutMs || typeof AbortController === "undefined") {
    return fetchImpl(url, init);
  }
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: ac.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function resolveSingboxClientVersion({
  fetchImpl = fetch,
  nowMs = Date.now(),
  bypassCache = false
} = {}) {
  if (!bypassCache && _versionCache && nowMs < _versionCache.expiresAtMs) {
    return { ..._versionCache.info };
  }

  let info = null;
  let ttlMs = SINGBOX_VERSION_CACHE_TTL_MS;

  try {
    let resp = await _fetchWithOptionalTimeout(
      fetchImpl,
      SINGBOX_LATEST_RELEASE_URL,
      {
        method: "HEAD",
        redirect: "manual",
        headers: { "User-Agent": "sub-portal/1.0" }
      },
      SINGBOX_VERSION_PROBE_TIMEOUT_MS
    );
    if (resp && (resp.status === 405 || resp.status === 403)) {
      resp = await _fetchWithOptionalTimeout(
        fetchImpl,
        SINGBOX_LATEST_RELEASE_URL,
        {
          method: "GET",
          redirect: "manual",
          headers: { "User-Agent": "sub-portal/1.0" }
        },
        SINGBOX_VERSION_PROBE_TIMEOUT_MS
      );
      if (resp && resp.body && typeof resp.body.cancel === "function") {
        resp.body.cancel().catch(() => {});
      }
    }
    const rawTag = _extractTagFromLocation(resp?.headers?.get("location") || resp?.headers?.get("Location") || "");
    const parsed = _parseStableSemver(rawTag);
    if (parsed) {
      if (parsed.minorLine === SINGBOX_SUPPORTED_MINOR) {
        info = {
          version: parsed.version,
          supportedMinor: SINGBOX_SUPPORTED_MINOR,
          source: "github_latest",
          guarded: false,
          upstreamVersion: parsed.version,
          checkedAtMs: nowMs
        };
      } else {
        info = {
          version: SINGBOX_FALLBACK_VERSION,
          supportedMinor: SINGBOX_SUPPORTED_MINOR,
          source: "minor_guard_fallback",
          guarded: true,
          upstreamVersion: parsed.version,
          checkedAtMs: nowMs
        };
      }
    }
  } catch (e) {
    info = null;
  }

  if (!info) {
    info = {
      ...getFallbackSingboxVersionInfo(),
      checkedAtMs: nowMs
    };
    ttlMs = SINGBOX_ERROR_CACHE_TTL_MS;
  }

  _versionCache = {
    info,
    expiresAtMs: nowMs + ttlMs
  };
  return { ...info };
}

function buildClientDownloadEntries(versionInfo = null) {
  const info = versionInfo && versionInfo.version ? versionInfo : getFallbackSingboxVersionInfo();
  const ver = String(info.version);
  const out = {};
  for (const [id, spec] of Object.entries(CLIENT_DOWNLOAD_TARGETS)) {
    const filename = spec.filename(ver);
    out[id] = {
      id,
      label: spec.label,
      filename,
      approxSize: spec.approxSize,
      recommended: spec.recommended,
      proxyPath: `${CLIENT_DOWNLOAD_PREFIX}${id}`,
      githubUrl: `${SINGBOX_DOWNLOAD_BASE}/v${encodeURIComponent(ver)}/${encodeURIComponent(filename)}`
    };
  }
  return out;
}

function shouldRefreshSingboxVersionCache(nowMs = Date.now()) {
  return !_versionCache || nowMs >= _versionCache.expiresAtMs;
}

async function handleClientDownload(request, url, securityHeaders = {}, { fetchImpl = fetch, nowMs = Date.now() } = {}) {
  const pathname = url.pathname;
  if (!pathname.startsWith(CLIENT_DOWNLOAD_PREFIX)) {
    return new Response("404 Not Found", {
      status: 404,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" }
    });
  }
  const targetId = pathname.slice(CLIENT_DOWNLOAD_PREFIX.length);
  if (!Object.prototype.hasOwnProperty.call(CLIENT_DOWNLOAD_TARGETS, targetId)) {
    return new Response("404 Not Found", {
      status: 404,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" }
    });
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { ...securityHeaders, "Allow": "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }
    });
  }

  const target = CLIENT_DOWNLOAD_TARGETS[targetId];
  const versionInfo = await resolveSingboxClientVersion({ fetchImpl, nowMs });
  const filename = target.filename(versionInfo.version);
  const upstreamUrl = `${SINGBOX_DOWNLOAD_BASE}/v${encodeURIComponent(versionInfo.version)}/${encodeURIComponent(filename)}`;

  const upHeaders = {
    "User-Agent": "Mozilla/5.0 (compatible; sub-portal-dl/1.0)",
    "Accept": "*/*"
  };
  const reqRange = request.headers.get("Range");
  if (reqRange) upHeaders["Range"] = reqRange;
  const reqIfRange = request.headers.get("If-Range");
  if (reqIfRange) upHeaders["If-Range"] = reqIfRange;

  let upstreamResp;
  try {
    upstreamResp = await fetchImpl(upstreamUrl, {
      method: request.method,
      redirect: "follow",
      headers: upHeaders
    });
  } catch (e) {
    return new Response(
      `Upstream GitHub Release unavailable. Please retry or use the official GitHub link: ${upstreamUrl}\n`,
      {
        status: 502,
        headers: {
          ...securityHeaders,
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store"
        }
      }
    );
  }

  const st = upstreamResp?.status || 0;
  if (st !== 200 && st !== 206 && st !== 304 && st !== 416) {
    if (upstreamResp?.body && typeof upstreamResp.body.cancel === "function") {
      upstreamResp.body.cancel().catch(() => {});
    }
    return new Response(
      `Upstream returned HTTP ${st}. Please use the official GitHub link: ${upstreamUrl}\n`,
      {
        status: 502,
        headers: {
          ...securityHeaders,
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store"
        }
      }
    );
  }

  const respHeaders = {
    ...securityHeaders,
    "Content-Type": upstreamResp.headers.get("Content-Type") || "application/octet-stream",
    "Content-Disposition": `attachment; filename="${filename}"`,
    "Cache-Control": "private, no-store",
    "X-Singbox-Version": versionInfo.version,
    "X-Singbox-Source": versionInfo.source
  };
  for (const h of ["Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified"]) {
    const val = upstreamResp.headers.get(h);
    if (val) respHeaders[h] = val;
  }

  return new Response((request.method === "HEAD" || st === 304) ? null : upstreamResp.body, {
    status: st,
    headers: respHeaders
  });
}

export {
  SINGBOX_REPO,
  SINGBOX_SUPPORTED_MINOR,
  SINGBOX_FALLBACK_VERSION,
  SINGBOX_RELEASES_PAGE_URL,
  CLIENT_DOWNLOAD_TARGETS,
  CLIENT_DOWNLOAD_PREFIX,
  CLIENT_DOWNLOAD_PATHS,
  clearSingboxVersionCache,
  getFallbackSingboxVersionInfo,
  getCachedSingboxVersionInfo,
  shouldRefreshSingboxVersionCache,
  resolveSingboxClientVersion,
  buildClientDownloadEntries,
  handleClientDownload
};
