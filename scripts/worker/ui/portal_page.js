import { resolveNodesForToken } from "../config.js";
import {
  escapeHtml,
  isAdminToken,
  toUrlSafeBase64,
  safeJsonForScript
} from "../security.js";
import { formatTrafficBytes } from "../time_utils.js";
import { formatSingleNodeLink } from "../subs/uri.js";
import { partitionNodeGroups } from "../subs/grouping.js";
import { normalizeSiteContent, toPublicSiteFeedback, normalizeSingleUserPref } from "../api/content.js";
import {
  SINGBOX_RELEASES_PAGE_URL,
  getFallbackSingboxVersionInfo,
  buildClientDownloadEntries
} from "../api/downloads.js";
import { countNodePorts, buildTopologyData } from "./topology.js";
import {
  FLORA_ASSET_VERSION,
  buildFloraBaseCss,
  buildFloraHudHtml,
  buildFloraLoaderStubScript
} from "./flora_theme.js";

function renderPoolQuotaSectionHtml(poolStats = {}) {
  const pools = Object.values(poolStats || {});
  if (pools.length === 0) return "";
  const cards = pools.map(p => {
    const pct = Math.max(0, Math.min(100, Number(p.pct || 0)));
    const barColor = pct >= 90 ? "#ef4444" : (pct >= 70 ? "#f59e0b" : "#10b981");
    const isOver = Number(p.usedBytes || 0) > Number(p.quotaBytes || 0);
    const remainText = isOver
      ? `已超额 +${escapeHtml(formatTrafficBytes(Number(p.usedBytes) - Number(p.quotaBytes)))}`
      : `剩余 ${escapeHtml(formatTrafficBytes(p.remainBytes))}`;
    return `
      <div class="sub-box" style="margin-bottom:1.25rem;padding:1rem 1.25rem;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.55rem;">
          <div style="display:flex;align-items:center;gap:0.5rem;">
            <strong style="font-size:0.96rem;color:#f8fafc;">🌐 ${escapeHtml(p.label)}共享流量池</strong>
            <span class="sub-tag tag-plat">每月 ${escapeHtml(p.resetDay)} 号重置 (CST)</span>
          </div>
          <div style="font-size:0.88rem;font-weight:700;color:${isOver ? '#f87171' : '#34d399'};">
            ${remainText} <span style="color:#94a3b8;font-weight:500;">/ ${escapeHtml(p.quotaGb)} GB</span>
          </div>
        </div>
        <div style="width:100%;height:8px;background:#0f172a;border-radius:999px;overflow:hidden;border:1px solid #334155;">
          <div style="width:${pct.toFixed(1)}%;height:100%;background:${barColor};transition:width 0.3s;"></div>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:0.45rem;font-size:0.78rem;color:#94a3b8;">
          <span>本月已用 ${escapeHtml(formatTrafficBytes(p.usedBytes))} (${Number(p.pct || 0).toFixed(1)}%) · 全站账号共用</span>
          <span>${p.updatedAt ? `更新: ${escapeHtml(new Date(p.updatedAt).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" }))}` : "尚无消耗记录"}</span>
        </div>
      </div>`;
  }).join("");
  return cards;
}

function renderHtml(token, origin, request, runtimeCfg, poolStats = {}, siteContent = null, siteFeedback = null, userPref = null, clientVersionInfo = null) {
  const resolvedPref = normalizeSingleUserPref(userPref);
  const resolvedClientVer = (clientVersionInfo && clientVersionInfo.version) ? clientVersionInfo : getFallbackSingboxVersionInfo();
  const dlEntries = buildClientDownloadEntries(resolvedClientVer);
  const dlWin = dlEntries["win-x64"];
  const dlWinArm = dlEntries["win-arm64"];
  const dlAndroid = dlEntries["android-arm64"];
  const dlAndroidUni = dlEntries["android-universal"];
  const dlMacApple = dlEntries["macos-apple"];
  const dlMacIntel = dlEntries["macos-intel"];
  const dlGuardNote = resolvedClientVer.guarded && resolvedClientVer.upstreamVersion
    ? ` · 上游已出 v${escapeHtml(resolvedClientVer.upstreamVersion)}，为防订阅语法不兼容暂锁 v${escapeHtml(resolvedClientVer.version)}`
    : "";
  const { whitelistMap, accountsMap } = runtimeCfg;
  const identity = whitelistMap[token] || "专属授权";
  const isAdminUser = isAdminToken(token, accountsMap);
  const nodes = resolveNodesForToken(runtimeCfg.nodes, token, accountsMap, isAdminUser);
  const encToken = encodeURIComponent(token);
  const rawSubUrl = `${origin}/sub.txt?token=${encToken}`;
  const shadowrocketUrl = `${origin}/shadowrocket.yaml?token=${encToken}`;
  const singboxUrl = `${origin}/sing-box.json?token=${encToken}`;
  const singboxGlobalUrl = `${origin}/sing-box-global.json?token=${encToken}`;
  const clashUrl = `${origin}/clash.yaml?token=${encToken}`;
  const singboxDeepLink = `sing-box://import-remote-profile?url=${encodeURIComponent(singboxUrl)}#${encodeURIComponent("私有极速网关")}`;
  const singboxGlobalDeepLink = `sing-box://import-remote-profile?url=${encodeURIComponent(singboxGlobalUrl)}#${encodeURIComponent("私有网关·全局接管")}`;
  const clashDeepLink = `clash://install-config?url=${encodeURIComponent(clashUrl)}&name=${encodeURIComponent("私有极速网关")}`;
  const shadowrocketDeepLink = `shadowrocket://add/sub://${toUrlSafeBase64(shadowrocketUrl)}?remark=${encodeURIComponent("私有极速网关")}`;

  let cards = "";
  let totalHopPorts = 0;
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    const link = formatSingleNodeLink(n);
    const portCount = countNodePorts(n);
    if (!n.detour && !n.pool) totalHopPorts += portCount;
    const isWarp = /warp/i.test(String(n.title || "") + " " + String(n.id || ""));
    const hasBrutal = Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0;
    const ccLabel = hasBrutal ? `Brutal ${Number(n.up_mbps)}/${Number(n.down_mbps)}M` : "原生 BBR";
    const badgeText = String(n.type || "vless").toUpperCase() + (
      n.pool
        ? ` (${portCount}端口跳跃 · 服务端落地)`
        : (portCount > 1
          ? ` (${portCount}端口跳跃 · ${ccLabel})`
          : (n.detour
            ? (isWarp ? " (海外中转 · Zero Trust WARP)" : (n.type === "hysteria2" ? ` (海外链式 · Hy2 ${ccLabel})` : (n.type === "anytls" ? " (海外链式 · AnyTLS)" : " (海外链式中转)")))
            : (n.type === "hysteria2" ? ` (${ccLabel})` : (n.type === "anytls" ? " (TLS 1.3 · ML-KEM)" : " (Reality)"))))
    );
    const actionHtml = link
      ? `<button class="btn btn-outline" data-copy="${escapeHtml(link)}" onclick="copyText(this.dataset.copy, this)">复制单节点链接</button>`
      : `<span style="color:#94a3b8;font-size:0.8rem;">💡 跨国链式中转：请使用上方 Sing-box、Clash 或 Shadowrocket 订阅自动加载（前置：${escapeHtml(n.detour)}）</span>`;
    cards += `
      <div class="card">
        <div class="card-header">
          <span class="badge badge-sub">${escapeHtml(n.title)}</span>
          <span class="badge" style="background:#e0f2fe;color:#0369a1;">${escapeHtml(badgeText)}</span>
        </div>
        <div class="card-body">
          <div class="field">
            <span class="label">服务器节点:</span>
            <span class="val">${escapeHtml(n.server)}:${escapeHtml(n.ports || n.port)}</span>
          </div>
          <div class="field">
            <span class="label">伪装域名 / SNI:</span>
            <span class="val">${escapeHtml(n.sni)}</span>
          </div>
          <div class="actions">
            ${actionHtml}
          </div>
        </div>
      </div>
    `;
  }

  const clientIp = request?.headers?.get("cf-connecting-ip") || "127.0.0.1";
  const clientCountry = request?.headers?.get("cf-ipcountry") || "CN";
  const clientCity = request?.cf?.city || request?.headers?.get("cf-ipcity") || "中国";
  const clientLat = Number(request?.cf?.latitude) || 31.23;
  const clientLon = Number(request?.cf?.longitude) || 121.47;
  const clientInfoObj = {
    ip: clientIp,
    country: clientCountry,
    city: clientCity,
    lat: clientLat,
    lon: clientLon
  };
  const topoPayload = buildTopologyData(clientInfoObj, nodes);
  const { primaryNodes: htmlPrimaryNodes, groups: htmlGroups } = partitionNodeGroups(nodes, poolStats);
  const primaryNodeTags = htmlPrimaryNodes.map(n => n.title);
  const groupNodeTags = htmlGroups.map(g => g.groupName);
  const defaultGlobalTag = primaryNodeTags.find(t => /warp/i.test(String(t || "")))
    || primaryNodeTags[0]
    || groupNodeTags[0]
    || "direct";
  const visiblePoolIds = new Set(nodes.map(n => n?.pool).filter(Boolean));
  const visiblePoolStats = {};
  for (const [pid, pst] of Object.entries(poolStats || {})) {
    if (visiblePoolIds.has(pid)) visiblePoolStats[pid] = pst;
  }
  const poolQuotaSectionHtml = renderPoolQuotaSectionHtml(visiblePoolStats);
  const singboxGlobalItemHtml = isAdminUser ? `
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Sing-box 全局接管</h3>
            <span class="sub-tag tag-admin">仅管理员</span>
            <span class="sub-tag tag-plat">无分流 · 零 CN 泄露</span>
          </div>
          <p>默认选中 ${escapeHtml(defaultGlobalTag)} · 仅保留私网与控制面直连 · 适合敏感场景与免规则集应急</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(singboxGlobalDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(singboxGlobalUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Sing-box 全局接管" data-qr-url="${escapeHtml(singboxGlobalUrl)}" data-qr-deep="${escapeHtml(singboxGlobalDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>` : "";
  const legendItemsHtml = topoPayload.mapLinks.map(lk =>
    `<span class="leg-item"><span class="leg-line" style="background:${escapeHtml(lk.color)};box-shadow:0 0 8px ${escapeHtml(lk.color)};"></span> ${escapeHtml(lk.label)}</span>`
  ).join("");

  const resolvedContent = normalizeSiteContent(siteContent);
  const ann = resolvedContent.announcement;
  const levelBadgeMap = {
    info: { cls: "lvl-info", label: "通知" },
    success: { cls: "lvl-success", label: "正常" },
    warn: { cls: "lvl-warn", label: "提醒" },
    danger: { cls: "lvl-danger", label: "重要" }
  };
  const annBadge = levelBadgeMap[ann.level] || levelBadgeMap.info;
  const annUpdatedStr = ann.updated_at
    ? new Date(ann.updated_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }).replace(/\//g, "-")
    : "";
  const annBodyHtml = ann.content
    ? `<div class="notice-body">${escapeHtml(ann.content)}</div>`
    : `<div class="notice-body notice-empty">暂无公告内容</div>`;
  const allLogs = resolvedContent.changelogs || [];
  const shownLogs = allLogs.slice(0, resolvedContent.changelog_limit || 4);
  const logCountLabel = allLogs.length > shownLogs.length
    ? `最新 ${shownLogs.length} / ${allLogs.length} 条`
    : `最新 ${shownLogs.length} 条`;
  const getLogTagClass = (tag) => {
    const t = String(tag || "");
    if (/新增|上线|feat/i.test(t)) return "log-tag-add";
    if (/优化|升级|perf|improve/i.test(t)) return "log-tag-opt";
    if (/修复|fix/i.test(t)) return "log-tag-fix";
    if (/维护|重要|告警|warn/i.test(t)) return "log-tag-warn";
    return "log-tag-def";
  };
  const logsHtml = shownLogs.length > 0
    ? shownLogs.map(item => `
        <li class="changelog-item">
          <span class="changelog-date">${escapeHtml(item.date)}</span>
          <span class="changelog-tag ${getLogTagClass(item.tag)}">${escapeHtml(item.tag || "更新")}</span>
          <span class="changelog-text">${escapeHtml(item.text)}</span>
        </li>`).join("")
    : `<div class="notice-empty">暂无更新记录</div>`;

  const publicFeedback = toPublicSiteFeedback(siteFeedback);
  const fbItems = publicFeedback.items || [];
  const fbShown = fbItems.slice(0, publicFeedback.display_limit || 3);
  const fbCatMeta = {
    node: { label: "节点需求", cls: "fb-cat-node" },
    rule: { label: "分流优化", cls: "fb-cat-rule" },
    bug: { label: "Bug反馈", cls: "fb-cat-bug" },
    other: { label: "其他建议", cls: "fb-cat-other" }
  };
  const fbStatMeta = {
    open: { label: "待处理", cls: "fb-st-open" },
    progress: { label: "处理中", cls: "fb-st-progress" },
    adopted: { label: "已采纳", cls: "fb-st-adopted" },
    done: { label: "已解决", cls: "fb-st-done" },
    closed: { label: "暂不处理", cls: "fb-st-closed" }
  };
  const fbPlatMeta = { all: "通用", ios: "iOS", android: "Android", windows: "Windows", macos: "macOS" };
  const formatFbDate = (iso, shortOnly = false) => {
    if (!iso) return "";
    try {
      const ms = Date.parse(iso);
      if (!Number.isFinite(ms)) return "";
      const cst = new Date(ms + 8 * 3600 * 1000);
      const y = cst.getUTCFullYear();
      const m = String(cst.getUTCMonth() + 1).padStart(2, "0");
      const d = String(cst.getUTCDate()).padStart(2, "0");
      if (shortOnly) return `${m}-${d}`;
      const hh = String(cst.getUTCHours()).padStart(2, "0");
      const mm = String(cst.getUTCMinutes()).padStart(2, "0");
      return `${y}-${m}-${d} ${hh}:${mm}`;
    } catch (e) {
      return "";
    }
  };
  const fbCardListHtml = fbShown.length > 0
    ? fbShown.map(it => {
        const cm = fbCatMeta[it.category] || fbCatMeta.other;
        const sm = fbStatMeta[it.status] || fbStatMeta.open;
        const dm = formatFbDate(it.created_at, true);
        const replyHtml = it.reply
          ? `<div class="fb-reply-line">↳ 回复: ${escapeHtml(it.reply)}</div>`
          : "";
        return `
          <div class="fb-mini-item">
            <div class="fb-mini-meta">
              <span class="fb-cat ${cm.cls}">${escapeHtml(cm.label)}</span>
              <span class="fb-st ${sm.cls}">${escapeHtml(sm.label)}</span>
              <span class="fb-date">${escapeHtml(dm)}</span>
            </div>
            <div class="fb-mini-text">${escapeHtml(it.text)}</div>
            ${replyHtml}
          </div>`;
      }).join("")
    : `<div class="fb-empty-guide">暂无留言反馈。<br>欢迎点击右上角 <strong>+ 留言</strong>，提交想增加的节点地区、分流规则优化或客户端 Bug 反馈。</div>`;
  const fbModalListHtml = fbItems.length > 0
    ? fbItems.map(it => {
        const cm = fbCatMeta[it.category] || fbCatMeta.other;
        const sm = fbStatMeta[it.status] || fbStatMeta.open;
        const platLabel = fbPlatMeta[it.platform] || "通用";
        const dtStr = formatFbDate(it.created_at, false);
        const replyBox = it.reply
          ? `<div class="fb-modal-reply"><strong>管理员回复：</strong>${escapeHtml(it.reply)}</div>`
          : "";
        return `
          <div class="fb-modal-item">
            <div class="fb-modal-meta">
              <span class="fb-cat ${cm.cls}">${escapeHtml(cm.label)}</span>
              <span class="fb-st ${sm.cls}">${escapeHtml(sm.label)}</span>
              <span class="fb-plat-tag">${escapeHtml(platLabel)}</span>
              <span class="fb-author">${escapeHtml(it.author || "专属授权")}</span>
              <span class="fb-date">${escapeHtml(dtStr)}</span>
            </div>
            <div class="fb-modal-text">${escapeHtml(it.text)}</div>
            ${replyBox}
          </div>`;
      }).join("")
    : `<div class="notice-empty" style="text-align:center;padding:1rem 0;">暂无反馈记录，来发布第一条建议吧</div>`;

  const isFloraInitial = resolvedPref.theme === "flora";
  const floraCssHref = `/assets/flora.css?v=${encodeURIComponent(FLORA_ASSET_VERSION)}`;
  const floraJsHref = `/assets/flora.js?v=${encodeURIComponent(FLORA_ASSET_VERSION)}`;

  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="${escapeHtml(resolvedPref.theme)}" data-flora-dim="${escapeHtml(resolvedPref.dim)}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>私有专属代理网关控制台</title>
  ${isFloraInitial ? `<link id="floraThemeCssLink" rel="stylesheet" href="${escapeHtml(floraCssHref)}">` : ""}
  <style>
    :root {
      --bg: #0f172a;
      --card-bg: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --primary: #38bdf8;
      --primary-hover: #0ea5e9;
      --radius: 12px;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background-color: var(--bg); color: var(--text); padding: 2rem 1rem; min-height: 100vh; display: flex; justify-content: center; }
    .container { max-width: 1040px; width: 100%; }
    .header { text-align: center; margin-bottom: 2rem; }
    .header h1 { font-size: 1.8rem; font-weight: 700; color: #fff; margin-bottom: 0.5rem; }
    .header p { color: var(--text-muted); font-size: 0.95rem; }
    .user-pill { display: inline-flex; align-items: center; gap: 0.5rem; background: #064e3b; color: #6ee7b7; padding: 0.25rem 0.75rem; border-radius: 999px; font-size: 0.85rem; font-weight: 600; margin-top: 0.5rem; }
    .info-banner-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; margin-bottom: 1.5rem; align-items: stretch; }
    .info-panel { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.05rem 1.15rem; display: flex; flex-direction: column; min-width: 0; position: relative; overflow: hidden; }
    .info-panel::before { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: #38bdf8; opacity: 0.85; }
    .info-panel.lvl-success::before { background: #34d399; }
    .info-panel.lvl-warn::before { background: #fbbf24; }
    .info-panel.lvl-danger::before { background: #f87171; }
    .info-panel.changelog-card::before { background: #818cf8; }
    .info-panel.feedback-card::before { background: #10b981; }
    .info-panel-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; margin-bottom: 0.7rem; padding-bottom: 0.55rem; border-bottom: 1px solid rgba(51, 65, 85, 0.7); }
    .info-panel-title { font-size: 0.96rem; font-weight: 700; color: #f8fafc; display: flex; align-items: center; gap: 0.4rem; min-width: 0; }
    .info-pill { display: inline-flex; align-items: center; padding: 0.12rem 0.5rem; border-radius: 999px; font-size: 0.72rem; font-weight: 600; white-space: nowrap; flex-shrink: 0; background: rgba(56, 189, 248, 0.14); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.3); }
    .info-pill.lvl-success { background: rgba(16, 185, 129, 0.16); color: #34d399; border-color: rgba(52, 211, 153, 0.35); }
    .info-pill.lvl-warn { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border-color: rgba(251, 191, 36, 0.35); }
    .info-pill.lvl-danger { background: rgba(239, 68, 68, 0.16); color: #fca5a5; border-color: rgba(248, 113, 113, 0.35); }
    .info-pill.log-count { background: rgba(129, 140, 248, 0.15); color: #a5b4fc; border-color: rgba(129, 140, 248, 0.35); }
    .notice-body { font-size: 0.85rem; color: #cbd5e1; line-height: 1.6; white-space: pre-wrap; word-break: break-word; flex: 1; }
    .notice-empty { color: #64748b; font-size: 0.84rem; }
    .notice-foot { margin-top: 0.65rem; padding-top: 0.45rem; border-top: 1px dashed rgba(51, 65, 85, 0.55); font-size: 0.73rem; color: #64748b; text-align: right; }
    .changelog-list { list-style: none; display: flex; flex-direction: column; gap: 0.55rem; flex: 1; }
    .changelog-item { display: flex; align-items: baseline; gap: 0.45rem; font-size: 0.82rem; line-height: 1.48; color: #cbd5e1; }
    .changelog-date { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.74rem; color: #94a3b8; flex-shrink: 0; }
    .changelog-tag { font-size: 0.7rem; font-weight: 600; padding: 0.08rem 0.42rem; border-radius: 4px; flex-shrink: 0; white-space: nowrap; }
    .log-tag-add { background: rgba(16, 185, 129, 0.16); color: #34d399; }
    .log-tag-opt { background: rgba(56, 189, 248, 0.16); color: #38bdf8; }
    .log-tag-fix { background: rgba(245, 158, 11, 0.16); color: #fbbf24; }
    .log-tag-warn { background: rgba(239, 68, 68, 0.16); color: #fca5a5; }
    .log-tag-def { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; }
    .changelog-text { color: #e2e8f0; word-break: break-word; min-width: 0; }
    .fb-add-btn { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.35); border-radius: 999px; padding: 0.16rem 0.6rem; font-size: 0.73rem; font-weight: 600; cursor: pointer; white-space: nowrap; transition: all 0.15s; }
    .fb-add-btn:hover { background: rgba(16, 185, 129, 0.28); color: #fff; }
    .fb-card-list { display: flex; flex-direction: column; gap: 0.55rem; flex: 1; }
    .fb-mini-item { background: rgba(15, 23, 42, 0.55); border: 1px solid rgba(51, 65, 85, 0.7); border-radius: 8px; padding: 0.45rem 0.6rem; }
    .fb-mini-meta { display: flex; align-items: center; gap: 0.35rem; flex-wrap: wrap; margin-bottom: 0.2rem; }
    .fb-cat, .fb-st, .fb-plat-tag { font-size: 0.68rem; font-weight: 600; padding: 0.06rem 0.38rem; border-radius: 4px; white-space: nowrap; }
    .fb-cat-node { background: rgba(56, 189, 248, 0.16); color: #38bdf8; }
    .fb-cat-rule { background: rgba(129, 140, 248, 0.16); color: #a5b4fc; }
    .fb-cat-bug { background: rgba(239, 68, 68, 0.16); color: #fca5a5; }
    .fb-cat-other { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; }
    .fb-st-open { background: rgba(245, 158, 11, 0.14); color: #fbbf24; }
    .fb-st-progress { background: rgba(56, 189, 248, 0.14); color: #38bdf8; }
    .fb-st-adopted { background: rgba(129, 140, 248, 0.16); color: #a5b4fc; }
    .fb-st-done { background: rgba(16, 185, 129, 0.16); color: #34d399; }
    .fb-st-closed { background: rgba(100, 116, 139, 0.2); color: #94a3b8; }
    .fb-plat-tag { background: rgba(15, 23, 42, 0.9); color: #94a3b8; border: 1px solid #334155; }
    .fb-date { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.7rem; color: #64748b; margin-left: auto; }
    .fb-author { font-size: 0.7rem; color: #94a3b8; }
    .fb-mini-text { font-size: 0.8rem; color: #e2e8f0; line-height: 1.42; word-break: break-word; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
    .fb-reply-line { margin-top: 0.26rem; padding: 0.18rem 0.42rem; border-radius: 5px; background: rgba(16, 185, 129, 0.1); color: #6ee7b7; font-size: 0.74rem; line-height: 1.38; word-break: break-word; }
    .fb-empty-guide { font-size: 0.81rem; color: #94a3b8; line-height: 1.6; flex: 1; display: flex; flex-direction: column; justify-content: center; }
    .fb-foot { margin-top: 0.65rem; padding-top: 0.45rem; border-top: 1px dashed rgba(51, 65, 85, 0.55); display: flex; justify-content: space-between; align-items: center; font-size: 0.73rem; color: #64748b; }
    .fb-foot-link { background: transparent; border: none; color: #38bdf8; font-size: 0.74rem; font-weight: 600; cursor: pointer; padding: 0; }
    .fb-foot-link:hover { text-decoration: underline; }
    .fb-dialog { background: var(--card-bg); border: 1px solid var(--border); border-radius: 14px; padding: 1.25rem; max-width: 540px; width: 100%; max-height: 86vh; display: flex; flex-direction: column; text-align: left; box-shadow: 0 20px 45px rgba(0,0,0,0.65); }
    .fb-form { display: flex; flex-direction: column; gap: 0.6rem; padding-bottom: 0.9rem; border-bottom: 1px solid var(--border); }
    .fb-form-row { display: flex; gap: 0.5rem; flex-wrap: wrap; }
    .fb-select, .fb-textarea { background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 0.46rem 0.65rem; font-size: 0.83rem; outline: none; }
    .fb-select:focus, .fb-textarea:focus { border-color: #38bdf8; }
    .fb-textarea { width: 100%; min-height: 74px; resize: vertical; line-height: 1.5; }
    .fb-form-foot { display: flex; justify-content: space-between; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
    .fb-modal-list { margin-top: 0.85rem; overflow-y: auto; display: flex; flex-direction: column; gap: 0.6rem; padding-right: 0.2rem; }
    .fb-modal-item { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 0.65rem 0.75rem; }
    .fb-modal-meta { display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; margin-bottom: 0.32rem; }
    .fb-modal-text { font-size: 0.84rem; color: #f1f5f9; line-height: 1.5; word-break: break-word; }
    .fb-modal-reply { margin-top: 0.45rem; padding: 0.42rem 0.6rem; border-radius: 6px; background: rgba(16, 185, 129, 0.12); border-left: 3px solid #10b981; color: #a7f3d0; font-size: 0.8rem; line-height: 1.45; word-break: break-word; }
    @media (max-width: 920px) {
      .info-banner-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .info-panel.feedback-card { grid-column: 1 / -1; }
    }
    .section-title { font-size: 1.2rem; font-weight: 600; margin: 1.5rem 0 1rem; color: #e2e8f0; display: flex; align-items: center; gap: 0.5rem; }
    .sub-box { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.25rem; margin-bottom: 1.5rem; }
    .sub-item { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 0.9rem 0; border-bottom: 1px solid var(--border); }
    .sub-item:last-child { border-bottom: none; padding-bottom: 0; }
    .sub-item:first-child { padding-top: 0; }
    .sub-info { flex: 1; min-width: 0; }
    .sub-title-row { display: flex; align-items: center; flex-wrap: wrap; gap: 0.45rem; margin-bottom: 0.25rem; }
    .sub-info h3 { font-size: 1rem; font-weight: 600; color: #f8fafc; }
    .sub-info p { font-size: 0.84rem; color: var(--text-muted); line-height: 1.45; }
    .sub-tag { display: inline-flex; align-items: center; padding: 0.12rem 0.48rem; border-radius: 999px; font-size: 0.72rem; font-weight: 600; white-space: nowrap; }
    .tag-rec { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.35); }
    .tag-admin { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(251, 191, 36, 0.35); }
    .tag-plat { background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.25); }
    .sub-actions { display: flex; align-items: center; gap: 0.45rem; flex-shrink: 0; }
    .dl-foot-row { margin-top: 0.85rem; padding-top: 0.7rem; border-top: 1px dashed rgba(51, 65, 85, 0.75); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.45rem 0.9rem; font-size: 0.76rem; color: var(--text-muted); line-height: 1.5; }
    .dl-foot-links { display: flex; align-items: center; flex-wrap: wrap; gap: 0.5rem 0.8rem; }
    .dl-mini-link { color: var(--primary); text-decoration: none; white-space: nowrap; }
    .dl-mini-link:hover { text-decoration: underline; }
    .btn { background: var(--primary); color: #0f172a; border: 1px solid transparent; padding: 0.48rem 0.9rem; border-radius: 6px; font-size: 0.84rem; font-weight: 600; cursor: pointer; transition: all 0.2s; flex-shrink: 0; white-space: nowrap; text-decoration: none; display: inline-flex; align-items: center; justify-content: center; gap: 0.3rem; }
    .btn:hover { background: var(--primary-hover); }
    .btn-ghost { background: rgba(15, 23, 42, 0.55); color: #cbd5e1; border: 1px solid var(--border); }
    .btn-ghost:hover { background: rgba(56, 189, 248, 0.12); color: #fff; border-color: var(--primary); }
    .btn-outline { background: transparent; color: var(--primary); border: 1px solid var(--primary); }
    .btn-outline:hover { background: rgba(56, 189, 248, 0.1); }
    .qr-modal { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.78); backdrop-filter: blur(6px); -webkit-backdrop-filter: blur(6px); display: none; align-items: center; justify-content: center; padding: 1rem; z-index: 200; }
    .qr-modal.open { display: flex; }
    .qr-dialog { background: var(--card-bg); border: 1px solid var(--border); border-radius: 14px; padding: 1.25rem; max-width: 340px; width: 100%; text-align: center; box-shadow: 0 20px 45px rgba(0,0,0,0.65); }
    .qr-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.85rem; }
    .qr-head h4 { font-size: 1rem; font-weight: 700; color: #f8fafc; }
    .qr-close { background: transparent; border: none; color: #94a3b8; font-size: 1.25rem; line-height: 1; cursor: pointer; padding: 0.2rem 0.4rem; }
    .qr-close:hover { color: #fff; }
    .qr-tabs { display: flex; gap: 0.4rem; justify-content: center; margin-bottom: 0.85rem; }
    .qr-tab { flex: 1; padding: 0.35rem 0.6rem; border-radius: 6px; border: 1px solid var(--border); background: #0f172a; color: #94a3b8; font-size: 0.78rem; font-weight: 600; cursor: pointer; }
    .qr-tab.active { background: rgba(56, 189, 248, 0.16); color: #38bdf8; border-color: #38bdf8; }
    .qr-canvas-box { display: inline-block; background: #ffffff; padding: 10px; border-radius: 10px; }
    #qrCanvas { display: block; width: 220px; height: 220px; image-rendering: pixelated; }
    .qr-hint { font-size: 0.75rem; color: #94a3b8; margin-top: 0.75rem; line-height: 1.45; }
    @media (max-width: 640px) {
      body { padding: 1.25rem 0.75rem; }
      .info-banner-grid { grid-template-columns: 1fr; }
      .info-panel.feedback-card { grid-column: auto; }
      .sub-item { flex-direction: column; align-items: stretch; gap: 0.7rem; }
      .sub-actions { width: 100%; }
      .sub-actions .btn { flex: 1; }
    }
    .cards-grid { display: grid; grid-template-columns: 1fr; gap: 1rem; }
    .card { background: var(--card-bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.25rem; }
    .card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem; }
    .badge { padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }
    .badge-sub { background: #064e3b; color: #6ee7b7; }
    .field { display: flex; font-size: 0.875rem; margin-bottom: 0.4rem; }
    .field .label { color: var(--text-muted); width: 130px; flex-shrink: 0; }
    .field .val { color: #f1f5f9; word-break: break-all; }
    .actions { margin-top: 1rem; display: flex; gap: 0.5rem; }
    .toast { position: fixed; bottom: 2rem; left: 50%; transform: translateX(-50%); background: #10b981; color: white; padding: 0.5rem 1.5rem; border-radius: 20px; font-size: 0.875rem; opacity: 0; transition: opacity 0.3s; pointer-events: none; z-index: 100; }
    .toast.show { opacity: 1; }

    /* --- 赛博动态网络态势地图卡片样式 --- */
    .topo-card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1.25rem;
      margin-bottom: 1.5rem;
      box-shadow: 0 10px 25px rgba(0,0,0,0.4);
    }
    .topo-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.85rem;
    }
    .topo-title {
      font-size: 1rem;
      font-weight: 700;
      color: #e2e8f0;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }
    .topo-tags {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .topo-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      background: #0f172a;
      border: 1px solid var(--border);
      color: var(--text-muted);
    }
    .topo-badge.live {
      color: #34d399;
      border-color: rgba(52, 211, 153, 0.3);
      background: rgba(6, 78, 59, 0.4);
    }
    .pulse-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #34d399;
      box-shadow: 0 0 8px #34d399;
      animation: livePulse 1.5s infinite;
    }
    @keyframes livePulse {
      0% { transform: scale(0.9); opacity: 0.7; }
      50% { transform: scale(1.3); opacity: 1; }
      100% { transform: scale(0.9); opacity: 0.7; }
    }
    .topo-canvas-wrapper {
      position: relative;
      width: 100%;
      height: 310px;
      background: radial-gradient(circle at 50% 50%, #172554 0%, #0b1120 100%);
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid rgba(51, 65, 85, 0.8);
      touch-action: none;
    }
    #topoCanvas {
      width: 100%;
      height: 100%;
      display: block;
      cursor: crosshair;
    }
    .topo-tooltip {
      position: absolute;
      pointer-events: none;
      opacity: 0;
      transition: opacity 0.2s cubic-bezier(0.4, 0, 0.2, 1), transform 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      background: rgba(15, 23, 42, 0.95);
      backdrop-filter: blur(10px);
      -webkit-backdrop-filter: blur(10px);
      border: 1px solid #38bdf8;
      box-shadow: 0 10px 25px rgba(0,0,0,0.7), 0 0 20px rgba(56, 189, 248, 0.3);
      border-radius: 8px;
      padding: 0.7rem 0.9rem;
      font-size: 0.8rem;
      color: #f8fafc;
      z-index: 20;
      transform: translate(-50%, -115%);
      white-space: nowrap;
    }
    .topo-tooltip.show {
      opacity: 1;
      transform: translate(-50%, -125%);
    }
    .tt-head {
      font-weight: 700;
      color: #38bdf8;
      margin-bottom: 0.35rem;
      font-size: 0.85rem;
      display: flex;
      align-items: center;
      gap: 0.4rem;
      border-bottom: 1px solid rgba(51, 65, 85, 0.6);
      padding-bottom: 0.3rem;
    }
    .tt-row { color: #94a3b8; font-size: 0.75rem; margin-top: 0.25rem; }
    .tt-row span { color: #f1f5f9; font-weight: 600; }
    .topo-legend {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-top: 0.85rem;
      padding-top: 0.75rem;
      border-top: 1px solid rgba(51, 65, 85, 0.5);
      font-size: 0.75rem;
      color: var(--text-muted);
    }
    .leg-item { display: inline-flex; align-items: center; gap: 0.4rem; }
    .leg-line { width: 18px; height: 3px; border-radius: 2px; }
    .leg-line.client { background: #38bdf8; box-shadow: 0 0 8px #38bdf8; }
    .leg-line.hy2 { background: #10b981; box-shadow: 0 0 8px #10b981; }
    .leg-line.chain { background: #f59e0b; box-shadow: 0 0 8px #f59e0b; }
    .leg-line.us { background: #818cf8; box-shadow: 0 0 8px #818cf8; }
    ${buildFloraBaseCss()}
  </style>
</head>
<body>
  ${buildFloraHudHtml(resolvedPref, {
    nodeCount: nodes.length,
    totalHopPorts,
    identity,
    singboxDeepLink,
    singboxUrl,
    clashDeepLink,
    clashUrl,
    shadowrocketDeepLink,
    shadowrocketUrl,
    rawSubUrl
  })}
  <div class="container" id="gatewayConsole">
    <div class="flora-console-topbar">
      <button type="button" class="flora-back-hero-btn" onclick="window.PortalFlora && window.PortalFlora.scrollToHero()">↑ 返回巨幕花境主舞台</button>
      <span class="flora-console-hint">FLORA // GATEWAY MATRIX · 向下浏览全量订阅与实时拓扑</span>
    </div>
    <div class="header">
      <h1>🛡️ 私有白名单代理网关控制台</h1>
      <p>Hysteria2 多端口离散跳跃（原生 BBR + 备用 Brutal）· 海外跨国链式中转 · 国内外自动分流</p>
      <div class="header-meta-bar">
        <div class="user-pill">授权身份: ${escapeHtml(identity)}</div>
        <button id="themeSwitchBtn" class="theme-switch-pill" type="button" onclick="window.PortalFlora && window.PortalFlora.toggleTheme()" title="在经典原版与『千面之花』数字艺术主题间切换（按当前账号自动保存）">
          <span class="theme-switch-glyph">✦</span>
          <span id="themeSwitchText">${resolvedPref.theme === "flora" ? "切回: 经典原版" : "切换: 千面之花"}</span>
        </button>
      </div>
    </div>

    <div class="info-banner-grid">
      <div class="info-panel notice-card ${escapeHtml(annBadge.cls)}">
        <div class="info-panel-head">
          <div class="info-panel-title">📢 ${escapeHtml(ann.title)}</div>
          <span class="info-pill ${escapeHtml(annBadge.cls)}">${escapeHtml(annBadge.label)}</span>
        </div>
        ${annBodyHtml}
        ${annUpdatedStr ? `<div class="notice-foot">更新于 ${escapeHtml(annUpdatedStr)}</div>` : ""}
      </div>
      <div class="info-panel changelog-card">
        <div class="info-panel-head">
          <div class="info-panel-title">📝 更新日志</div>
          <span class="info-pill log-count">${escapeHtml(logCountLabel)}</span>
        </div>
        ${shownLogs.length > 0 ? `<ul class="changelog-list">${logsHtml}</ul>` : logsHtml}
      </div>
      <div class="info-panel feedback-card">
        <div class="info-panel-head">
          <div class="info-panel-title">💬 需求与反馈</div>
          <button class="fb-add-btn" type="button" onclick="openFeedbackModal()">+ 留言</button>
        </div>
        <div id="fbCardList" class="fb-card-list">${fbCardListHtml}</div>
        <div class="fb-foot">
          <span id="fbTotalHint">共 ${fbItems.length} 条反馈</span>
          <button class="fb-foot-link" type="button" onclick="openFeedbackModal()">查看全部 / 提交 ›</button>
        </div>
      </div>
    </div>

    <div class="section-title">⬇️ 客户端下载 (首次使用先装软件 · v${escapeHtml(resolvedClientVer.version)})</div>
    <div class="sub-box">
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Sing-box Windows 客户端</h3>
            <span class="sub-tag tag-rec">图形界面</span>
            <span class="sub-tag tag-plat">${escapeHtml(dlWin.filename)} · ${escapeHtml(dlWin.approxSize)}</span>
          </div>
          <p>请下载此安装包（勿误下命令行版 zip）· 用浏览器直接下载，勿开多线程下载器</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(dlWin.proxyPath)}" download="${escapeHtml(dlWin.filename)}">加速下载</a>
          <a class="btn btn-ghost" href="${escapeHtml(dlWin.githubUrl)}" target="_blank" rel="noopener noreferrer">GitHub 原链</a>
        </div>
      </div>
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Sing-box Android 客户端</h3>
            <span class="sub-tag tag-rec">主流首选</span>
            <span class="sub-tag tag-plat">${escapeHtml(dlAndroid.filename)} · ${escapeHtml(dlAndroid.approxSize)}</span>
          </div>
          <p>① 安装后无需开代理 → ② 回到本页点下方「一键导入」 · 支持断点续传</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(dlAndroid.proxyPath)}" download="${escapeHtml(dlAndroid.filename)}">加速下载</a>
          <a class="btn btn-ghost" href="${escapeHtml(dlAndroid.githubUrl)}" target="_blank" rel="noopener noreferrer">GitHub 原链</a>
        </div>
      </div>
      <div class="dl-foot-row">
        <span>锁定 ${escapeHtml(resolvedClientVer.supportedMinor)}.x 稳定线（自动跟进补丁更新）${dlGuardNote} · iOS 请用美区 App Store 搜索 sing-box VT / Shadowrocket</span>
        <div class="dl-foot-links">
          <a class="dl-mini-link" href="${escapeHtml(dlWinArm.proxyPath)}" download="${escapeHtml(dlWinArm.filename)}">Win ARM64</a>
          <a class="dl-mini-link" href="${escapeHtml(dlAndroidUni.proxyPath)}" download="${escapeHtml(dlAndroidUni.filename)}">Android 通用版</a>
          <a class="dl-mini-link" href="${escapeHtml(dlMacApple.proxyPath)}" download="${escapeHtml(dlMacApple.filename)}">macOS Apple</a>
          <a class="dl-mini-link" href="${escapeHtml(dlMacIntel.proxyPath)}" download="${escapeHtml(dlMacIntel.filename)}">macOS Intel</a>
          <a class="dl-mini-link" href="${escapeHtml(SINGBOX_RELEASES_PAGE_URL)}" target="_blank" rel="noopener noreferrer">官方 Releases</a>
        </div>
      </div>
    </div>

    <div class="section-title">📦 一键订阅导入 (全客户端适配)</div>
    <div class="sub-box">
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Sing-box 官方配置</h3>
            <span class="sub-tag tag-rec">推荐主力</span>
            <span class="sub-tag tag-plat">Win · macOS · Android · iOS</span>
          </div>
          <p>日常国内外自动分流 · 专属 IPv6 直连/海外零泄露 · Google 防漏网 · 现代 FakeIP · 多端口跳跃</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(singboxDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(singboxUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Sing-box 官方配置" data-qr-url="${escapeHtml(singboxUrl)}" data-qr-deep="${escapeHtml(singboxDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>${singboxGlobalItemHtml}
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Clash / Mihomo 配置</h3>
            <span class="sub-tag tag-plat">Clash Verge · FlClash</span>
          </div>
          <p>规则分流 · 专属 IPv6 直连/零泄露 DNS · 含跨国链式中转 · 443/UDP 防卡顿</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(clashDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(clashUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Clash / Mihomo 配置" data-qr-url="${escapeHtml(clashUrl)}" data-qr-deep="${escapeHtml(clashDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Shadowrocket 专属订阅</h3>
            <span class="sub-tag tag-plat">iOS 小火箭</span>
          </div>
          <p>原生节点源 · 含多端口跳跃与链式中转 · 不覆盖本地分流规则</p>
        </div>
        <div class="sub-actions">
          <a class="btn" href="${escapeHtml(shadowrocketDeepLink)}">一键导入</a>
          <button class="btn btn-ghost" data-copy="${escapeHtml(shadowrocketUrl)}" onclick="copyText(this.dataset.copy, this)">复制</button>
          <button class="btn btn-ghost" data-qr-title="Shadowrocket 专属订阅" data-qr-url="${escapeHtml(shadowrocketUrl)}" data-qr-deep="${escapeHtml(shadowrocketDeepLink)}" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>
      <div class="sub-item">
        <div class="sub-info">
          <div class="sub-title-row">
            <h3>Base64 通用直连源</h3>
            <span class="sub-tag tag-plat">v2rayN · NekoBox</span>
          </div>
          <p>标准 Base64 节点源 · 仅下发 100% 直连可达的 Hysteria2 节点</p>
        </div>
        <div class="sub-actions">
          <button class="btn" data-copy="${escapeHtml(rawSubUrl)}" onclick="copyText(this.dataset.copy, this)">复制链接</button>
          <button class="btn btn-ghost" data-qr-title="Base64 通用直连源" data-qr-url="${escapeHtml(rawSubUrl)}" data-qr-deep="" onclick="openQrModal(this)">扫码</button>
        </div>
      </div>
    </div>

    <!-- 赛博风格全球网络拓扑动态大屏 -->
    ${poolQuotaSectionHtml}
    <div class="section-title">⚡ 节点拓扑状态</div>
    <div class="topo-card">
      <div class="topo-header">
        <div class="topo-title">🌐 全球低延迟互联拓扑 · 实时链路态势</div>
        <div class="topo-tags">
          <span class="topo-badge live"><span class="pulse-dot"></span> 实时态势感知</span>
          <span class="topo-badge" id="clientLocBadge">📍 探测中: ${escapeHtml(clientCity)} (${escapeHtml(clientIp)})</span>
        </div>
      </div>

      <div class="topo-canvas-wrapper" id="topoWrapper">
        <canvas id="topoCanvas"></canvas>
        <div id="topoTooltip" class="topo-tooltip"></div>
      </div>

      <div class="topo-legend">
        <span class="leg-item"><span class="leg-line client"></span> 📍 当前客户端</span>
        ${legendItemsHtml}
      </div>
    </div>

    <div class="cards-grid">
      ${cards}
    </div>
  </div>

  <div id="qrModal" class="qr-modal" onclick="if (event.target === this) closeQrModal();">
    <div class="qr-dialog">
      <div class="qr-head">
        <h4 id="qrModalTitle">扫码导入订阅</h4>
        <button class="qr-close" type="button" aria-label="关闭" onclick="closeQrModal()">×</button>
      </div>
      <div id="qrTabs" class="qr-tabs">
        <button id="qrTabDeep" class="qr-tab active" type="button" onclick="switchQrMode('deep')">一键导入码</button>
        <button id="qrTabUrl" class="qr-tab" type="button" onclick="switchQrMode('url')">原始订阅链接</button>
      </div>
      <div class="qr-canvas-box">
        <canvas id="qrCanvas" width="220" height="220"></canvas>
      </div>
      <p id="qrHint" class="qr-hint">本机浏览器离线绘制 · 零第三方泄露</p>
    </div>
  </div>

  <div id="fbModal" class="qr-modal" onclick="if (event.target === this) closeFeedbackModal();">
    <div class="fb-dialog">
      <div class="qr-head" style="margin-bottom:0.65rem;">
        <h4>💬 需求建议与 Bug 反馈板</h4>
        <button class="qr-close" type="button" aria-label="关闭" onclick="closeFeedbackModal()">×</button>
      </div>
      <div class="fb-form">
        <div class="fb-form-row">
          <select id="fbCategorySelect" class="fb-select" style="flex:1;min-width:120px;">
            <option value="node">🌍 希望增加节点</option>
            <option value="rule">🔀 优化分流规则</option>
            <option value="bug">🐛 Bug / 故障反馈</option>
            <option value="other">💡 其他建议</option>
          </select>
          <select id="fbPlatformSelect" class="fb-select" style="width:120px;">
            <option value="all">通用</option>
            <option value="ios">iOS</option>
            <option value="android">Android</option>
            <option value="windows">Windows</option>
            <option value="macos">macOS</option>
          </select>
        </div>
        <textarea id="fbTextInput" class="fb-textarea" maxlength="300" placeholder="请描述想增加的地区节点、需要代理/直连的域名规则，或客户端报错现象（最多 300 字）"></textarea>
        <div class="fb-form-foot">
          <span style="font-size:0.74rem;color:#94a3b8;">提交身份: ${escapeHtml(identity)}</span>
          <button id="fbSubmitBtn" class="btn" type="button" onclick="submitPortalFeedback()">发送留言</button>
        </div>
      </div>
      <div id="fbModalList" class="fb-modal-list">${fbModalListHtml}</div>
    </div>
  </div>

  <div id="toast" class="toast">已成功复制到剪贴板</div>

  <script>
    if (window.location.search) {
      history.replaceState(null, "", window.location.pathname);
    }
    var toastTimer = null;
    function showToastMsg(msg, isErr) {
      var t = document.getElementById('toast');
      if (!t) return;
      t.textContent = msg;
      t.style.background = isErr ? '#ef4444' : '#10b981';
      t.classList.add('show');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function() { t.classList.remove('show'); }, 2000);
    }
    function copyText(text, btn) {
      function onOk() {
        showToastMsg('已成功复制到剪贴板', false);
        if (btn) {
          if (!btn.dataset.origText) btn.dataset.origText = btn.innerText;
          clearTimeout(btn._copyTimer);
          btn.innerText = '已复制!';
          btn._copyTimer = setTimeout(function() {
            btn.innerText = btn.dataset.origText;
          }, 2000);
        }
      }
      function fallbackCopy() {
        try {
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly', '');
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          var ok = document.execCommand('copy');
          document.body.removeChild(ta);
          if (ok) onOk();
          else showToastMsg('复制失败，请长按手动复制', true);
        } catch (err) {
          showToastMsg('复制失败，请手动复制', true);
        }
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(onOk).catch(fallbackCopy);
      } else {
        fallbackCopy();
      }
    }

    // --- 纯前端 ISO/IEC 18004 Byte 模式 QR 码生成器 (Version 1~12, EC-M, 零外部依赖) ---
    function generateQrMatrix(text) {
      var bytes = new TextEncoder().encode(String(text || ''));
      var RS_BLOCKS_M = [
        null,
        [[26,16]],
        [[44,28]],
        [[70,44]],
        [[50,32],[50,32]],
        [[67,43],[67,43]],
        [[43,27],[43,27],[43,27],[43,27]],
        [[49,31],[49,31],[49,31],[49,31]],
        [[60,38],[60,38],[61,39],[61,39]],
        [[58,36],[58,36],[58,36],[59,37],[59,37]],
        [[69,43],[69,43],[69,43],[69,43],[70,44]],
        [[80,50],[81,51],[81,51],[81,51],[81,51]],
        [[58,36],[58,36],[58,36],[58,36],[58,36],[58,36],[59,37],[59,37]]
      ];
      var ALIGN_POS = [
        null, [], [6,18], [6,22], [6,26], [6,30], [6,34],
        [6,22,38], [6,24,42], [6,26,46], [6,28,50], [6,30,54], [6,32,58]
      ];
      var version = 0, dataCap = 0;
      for (var v = 1; v <= 12; v++) {
        var totalData = 0;
        for (var bi = 0; bi < RS_BLOCKS_M[v].length; bi++) totalData += RS_BLOCKS_M[v][bi][1];
        var hdrBits = 4 + (v <= 9 ? 8 : 16);
        if (hdrBits + bytes.length * 8 <= totalData * 8) {
          version = v;
          dataCap = totalData;
          break;
        }
      }
      if (!version) throw new Error('QR payload too long: ' + bytes.length);

      var bits = [];
      function pushBits(val, len) {
        for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
      }
      pushBits(4, 4);
      pushBits(bytes.length, version <= 9 ? 8 : 16);
      for (var i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
      var maxBits = dataCap * 8;
      var term = Math.min(4, maxBits - bits.length);
      pushBits(0, term);
      while (bits.length % 8 !== 0) bits.push(0);
      var padIdx = 0;
      while (bits.length < maxBits) {
        pushBits(padIdx % 2 === 0 ? 0xEC : 0x11, 8);
        padIdx++;
      }

      var dataBytes = new Array(dataCap);
      for (var i = 0; i < dataCap; i++) {
        var b = 0;
        for (var k = 0; k < 8; k++) b = (b << 1) | bits[i * 8 + k];
        dataBytes[i] = b;
      }

      var GF_EXP = new Array(256), GF_LOG = new Array(256);
      var x = 1;
      for (var i = 0; i < 255; i++) {
        GF_EXP[i] = x;
        GF_LOG[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11D;
      }
      GF_EXP[255] = 1;
      GF_LOG[0] = 0;
      function gfMul(a, b) {
        return (a === 0 || b === 0) ? 0 : GF_EXP[(GF_LOG[a] + GF_LOG[b]) % 255];
      }
      function rsGenPoly(deg) {
        var poly = [1];
        for (var i = 0; i < deg; i++) {
          var next = new Array(poly.length + 1).fill(0);
          var root = GF_EXP[i];
          for (var j = 0; j < poly.length; j++) {
            next[j] ^= poly[j];
            next[j + 1] ^= gfMul(poly[j], root);
          }
          poly = next;
        }
        return poly;
      }
      function rsEncode(data, ecCount) {
        var gen = rsGenPoly(ecCount);
        var res = data.slice().concat(new Array(ecCount).fill(0));
        for (var i = 0; i < data.length; i++) {
          var coef = res[i];
          if (coef !== 0) {
            for (var j = 0; j < gen.length; j++) {
              res[i + j] ^= gfMul(gen[j], coef);
            }
          }
        }
        return res.slice(data.length);
      }

      var blocksSpec = RS_BLOCKS_M[version];
      var dcBlocks = [], ecBlocks = [];
      var offset = 0, maxDc = 0, maxEc = 0;
      for (var i = 0; i < blocksSpec.length; i++) {
        var tot = blocksSpec[i][0], dc = blocksSpec[i][1], ec = tot - dc;
        var chunk = dataBytes.slice(offset, offset + dc);
        offset += dc;
        dcBlocks.push(chunk);
        ecBlocks.push(rsEncode(chunk, ec));
        if (dc > maxDc) maxDc = dc;
        if (ec > maxEc) maxEc = ec;
      }
      var codewords = [];
      for (var i = 0; i < maxDc; i++) {
        for (var j = 0; j < dcBlocks.length; j++) {
          if (i < dcBlocks[j].length) codewords.push(dcBlocks[j][i]);
        }
      }
      for (var i = 0; i < maxEc; i++) {
        for (var j = 0; j < ecBlocks.length; j++) {
          if (i < ecBlocks[j].length) codewords.push(ecBlocks[j][i]);
        }
      }

      var size = version * 4 + 17;
      function bchDigit(d) {
        var digit = 0;
        while (d !== 0) { digit++; d >>>= 1; }
        return digit;
      }
      function bchFormat(mask) {
        var d = (0 << 3) | mask;
        var v = d << 10;
        var G15 = (1<<10)|(1<<8)|(1<<5)|(1<<4)|(1<<2)|(1<<1)|1;
        while (bchDigit(v) - bchDigit(G15) >= 0) v ^= (G15 << (bchDigit(v) - bchDigit(G15)));
        return ((d << 10) | v) ^ 0x5412;
      }
      function bchVersion(ver) {
        var v = ver << 12;
        var G18 = 0x1F25;
        while (bchDigit(v) - bchDigit(G18) >= 0) v ^= (G18 << (bchDigit(v) - bchDigit(G18)));
        return (ver << 12) | v;
      }
      function maskFn(pat, r, c) {
        if (pat === 0) return (r + c) % 2 === 0;
        if (pat === 1) return r % 2 === 0;
        if (pat === 2) return c % 3 === 0;
        if (pat === 3) return (r + c) % 3 === 0;
        if (pat === 4) return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
        if (pat === 5) return ((r * c) % 2 + (r * c) % 3) === 0;
        if (pat === 6) return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
        return (((r * c) % 3 + (r + c) % 2) % 2) === 0;
      }
      function buildWithMask(maskPat, testOnly) {
        var mod = new Array(size);
        for (var r = 0; r < size; r++) mod[r] = new Array(size).fill(null);

        function putFinder(row, col) {
          for (var r = -1; r <= 7; r++) {
            if (row + r < 0 || row + r >= size) continue;
            for (var c = -1; c <= 7; c++) {
              if (col + c < 0 || col + c >= size) continue;
              var dark = (r >= 0 && r <= 6 && (c === 0 || c === 6)) ||
                         (c >= 0 && c <= 6 && (r === 0 || r === 6)) ||
                         (r >= 2 && r <= 4 && c >= 2 && c <= 4);
              mod[row + r][col + c] = dark;
            }
          }
        }
        putFinder(0, 0);
        putFinder(size - 7, 0);
        putFinder(0, size - 7);

        var pos = ALIGN_POS[version];
        for (var i = 0; i < pos.length; i++) {
          for (var j = 0; j < pos.length; j++) {
            var r0 = pos[i], c0 = pos[j];
            if (mod[r0][c0] !== null) continue;
            for (var dr = -2; dr <= 2; dr++) {
              for (var dc = -2; dc <= 2; dc++) {
                mod[r0 + dr][c0 + dc] = (dr === -2 || dr === 2 || dc === -2 || dc === 2 || (dr === 0 && dc === 0));
              }
            }
          }
        }

        for (var r = 8; r < size - 8; r++) {
          if (mod[r][6] === null) mod[r][6] = (r % 2 === 0);
        }
        for (var c = 8; c < size - 8; c++) {
          if (mod[6][c] === null) mod[6][c] = (c % 2 === 0);
        }

        var fmt = bchFormat(maskPat);
        for (var i = 0; i < 15; i++) {
          var bit = (!testOnly && ((fmt >>> i) & 1) === 1);
          if (i < 6) mod[i][8] = bit;
          else if (i < 8) mod[i + 1][8] = bit;
          else mod[size - 15 + i][8] = bit;
          if (i < 8) mod[8][size - i - 1] = bit;
          else if (i < 9) mod[8][15 - i] = bit;
          else mod[8][15 - i - 1] = bit;
        }
        mod[size - 8][8] = !testOnly;

        if (version >= 7) {
          var vbits = bchVersion(version);
          for (var i = 0; i < 18; i++) {
            var vb = (!testOnly && ((vbits >>> i) & 1) === 1);
            var r = Math.floor(i / 3), c = (i % 3) + size - 11;
            mod[r][c] = vb;
            mod[c][r] = vb;
          }
        }

        var inc = -1, row = size - 1, bitIdx = 7, byteIdx = 0;
        for (var col = size - 1; col > 0; col -= 2) {
          if (col === 6) col--;
          while (true) {
            for (var c = 0; c < 2; c++) {
              if (mod[row][col - c] === null) {
                var dark = false;
                if (byteIdx < codewords.length) {
                  dark = (((codewords[byteIdx] >>> bitIdx) & 1) === 1);
                }
                if (maskFn(maskPat, row, col - c)) dark = !dark;
                mod[row][col - c] = dark;
                bitIdx--;
                if (bitIdx === -1) { byteIdx++; bitIdx = 7; }
              }
            }
            row += inc;
            if (row < 0 || row >= size) {
              row -= inc;
              inc = -inc;
              break;
            }
          }
        }
        return mod;
      }
      function lostPoint(mod) {
        var pts = 0;
        for (var r = 0; r < size; r++) {
          for (var c = 0; c < size; c++) {
            var same = 0, dark = mod[r][c];
            for (var dr = -1; dr <= 1; dr++) {
              if (r + dr < 0 || r + dr >= size) continue;
              for (var dc = -1; dc <= 1; dc++) {
                if (c + dc < 0 || c + dc >= size || (dr === 0 && dc === 0)) continue;
                if (dark === mod[r + dr][c + dc]) same++;
              }
            }
            if (same > 5) pts += (3 + same - 5);
          }
        }
        for (var r = 0; r < size - 1; r++) {
          for (var c = 0; c < size - 1; c++) {
            var cnt = (mod[r][c] ? 1 : 0) + (mod[r + 1][c] ? 1 : 0) + (mod[r][c + 1] ? 1 : 0) + (mod[r + 1][c + 1] ? 1 : 0);
            if (cnt === 0 || cnt === 4) pts += 3;
          }
        }
        for (var r = 0; r < size; r++) {
          for (var c = 0; c < size - 6; c++) {
            if (mod[r][c] && !mod[r][c+1] && mod[r][c+2] && mod[r][c+3] && mod[r][c+4] && !mod[r][c+5] && mod[r][c+6]) pts += 40;
          }
        }
        for (var c = 0; c < size; c++) {
          for (var r = 0; r < size - 6; r++) {
            if (mod[r][c] && !mod[r+1][c] && mod[r+2][c] && mod[r+3][c] && mod[r+4][c] && !mod[r+5][c] && mod[r+6][c]) pts += 40;
          }
        }
        var darkCount = 0;
        for (var r = 0; r < size; r++) {
          for (var c = 0; c < size; c++) if (mod[r][c]) darkCount++;
        }
        pts += (Math.abs(100 * darkCount / size / size - 50) / 5) * 10;
        return pts;
      }

      var bestMask = 0, minPts = 1e9;
      for (var p = 0; p < 8; p++) {
        var m = buildWithMask(p, true);
        var pts = lostPoint(m);
        if (pts < minPts) { minPts = pts; bestMask = p; }
      }
      return { version: version, mask: bestMask, size: size, matrix: buildWithMask(bestMask, false) };
    }

    var qrState = { url: '', deep: '', mode: 'deep' };
    function drawQrToCanvas(payload) {
      var canvas = document.getElementById('qrCanvas');
      if (!canvas) return false;
      try {
        var qr = generateQrMatrix(payload);
        var quiet = 4, total = qr.size + quiet * 2;
        var scale = Math.max(3, Math.floor(220 / total));
        var pxSize = total * scale;
        canvas.width = pxSize;
        canvas.height = pxSize;
        var ctx = canvas.getContext('2d');
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, pxSize, pxSize);
        ctx.fillStyle = '#0f172a';
        for (var r = 0; r < qr.size; r++) {
          for (var c = 0; c < qr.size; c++) {
            if (qr.matrix[r][c]) {
              ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
            }
          }
        }
        return true;
      } catch (err) {
        var ctx = canvas.getContext('2d');
        canvas.width = 220;
        canvas.height = 220;
        ctx.fillStyle = '#1e293b';
        ctx.fillRect(0, 0, 220, 220);
        ctx.fillStyle = '#f87171';
        ctx.font = '600 13px -apple-system, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('二维码容量超限', 110, 102);
        ctx.fillStyle = '#94a3b8';
        ctx.font = '12px -apple-system, sans-serif';
        ctx.fillText('请关闭弹窗并使用「复制」', 110, 126);
        var hint = document.getElementById('qrHint');
        if (hint) {
          hint.style.color = '#f87171';
          hint.textContent = '链接长度超出离线 QR V12 上限 (287 字节)，请直接使用「复制」按钮导入。';
        }
        showToastMsg('订阅链接过长，无法生成二维码，请改用复制导入', true);
        return false;
      }
    }
    function switchQrMode(mode) {
      qrState.mode = mode;
      var tabDeep = document.getElementById('qrTabDeep');
      var tabUrl = document.getElementById('qrTabUrl');
      var hint = document.getElementById('qrHint');
      if (tabDeep) tabDeep.classList.toggle('active', mode === 'deep');
      if (tabUrl) tabUrl.classList.toggle('active', mode === 'url');
      var payload = (mode === 'deep' && qrState.deep) ? qrState.deep : qrState.url;
      if (hint) {
        hint.style.color = '#94a3b8';
        hint.textContent = (mode === 'deep' && qrState.deep)
          ? '本机浏览器离线绘制 · 使用系统相机或客户端扫一扫直接唤起导入'
          : '本机浏览器离线绘制 · 扫描获取原始 HTTPS 订阅地址（零第三方泄露）';
      }
      drawQrToCanvas(payload);
    }
    function openQrModal(btn) {
      qrState.url = btn.getAttribute('data-qr-url') || '';
      qrState.deep = btn.getAttribute('data-qr-deep') || '';
      var titleEl = document.getElementById('qrModalTitle');
      var tabsEl = document.getElementById('qrTabs');
      if (titleEl) titleEl.textContent = (btn.getAttribute('data-qr-title') || '订阅') + ' · 扫码导入';
      if (tabsEl) tabsEl.style.display = qrState.deep ? 'flex' : 'none';
      switchQrMode(qrState.deep ? 'deep' : 'url');
      var modal = document.getElementById('qrModal');
      if (modal) modal.classList.add('open');
    }
    function closeQrModal() {
      var modal = document.getElementById('qrModal');
      if (modal) modal.classList.remove('open');
    }
    document.addEventListener('keydown', function(e) {
      if (e.key === 'Escape') {
        closeQrModal();
        if (typeof closeFeedbackModal === 'function') closeFeedbackModal();
      }
    });

    ${buildFloraLoaderStubScript(resolvedPref, FLORA_ASSET_VERSION)}

    // --- 动态拓扑地图与交互引擎 ---
    (function initTopologyMap() {
      const canvas = document.getElementById('topoCanvas');
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      const tooltip = document.getElementById('topoTooltip');
      const wrapper = document.getElementById('topoWrapper');

      function escHtml(v) {
        return String(v ?? '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
      }

      const CLIENT_INFO = ${safeJsonForScript(clientInfoObj)};
      const NODES = ${safeJsonForScript(topoPayload.mapNodes)};
      const LINKS = ${safeJsonForScript(topoPayload.mapLinks)};
      const NODE_BY_ID = new Map();
      NODES.forEach(function(n) { NODE_BY_ID.set(n.id, n); });

      let hoveredNode = null;
      let mouseX = -999, mouseY = -999;
      let width = 0, height = 0;
      let dpr = window.devicePixelRatio || 1;
      let isTopoVisible = true;
      let bgOffscreen = null;
      let bgOffCtx = null;
      let lastBgPalKey = '';

      function project(lat, lon, w, h) {
        const padX = 40;
        const padY = 30;
        const innerW = w - padX * 2;
        const innerH = h - padY * 2;
        let lonNorm = (lon - 150 + 540) % 360;
        let x = padX + (lonNorm / 360) * innerW;
        let clampedLat = Math.max(-50, Math.min(75, lat));
        let latNorm = (75 - clampedLat) / 125;
        let y = padY + latNorm * innerH;
        return { x: x, y: y };
      }

      function resize() {
        const rect = wrapper.getBoundingClientRect();
        width = rect.width;
        height = rect.height;
        dpr = window.devicePixelRatio || 1;
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        lastBgPalKey = '';

        NODES.forEach(function(n) {
          const pt = project(n.lat, n.lon, width, height);
          n.x = pt.x;
          n.y = pt.y;
          if (n.radius === undefined) n.radius = 6;
        });
      }
      window.addEventListener('resize', resize);
      resize();
      if (typeof IntersectionObserver !== 'undefined' && wrapper) {
        var topoIo = new IntersectionObserver(function(entries) {
          if (entries && entries.length > 0) {
            isTopoVisible = Boolean(entries[0].isIntersecting);
          }
        }, { threshold: 0.02 });
        topoIo.observe(wrapper);
      }

      function onPointerMove(e) {
        const rect = canvas.getBoundingClientRect();
        mouseX = e.clientX - rect.left;
        mouseY = e.clientY - rect.top;

        let found = null;
        for (let i = 0; i < NODES.length; i++) {
          const n = NODES[i];
          const dist = Math.hypot(n.x - mouseX, n.y - mouseY);
          if (dist < 25) {
            found = n;
            break;
          }
        }

        if (found !== hoveredNode) {
          hoveredNode = found;
          if (hoveredNode) {
            canvas.style.cursor = 'pointer';
            let specRows = hoveredNode.specs.map(function(item) {
              return '<div class="tt-row">' + escHtml(item[0]) + ': <span>' + escHtml(item[1]) + '</span></div>';
            }).join('');
            tooltip.innerHTML = '<div class="tt-head">' + escHtml(hoveredNode.name) + '</div>' +
              '<div class="tt-row" style="color:#38bdf8;font-weight:600;">' + escHtml(hoveredNode.subName) + '</div>' +
              specRows;
            tooltip.classList.add('show');
            const ttW = tooltip.offsetWidth || 200;
            const ttH = tooltip.offsetHeight || 110;
            const clampedX = Math.max(ttW / 2 + 8, Math.min(width - ttW / 2 - 8, hoveredNode.x));
            const placeBelow = (hoveredNode.y - ttH - 18) < 8;
            tooltip.style.left = clampedX + 'px';
            tooltip.style.top = (placeBelow ? (hoveredNode.y + 18) : hoveredNode.y) + 'px';
            tooltip.style.transform = placeBelow ? 'translate(-50%, 0)' : 'translate(-50%, -125%)';
          } else {
            canvas.style.cursor = 'crosshair';
            tooltip.classList.remove('show');
            tooltip.style.transform = '';
          }
        }
      }

      function onPointerLeave() {
        hoveredNode = null;
        canvas.style.cursor = 'crosshair';
        tooltip.classList.remove('show');
      }

      canvas.addEventListener('mousemove', onPointerMove);
      canvas.addEventListener('mouseleave', onPointerLeave);
      canvas.addEventListener('touchstart', function(e) {
        if (e.touches.length > 0) {
          onPointerMove(e.touches[0]);
        }
      }, { passive: true });

      const WORLD_SILHOUETTES = [
        [[10, 100], [20, 110], [30, 120], [40, 116], [50, 125], [60, 140], [55, 130], [40, 80], [30, 70], [20, 80], [10, 100]],
        [[31, 131], [35, 136], [38, 141], [43, 144], [40, 140], [34, 133], [31, 131]],
        [[60, -140], [50, -125], [38, -123], [30, -115], [20, -100], [25, -80], [35, -75], [45, -65], [55, -60], [60, -80], [65, -100], [60, -140]],
        [[60, 10], [50, 20], [40, 10], [30, 30], [10, 40], [-10, 40], [-30, 25], [0, 10], [20, 0], [40, -5], [50, 0], [60, 10]],
        [[-15, 130], [-25, 150], [-35, 145], [-35, 115], [-20, 120], [-15, 130]]
      ];

      function drawCyberWorldGrid() {
        const pal = window.__PORTAL_FLORA_PALETTE__ || null;
        const gridColor = (pal && pal.topoGrid) || 'rgba(30, 41, 59, 0.45)';
        const landFill = (pal && pal.topoLandFill) || 'rgba(30, 41, 59, 0.55)';
        const landStroke = (pal && pal.topoLandStroke) || 'rgba(51, 65, 85, 0.5)';
        const palKey = gridColor + '|' + landFill + '|' + landStroke + '|' + Math.round(width) + 'x' + Math.round(height);
        if (width < 2 || height < 2) return;
        if (!bgOffscreen) {
          bgOffscreen = document.createElement('canvas');
          bgOffCtx = bgOffscreen.getContext('2d');
        }
        if (bgOffCtx && lastBgPalKey !== palKey) {
          bgOffscreen.width = Math.max(1, Math.floor(width * dpr));
          bgOffscreen.height = Math.max(1, Math.floor(height * dpr));
          bgOffCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
          bgOffCtx.clearRect(0, 0, width, height);
          bgOffCtx.strokeStyle = gridColor;
          bgOffCtx.lineWidth = 1;
          for (let lon = -180; lon <= 180; lon += 45) {
            const pTop = project(75, lon, width, height);
            const pBot = project(-50, lon, width, height);
            bgOffCtx.beginPath();
            bgOffCtx.moveTo(pTop.x, 0);
            bgOffCtx.lineTo(pBot.x, height);
            bgOffCtx.stroke();
          }
          for (let lat = -30; lat <= 60; lat += 30) {
            const p1 = project(lat, 0, width, height);
            bgOffCtx.beginPath();
            bgOffCtx.moveTo(0, p1.y);
            bgOffCtx.lineTo(width, p1.y);
            bgOffCtx.stroke();
          }
          bgOffCtx.fillStyle = landFill;
          bgOffCtx.strokeStyle = landStroke;
          bgOffCtx.lineWidth = 1;
          WORLD_SILHOUETTES.forEach(function(poly) {
            bgOffCtx.beginPath();
            poly.forEach(function(coord, idx) {
              const pt = project(coord[0], coord[1], width, height);
              if (idx === 0) bgOffCtx.moveTo(pt.x, pt.y);
              else bgOffCtx.lineTo(pt.x, pt.y);
            });
            bgOffCtx.closePath();
            bgOffCtx.fill();
            bgOffCtx.stroke();
          });
          lastBgPalKey = palKey;
        }
        if (bgOffscreen) {
          ctx.drawImage(bgOffscreen, 0, 0, width, height);
        }
      }

      function getBezierPoint(p0, p1, p2, t) {
        const inv = 1 - t;
        return {
          x: inv * inv * p0.x + 2 * inv * t * p1.x + t * t * p2.x,
          y: inv * inv * p0.y + 2 * inv * t * p1.y + t * t * p2.y
        };
      }

      function drawAnimatedLinks(now) {
        const pal = window.__PORTAL_FLORA_PALETTE__ || null;
        LINKS.forEach(function(link) {
          const n1 = NODE_BY_ID.get(link.from);
          const n2 = NODE_BY_ID.get(link.to);
          if (!n1 || !n2) return;

          const effColor = (pal && pal.linkTint && link.color === '#38bdf8') ? pal.linkTint : link.color;
          const midX = (n1.x + n2.x) / 2;
          const midY = (n1.y + n2.y) / 2 - Math.abs(n2.x - n1.x) * link.curvature;
          const ctrl = { x: midX, y: midY };

          ctx.save();
          ctx.beginPath();
          ctx.moveTo(n1.x, n1.y);
          ctx.quadraticCurveTo(ctrl.x, ctrl.y, n2.x, n2.y);
          ctx.strokeStyle = effColor;
          ctx.globalAlpha = (pal && pal.isLight) ? 0.42 : 0.25;
          ctx.lineWidth = 1.5;
          ctx.setLineDash([4, 4]);
          ctx.stroke();
          ctx.restore();

          const particleOffsets = [0, 0.5];
          particleOffsets.forEach(function(offset) {
            const progress = (now * link.speed + offset) % 1;
            const pt = getBezierPoint(n1, ctrl, n2, progress);

            ctx.save();
            ctx.beginPath();
            ctx.arc(pt.x, pt.y, 3, 0, Math.PI * 2);
            ctx.fillStyle = effColor;
            ctx.shadowBlur = 12;
            ctx.shadowColor = effColor;
            ctx.globalAlpha = 0.95;
            ctx.fill();

            const tailCount = 6;
            for (let k = 1; k <= tailCount; k++) {
              const tailProg = Math.max(0, progress - k * 0.012);
              const tailPt = getBezierPoint(n1, ctrl, n2, tailProg);
              ctx.beginPath();
              ctx.arc(tailPt.x, tailPt.y, Math.max(1, 2.5 - k * 0.35), 0, Math.PI * 2);
              ctx.fillStyle = effColor;
              ctx.globalAlpha = (1 - k / tailCount) * 0.6;
              ctx.fill();
            }
            ctx.restore();
          });
        });
      }

      function drawNodes(now) {
        const pal = window.__PORTAL_FLORA_PALETTE__ || null;
        NODES.forEach(function(n) {
          const isHovered = (hoveredNode && hoveredNode.id === n.id);
          const targetR = isHovered ? 11 : (n.type === 'client' ? 7 : 6);
          n.radius += (targetR - n.radius) * 0.2;

          ctx.save();
          const pulseSpeed = 2800;
          const pulsePhase = (now % pulseSpeed) / pulseSpeed;
          const maxPulseR = isHovered ? 26 : 18;
          const currentPulseR = n.radius + pulsePhase * (maxPulseR - n.radius);
          const pulseAlpha = (1 - pulsePhase) * (isHovered ? 0.9 : 0.6);

          ctx.beginPath();
          ctx.arc(n.x, n.y, currentPulseR, 0, Math.PI * 2);
          ctx.strokeStyle = n.glow;
          ctx.globalAlpha = pulseAlpha;
          ctx.lineWidth = 1.5;
          ctx.stroke();

          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
          ctx.fillStyle = n.color;
          ctx.shadowBlur = isHovered ? 25 : 12;
          ctx.shadowColor = n.glow;
          ctx.globalAlpha = 1.0;
          ctx.fill();

          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius * 0.45, 0, Math.PI * 2);
          ctx.fillStyle = '#ffffff';
          ctx.globalAlpha = 0.95;
          ctx.fill();

          ctx.restore();
          ctx.save();
          ctx.font = '600 11px -apple-system, sans-serif';
          ctx.fillStyle = isHovered
            ? ((pal && pal.topoLabelHover) || '#ffffff')
            : ((pal && pal.topoLabel) || '#cbd5e1');
          ctx.textAlign = 'center';
          ctx.shadowBlur = (pal && pal.isLight) ? 3 : 6;
          ctx.shadowColor = (pal && pal.topoShadow) || '#000000';

          const labelY = n.y + n.radius + 14;
          const parts = String(n.name || '').split(' ');
          let labelText = n.type === 'client' ? '📍 当前位置' : (parts.length > 1 ? parts[0] + ' ' + parts[1] : n.name);
          if (n.pingStr && n.type !== 'client') {
            labelText += ' (' + n.pingStr + ')';
          }
          ctx.fillText(labelText, n.x, labelY);
          ctx.restore();
        });
      }

      function isAnyModalOpenTopo() {
        const qm = document.getElementById('qrModal');
        const fm = document.getElementById('fbModal');
        return Boolean((qm && qm.classList.contains('open')) || (fm && fm.classList.contains('open')));
      }

      function renderLoop(time) {
        if (isTopoVisible && !document.hidden && !document.documentElement.classList.contains('flora-zen-active') && !isAnyModalOpenTopo()) {
          ctx.clearRect(0, 0, width, height);
          drawCyberWorldGrid();
          drawAnimatedLinks(time);
          drawNodes(time);
        }
        requestAnimationFrame(renderLoop);
      }
      requestAnimationFrame(renderLoop);

      async function runClientLatencyProbe() {
        try {
          const t0 = performance.now();
          const resp = await fetch(window.location.origin + '/ping', {
            method: 'HEAD',
            credentials: 'same-origin',
            cache: 'no-store'
          });
          if (!resp.ok) throw new Error('HTTP ' + resp.status);
          const edgeRtt = Math.round(performance.now() - t0);

          NODES.forEach(function(n) {
            if (n.type !== 'server') return;
            const offset = Number(n.estOffset || 50);
            const estRtt = Math.max(offset + 25, Math.round(edgeRtt * 0.9 + offset));
            n.ping = estRtt;
            n.pingStr = '~' + estRtt + ' ms';
            const dot = estRtt < 80 ? '🟢' : (estRtt < 180 ? '🟡' : '🟠');
            n.specs[n.specs.length - 1] = ['边缘估算', dot + ' ~' + estRtt + ' ms (边缘 ' + edgeRtt + 'ms)'];
          });

          const badge = document.getElementById('clientLocBadge');
          if (badge) {
            badge.innerText = '📍 ' + CLIENT_INFO.city + ' (' + CLIENT_INFO.ip + ') · 边缘 ' + edgeRtt + 'ms';
          }
        } catch (e) {
          console.warn('Latency probe skipped:', e);
        }
      }
      setTimeout(runClientLatencyProbe, 500);
    })();

    var portalFeedbackState = ${safeJsonForScript(publicFeedback)};
    var FB_CAT_MAP = {
      node: { label: "节点需求", cls: "fb-cat-node" },
      rule: { label: "分流优化", cls: "fb-cat-rule" },
      bug: { label: "Bug反馈", cls: "fb-cat-bug" },
      other: { label: "其他建议", cls: "fb-cat-other" }
    };
    var FB_ST_MAP = {
      open: { label: "待处理", cls: "fb-st-open" },
      progress: { label: "处理中", cls: "fb-st-progress" },
      adopted: { label: "已采纳", cls: "fb-st-adopted" },
      done: { label: "已解决", cls: "fb-st-done" },
      closed: { label: "暂不处理", cls: "fb-st-closed" }
    };
    var FB_PLAT_MAP = { all: "通用", ios: "iOS", android: "Android", windows: "Windows", macos: "macOS" };

    function escFbHtml(str) {
      return String(str == null ? "" : str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function fmtFbTime(iso, shortOnly) {
      if (!iso) return "";
      try {
        var ms = Date.parse(iso);
        if (!isFinite(ms)) return "";
        var cst = new Date(ms + 8 * 3600 * 1000);
        var y = cst.getUTCFullYear();
        var m = String(cst.getUTCMonth() + 1).padStart(2, "0");
        var d = String(cst.getUTCDate()).padStart(2, "0");
        if (shortOnly) return m + "-" + d;
        var hh = String(cst.getUTCHours()).padStart(2, "0");
        var mm = String(cst.getUTCMinutes()).padStart(2, "0");
        return y + "-" + m + "-" + d + " " + hh + ":" + mm;
      } catch (e) {
        return "";
      }
    }

    function renderFeedbackUi() {
      var items = (portalFeedbackState && Array.isArray(portalFeedbackState.items)) ? portalFeedbackState.items : [];
      var limit = Number(portalFeedbackState && portalFeedbackState.display_limit) || 3;
      var cardList = document.getElementById("fbCardList");
      var modalList = document.getElementById("fbModalList");
      var totalHint = document.getElementById("fbTotalHint");
      if (totalHint) {
        totalHint.textContent = "共 " + items.length + " 条反馈";
      }
      if (cardList) {
        if (items.length === 0) {
          cardList.innerHTML = '<div class="fb-empty-guide">暂无留言反馈。<br>欢迎点击右上角 <strong>+ 留言</strong>，提交想增加的节点地区、分流规则优化或客户端 Bug 反馈。</div>';
        } else {
          var ch = "";
          var n = Math.min(items.length, limit);
          for (var i = 0; i < n; i++) {
            var it = items[i];
            var cm = FB_CAT_MAP[it.category] || FB_CAT_MAP.other;
            var sm = FB_ST_MAP[it.status] || FB_ST_MAP.open;
            ch += '<div class="fb-mini-item">';
            ch += '<div class="fb-mini-meta">';
            ch += '<span class="fb-cat ' + cm.cls + '">' + escFbHtml(cm.label) + '</span>';
            ch += '<span class="fb-st ' + sm.cls + '">' + escFbHtml(sm.label) + '</span>';
            ch += '<span class="fb-date">' + escFbHtml(fmtFbTime(it.created_at, true)) + '</span>';
            ch += '</div>';
            ch += '<div class="fb-mini-text">' + escFbHtml(it.text) + '</div>';
            if (it.reply) {
              ch += '<div class="fb-reply-line">↳ 回复: ' + escFbHtml(it.reply) + '</div>';
            }
            ch += '</div>';
          }
          cardList.innerHTML = ch;
        }
      }
      if (modalList) {
        if (items.length === 0) {
          modalList.innerHTML = '<div class="notice-empty" style="text-align:center;padding:1rem 0;">暂无反馈记录，来发布第一条建议吧</div>';
        } else {
          var mh = "";
          for (var j = 0; j < items.length; j++) {
            var m = items[j];
            var mcm = FB_CAT_MAP[m.category] || FB_CAT_MAP.other;
            var msm = FB_ST_MAP[m.status] || FB_ST_MAP.open;
            var mp = FB_PLAT_MAP[m.platform] || "通用";
            mh += '<div class="fb-modal-item">';
            mh += '<div class="fb-modal-meta">';
            mh += '<span class="fb-cat ' + mcm.cls + '">' + escFbHtml(mcm.label) + '</span>';
            mh += '<span class="fb-st ' + msm.cls + '">' + escFbHtml(msm.label) + '</span>';
            mh += '<span class="fb-plat-tag">' + escFbHtml(mp) + '</span>';
            mh += '<span class="fb-author">' + escFbHtml(m.author || "专属授权") + '</span>';
            mh += '<span class="fb-date">' + escFbHtml(fmtFbTime(m.created_at, false)) + '</span>';
            mh += '</div>';
            mh += '<div class="fb-modal-text">' + escFbHtml(m.text) + '</div>';
            if (m.reply) {
              mh += '<div class="fb-modal-reply"><strong>管理员回复：</strong>' + escFbHtml(m.reply) + '</div>';
            }
            mh += '</div>';
          }
          modalList.innerHTML = mh;
        }
      }
    }

    function openFeedbackModal() {
      renderFeedbackUi();
      var modal = document.getElementById("fbModal");
      if (modal) modal.classList.add("open");
    }

    function closeFeedbackModal() {
      var modal = document.getElementById("fbModal");
      if (modal) modal.classList.remove("open");
    }

    async function submitPortalFeedback() {
      var catEl = document.getElementById("fbCategorySelect");
      var platEl = document.getElementById("fbPlatformSelect");
      var txtEl = document.getElementById("fbTextInput");
      var btnEl = document.getElementById("fbSubmitBtn");
      var text = (txtEl && txtEl.value ? txtEl.value : "").trim();
      if (!text) {
        showToastMsg("请先填写反馈内容", true);
        return;
      }
      if (btnEl) btnEl.disabled = true;
      try {
        var res = await fetch("/api/feedback", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Portal-Action": "1"
          },
          body: JSON.stringify({
            category: catEl ? catEl.value : "other",
            platform: platEl ? platEl.value : "all",
            text: text
          })
        });
        var data = null;
        try { data = await res.json(); } catch (e) {}
        if (!res.ok || !data || !data.ok) {
          throw new Error((data && data.error) ? data.error : ("HTTP " + res.status));
        }
        portalFeedbackState = data.feedback;
        if (txtEl) txtEl.value = "";
        renderFeedbackUi();
        showToastMsg("留言已提交，感谢反馈！", false);
      } catch (err) {
        showToastMsg("提交失败: " + err.message, true);
      } finally {
        if (btnEl) btnEl.disabled = false;
      }
    }
  </script>
  ${isFloraInitial ? `<script id="floraRuntimeScriptTag" defer src="${escapeHtml(floraJsHref)}"></script>` : ""}
</body>
</html>`;
}



export {
  renderPoolQuotaSectionHtml,
  renderHtml
};
