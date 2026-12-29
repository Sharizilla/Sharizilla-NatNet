import {
  escapeHtml,
  maskToken,
  isAdminToken,
  hmacSha256Hex,
  safeJsonForScript
} from "../security.js";
import {
  MONTH_KEY_RE,
  getCurrentMonthKey,
  getCurrentDateKey,
  normalizeTrafficSlotKey,
  getRolling24HourSlotKeys,
  getMonthDayKeys,
  formatRelativeTimeZh,
  formatUaClientHint,
  isProxyClientUa,
  formatTrafficBytes
} from "../time_utils.js";
import { loadNicSnapshot, listNodeTrafficRecords, loadTokenAuditMaps, loadPortalDoc, NIC_DELTA_REF_DOC_KEY, computeRecentLossRatio } from "../storage/index.js";
import { loadSiteContent, loadSiteFeedback } from "../api/content.js";
import { analyzeTokenStats } from "../api/access.js";
import { buildRelayPoolLookup, computeRelayPoolStats } from "../api/metrics.js";

async function renderAdminDashboard(origin, env, runtimeCfg, requestedMonth = "") {
  const { whitelistMap, adminKey, tokenHashPepper, accountsMap, vmsMeta, relayPoolsMeta } = runtimeCfg;
  const tokens = Object.keys(whitelistMap).sort((a, b) => {
    const aAdm = isAdminToken(a, accountsMap) ? 0 : 1;
    const bAdm = isAdminToken(b, accountsMap) ? 0 : 1;
    return aAdm - bAdm;
  });
  const adminToken = tokens.find(tk => isAdminToken(tk, accountsMap)) || "";
  const adminResetId = adminToken ? await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + adminToken) : "";
  const nowMs = Date.now();
  const currentMonthKey = getCurrentMonthKey(nowMs);
  const todayKey = getCurrentDateKey(nowMs);
  const validReqMonth = MONTH_KEY_RE.test(requestedMonth) ? requestedMonth : "";
  const targetNicMonth = validReqMonth || currentMonthKey;
  let [{ orderedIds: rawNodeIds, records: nodeRecords }, siteContent, siteFeedback, nicSnapshot, nicDeltaRefDoc] = await Promise.all([
    listNodeTrafficRecords(env, vmsMeta, nowMs, validReqMonth),
    loadSiteContent(env),
    loadSiteFeedback(env),
    loadNicSnapshot(env, Object.keys(vmsMeta || {}), targetNicMonth),
    loadPortalDoc(env, NIC_DELTA_REF_DOC_KEY).catch(() => null)
  ]);

  // 汇总最近 6 个月可用历史归档月份列表（倒序）
  const monthSet = new Set([currentMonthKey]);
  for (const nid of rawNodeIds) {
    const mMap = nodeRecords[nid]?.months;
    if (mMap && typeof mMap === "object") {
      for (const mk of Object.keys(mMap)) {
        if (MONTH_KEY_RE.test(mk)) monthSet.add(mk);
      }
    }
  }
  const availableMonths = Array.from(monthSet).sort().reverse();
  const monthKey = (validReqMonth && availableMonths.includes(validReqMonth)) ? validReqMonth : currentMonthKey;
  if (monthKey !== targetNicMonth) {
    nicSnapshot = await loadNicSnapshot(env, Object.keys(vmsMeta || {}), monthKey);
  }
  const isHistoricalMonth = monthKey !== currentMonthKey;

  const poolExitLookup = buildRelayPoolLookup(relayPoolsMeta);
  const poolStats = await computeRelayPoolStats(env, runtimeCfg, nodeRecords, monthKey);
  const knownUids = new Set(Object.values(accountsMap || {}).map(a => a?.uid).filter(Boolean));

  // 计算最新一条“需要刷新订阅”的更新日志时间戳（过滤纯界面/公告/维护类日志，防全员误报）
  let latestChangelogMs = 0;
  let latestChangelogDate = "";
  const subRefreshLogs = (Array.isArray(siteContent?.changelogs) ? siteContent.changelogs : []).filter(item => {
    if (!item) return false;
    if (typeof item.require_sub_refresh === "boolean") return item.require_sub_refresh;
    const tag = String(item.tag || "");
    const text = String(item.text || "");
    if (/公告|维护/.test(tag)) return false;
    if (/公告|留言|管理会话|看板/.test(text) && !/订阅|节点|分流|Brutal|BBR|sing-box|Clash|Shadowrocket|IPv6/i.test(text)) {
      return false;
    }
    return true;
  });
  const latestLogItem = subRefreshLogs.length > 0 ? subRefreshLogs[0] : null;
  if (latestLogItem) {
    latestChangelogDate = String(latestLogItem.date || "");
    if (latestLogItem.created_at) {
      const parsed = Date.parse(latestLogItem.created_at);
      if (Number.isFinite(parsed)) latestChangelogMs = parsed;
    }
    if (!latestChangelogMs && /^\d{4}-\d{2}-\d{2}$/.test(latestChangelogDate)) {
      const parsed = Date.parse(`${latestChangelogDate}T00:00:00+08:00`);
      if (Number.isFinite(parsed)) latestChangelogMs = parsed;
    }
  }

  // 汇总每个节点本月流量总计 & 构建 uid -> 各节点/落地池流量索引 & 过去 24h (48 槽) + 本月按天趋势矩阵
  const slotKeys24h = getRolling24HourSlotKeys(nowMs);
  const slotIndexMap24 = new Map(slotKeys24h.map((sk, idx) => [sk, idx]));
  const dayKeysMonth = getMonthDayKeys(monthKey, nowMs);
  const dayIndexMap = new Map(dayKeysMonth.map((dk, idx) => [dk, idx]));
  const hourlyByNode = {};
  const dailyByNode = {};
  const hourlySeenUids = new Set();
  const userTrafficByUid = Object.create(null);
  const nodeStatsList = [];
  const alerts = [];

  let grandUp = 0;
  let grandDown = 0;
  let onlineNodeCount = 0;
  let activeNodeCount = 0;
  let activeOnlineCount = 0;

  const resolveBaseUid = (nid, uidKey) => {
    const dotIdx = uidKey.indexOf(".");
    if (dotIdx > 0) {
      const candBase = uidKey.slice(0, dotIdx);
      const candExit = uidKey.slice(dotIdx + 1);
      if (poolExitLookup.get(`${nid}:${candExit}`) || knownUids.has(candBase)) {
        return candBase;
      }
    }
    return uidKey;
  };

  for (const nid of rawNodeIds) {
    const meta = vmsMeta?.[nid] || {};
    const nLabel = meta.label || nid;
    const rec = nodeRecords[nid];
    const mBucket = rec?.months?.[monthKey] || {};
    const hMap = (rec?.hourly && typeof rec.hourly === "object" && !Array.isArray(rec.hourly)) ? rec.hourly : {};
    const dMap = (rec?.daily && typeof rec.daily === "object" && !Array.isArray(rec.daily)) ? rec.daily : {};

    const nodeHourlySparse = {};
    const hourlyFallbackByDay = {};
    for (const [hk, hb] of Object.entries(hMap)) {
      const normKey = normalizeTrafficSlotKey(hk);
      if (!normKey || !hb || typeof hb !== "object") continue;
      const hIdx = slotIndexMap24.get(normKey);
      const dayPart = normKey.slice(0, 10);
      const dIdxFallback = dayIndexMap.get(dayPart);
      const slotMap = (hIdx !== undefined) ? (nodeHourlySparse[hIdx] || {}) : null;
      for (const [uidKey, uval] of Object.entries(hb)) {
        const up = Number(uval?.up || 0);
        const down = Number(uval?.down || 0);
        if (up <= 0 && down <= 0) continue;
        const baseUid = resolveBaseUid(nid, uidKey);
        if (slotMap) {
          const curPair = slotMap[baseUid] || [0, 0];
          slotMap[baseUid] = [curPair[0] + up, curPair[1] + down];
          hourlySeenUids.add(baseUid);
        }
        if (dIdxFallback !== undefined) {
          if (!hourlyFallbackByDay[dayPart]) hourlyFallbackByDay[dayPart] = {};
          const fCur = hourlyFallbackByDay[dayPart][baseUid] || [0, 0];
          hourlyFallbackByDay[dayPart][baseUid] = [fCur[0] + up, fCur[1] + down];
        }
      }
      if (slotMap && Object.keys(slotMap).length > 0) {
        nodeHourlySparse[hIdx] = slotMap;
      }
    }
    hourlyByNode[nid] = nodeHourlySparse;

    // 优先使用持久化 daily 桶，并与当日 hourly 聚合逐账号取较大值兜底（防止 daily 上线首日低估白天流量）
    const nodeDailySparse = {};
    for (let dIdx = 0; dIdx < dayKeysMonth.length; dIdx++) {
      const dk = dayKeysMonth[dIdx];
      const dayRec = dMap[dk];
      const dayOut = {};
      if (dayRec && typeof dayRec === "object") {
        for (const [uidKey, uval] of Object.entries(dayRec)) {
          const up = Number(uval?.up || 0);
          const down = Number(uval?.down || 0);
          if (up <= 0 && down <= 0) continue;
          const baseUid = resolveBaseUid(nid, uidKey);
          const curPair = dayOut[baseUid] || [0, 0];
          dayOut[baseUid] = [curPair[0] + up, curPair[1] + down];
          hourlySeenUids.add(baseUid);
        }
      }
      if (hourlyFallbackByDay[dk]) {
        for (const [baseUid, pair] of Object.entries(hourlyFallbackByDay[dk])) {
          const curPair = dayOut[baseUid] || [0, 0];
          dayOut[baseUid] = [Math.max(curPair[0], pair[0]), Math.max(curPair[1], pair[1])];
          hourlySeenUids.add(baseUid);
        }
      }
      if (Object.keys(dayOut).length > 0) {
        nodeDailySparse[dIdx] = dayOut;
      }
    }
    dailyByNode[nid] = nodeDailySparse;

    let nUp = 0;
    let nDown = 0;
    for (const [uidKey, uval] of Object.entries(mBucket)) {
      const up = Number(uval?.up || 0);
      const down = Number(uval?.down || 0);
      nUp += up;
      nDown += down;
      let baseUid = uidKey;
      let poolMatch = null;
      let retiredExit = false;
      const dotIdx = uidKey.indexOf(".");
      if (dotIdx > 0) {
        const candBase = uidKey.slice(0, dotIdx);
        const candExit = uidKey.slice(dotIdx + 1);
        poolMatch = poolExitLookup.get(`${nid}:${candExit}`) || null;
        if (poolMatch) {
          baseUid = candBase;
        } else if (knownUids.has(candBase)) {
          baseUid = candBase;
          retiredExit = true;
        }
      }
      if (!userTrafficByUid[baseUid]) {
        userTrafficByUid[baseUid] = { up: 0, down: 0, byNode: {}, byPool: {}, byPoolExit: {}, byRetiredExit: 0 };
      }
      userTrafficByUid[baseUid].up += up;
      userTrafficByUid[baseUid].down += down;
      if (poolMatch) {
        const pid = poolMatch.poolId;
        if (!userTrafficByUid[baseUid].byPool[pid]) userTrafficByUid[baseUid].byPool[pid] = { up: 0, down: 0 };
        userTrafficByUid[baseUid].byPool[pid].up += up;
        userTrafficByUid[baseUid].byPool[pid].down += down;
        if (!userTrafficByUid[baseUid].byPoolExit[pid]) userTrafficByUid[baseUid].byPoolExit[pid] = {};
        const exCur = userTrafficByUid[baseUid].byPoolExit[pid][poolMatch.exitTitle] || { up: 0, down: 0 };
        exCur.up += up;
        exCur.down += down;
        userTrafficByUid[baseUid].byPoolExit[pid][poolMatch.exitTitle] = exCur;
      } else if (retiredExit) {
        userTrafficByUid[baseUid].byRetiredExit += up + down;
      } else {
        const nbCur = userTrafficByUid[baseUid].byNode[nid] || { up: 0, down: 0 };
        nbCur.up += up;
        nbCur.down += down;
        userTrafficByUid[baseUid].byNode[nid] = nbCur;
      }
    }

    grandUp += nUp;
    grandDown += nDown;

    // 节点心跳健康评估（6h 低频空载心跳 + 30m 流量上报均刷新 last_heartbeat_at）
    const lastHbIso = rec?.last_heartbeat_at || rec?.updated_at || "";
    const lastHbMs = lastHbIso ? Date.parse(lastHbIso) : NaN;
    const ageHours = Number.isFinite(lastHbMs) ? ((nowMs - lastHbMs) / 3600000) : Infinity;
    let hbState = "online";
    if (!Number.isFinite(ageHours) || ageHours > 12) hbState = "offline";
    else if (ageHours > 7) hbState = "warn";
    const isActiveNode = Object.prototype.hasOwnProperty.call(vmsMeta || {}, nid);
    if (hbState === "online") onlineNodeCount++;
    if (isActiveNode) {
      activeNodeCount++;
      if (hbState === "online") activeOnlineCount++;
    }
    if (!isHistoricalMonth && hbState === "offline" && isActiveNode) {
      alerts.push({
        level: "danger",
        text: `节点 ${nLabel} (${nid}) 超过 12 小时未收到流量或心跳（末次: ${formatRelativeTimeZh(lastHbIso, nowMs)}），请检查定时上报`
      });
    } else if (!isHistoricalMonth && hbState === "warn" && isActiveNode) {
      alerts.push({
        level: "warn",
        text: `节点 ${nLabel} (${nid}) 距末次心跳已 ${formatRelativeTimeZh(lastHbIso, nowMs)}，请关注运行状态`
      });
    }

    nodeStatsList.push({
      nid,
      label: nLabel,
      up: nUp,
      down: nDown,
      total: nUp + nDown,
      rec,
      lastHbIso,
      hbState,
      isActiveNode
    });
  }

  // 当月与历史视图均过滤已退役且目标月 0 流量的历史节点卡片，避免带红点 0 B 卡片拉歪 4 列网格
  const visibleNodeStats = nodeStatsList.filter(ns => ns.isActiveNode || ns.total > 0);
  // 按本月流量降序排列节点卡片（视觉主次清晰），并保持 chartNodes 与之同步
  visibleNodeStats.sort((a, b) => (b.total - a.total) || a.nid.localeCompare(b.nid));
  const nodeIds = visibleNodeStats.map(n => n.nid);
  const chartNodes = visibleNodeStats.map(n => ({ id: n.nid, label: n.label }));
  const grandTotal = grandUp + grandDown;

  const fbItemsAll = Array.isArray(siteFeedback?.items) ? siteFeedback.items : [];
  const openFbCount = fbItemsAll.filter(it => it && (it.status === "open" || it.status === "progress")).length;

  const nodeSummaryCards = [];
  // 第 1 张：全网汇总总览卡（补齐 4 列视觉平衡，总览全网流量、上下行比例与心跳健康）
  const grandUpPct = grandTotal > 0 ? Math.min(100, (grandUp / grandTotal) * 100) : 0;
  const grandDownPct = grandTotal > 0 ? Math.max(0, 100 - grandUpPct) : 0;
  const hbDisplayTotal = activeNodeCount > 0 ? activeNodeCount : nodeStatsList.length;
  const hbDisplayOnline = activeNodeCount > 0 ? activeOnlineCount : onlineNodeCount;
  nodeSummaryCards.push(`
    <div class="stat-card stat-card-global">
      <div class="stat-head">
        <span>🌐 全网汇总 <small style="color:#94a3b8;">(${activeNodeCount || nodeStatsList.length} 在役${nodeStatsList.length > activeNodeCount && activeNodeCount > 0 ? ` / ${nodeStatsList.length} 含历史` : ""})</small></span>
        <span class="stat-pill${isHistoricalMonth ? ' pill-archive' : ''}">${isHistoricalMonth ? `${escapeHtml(monthKey)} 归档` : escapeHtml(monthKey)}</span>
      </div>
      <div class="stat-total" style="color:#38bdf8;">${escapeHtml(formatTrafficBytes(grandTotal))}</div>
      <div class="stat-bar" title="上行 ${grandUpPct.toFixed(1)}% · 下行 ${grandDownPct.toFixed(1)}%">
        <div class="stat-bar-up" style="width:${grandUpPct.toFixed(1)}%;"></div>
        <div class="stat-bar-down" style="width:${grandDownPct.toFixed(1)}%;"></div>
      </div>
      <div class="stat-sub">↑ ${escapeHtml(formatTrafficBytes(grandUp))} &nbsp;·&nbsp; ↓ ${escapeHtml(formatTrafficBytes(grandDown))}</div>
      <div class="stat-meta">
        <span>${hbDisplayOnline === hbDisplayTotal ? '🟢' : '🟡'} 在线心跳 ${hbDisplayOnline}/${hbDisplayTotal}</span>
        &nbsp;·&nbsp;
        <a href="#feedbackMgrSection" style="color:${openFbCount > 0 ? '#fbbf24' : '#94a3b8'};text-decoration:none;">💬 待办留言 ${openFbCount}</a>
      </div>
    </div>
  `);

  for (const ns of visibleNodeStats) {
    const { nid, label: nLabel, up: nUp, down: nDown, total: nTotal, rec, lastHbIso, hbState } = ns;
    const sharePct = grandTotal > 0 ? ((nTotal / grandTotal) * 100) : 0;
    const upPct = nTotal > 0 ? Math.min(100, (nUp / nTotal) * 100) : 0;
    const dnPct = nTotal > 0 ? Math.max(0, 100 - upPct) : 0;
    const updExact = rec?.updated_at
      ? new Date(rec.updated_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false })
      : "尚无流量上报";
    const hbExact = rec?.last_heartbeat_at
      ? new Date(rec.last_heartbeat_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false })
      : updExact;
    const hbRel = formatRelativeTimeZh(lastHbIso, nowMs);
    const hbDotColor = hbState === "online" ? "#34d399" : (hbState === "warn" ? "#fbbf24" : "#f87171");
    const hbLabel = rec?.last_heartbeat_at && rec?.last_heartbeat_at !== rec?.updated_at
      ? `心跳 ${hbRel}`
      : (rec?.updated_at ? `上报 ${hbRel}` : "尚无上报");

    // 物理网卡快照与底层损耗倍率（支持当月实时及 D1 按月归档快照；优先使用同刻快照 singbox_total_bytes 防时间差错位）
    let nicHtml = "";
    const snapNode = (nicSnapshot?.month === monthKey && nicSnapshot?.nodes && Object.prototype.hasOwnProperty.call(nicSnapshot.nodes, nid))
      ? nicSnapshot.nodes[nid]
      : null;
    const hasSnapBad = snapNode && snapNode.bad_wal_count !== undefined && snapNode.bad_wal_count !== null;
    const hasRecBad = rec && rec.bad_wal_count !== undefined && rec.bad_wal_count !== null;
    let snapBadWal = 0;
    if (hasSnapBad && hasRecBad) {
      const snapCapMs = Date.parse(snapNode.captured_at || nicSnapshot?.updated_at || "") || 0;
      const recHbMs = Math.max(Date.parse(rec.last_heartbeat_at || "") || 0, Date.parse(rec.updated_at || "") || 0);
      if (recHbMs > snapCapMs) {
        snapBadWal = Math.max(0, Number(rec.bad_wal_count) || 0);
      } else if (snapCapMs > recHbMs) {
        snapBadWal = Math.max(0, Number(snapNode.bad_wal_count) || 0);
      } else {
        snapBadWal = Math.max(0, Number(rec.bad_wal_count) || 0, Number(snapNode.bad_wal_count) || 0);
      }
    } else if (hasSnapBad) {
      snapBadWal = Math.max(0, Number(snapNode.bad_wal_count) || 0);
    } else if (hasRecBad) {
      snapBadWal = Math.max(0, Number(rec.bad_wal_count) || 0);
    }
    if (snapBadWal > 0 && !isHistoricalMonth && ns.isActiveNode) {
      alerts.push({
        level: "warn",
        text: `节点 ${nLabel} (${nid}) 检测到 ${snapBadWal} 个隔离 .bad WAL 批次（HTTP 400），请登录巡检 /var/lib/sing-box/pending`
      });
    }
    if (snapNode && Number(snapNode.net_total_bytes || 0) > 0) {
      const netTotal = Number(snapNode.net_total_bytes || 0);
      const netIn = Number(snapNode.net_in_bytes || 0);
      const netOut = Number(snapNode.net_out_bytes || 0);
      const hasSnapSb = snapNode.singbox_total_bytes !== undefined && snapNode.singbox_total_bytes !== null && snapNode.singbox_total_bytes !== "";
      const snapSbTotal = Number(snapNode.singbox_total_bytes || 0);
      const ratioDen = hasSnapSb ? snapSbTotal : nTotal;
      const isExtNic = snapNode.source === "ssh_proc_net_dev" || snapNode.source === "metrics_proc_net_dev";
      const monthStartSec = Math.floor(Date.parse(`${monthKey}-01T00:00:00+08:00`) / 1000);
      const bootTsSec = Number(snapNode.boot_ts || 0);
      const needsMonthBaseline = isExtNic && !snapNode.month_baselined && (!Number.isFinite(bootTsSec) || bootTsSec <= 0 || bootTsSec < monthStartSec);
      const ratio = (!needsMonthBaseline && ratioDen >= 10 * 1024 * 1024) ? (netTotal / (2 * ratioDen)) : 0;
      const ratioColor = ratio <= 1.25 ? "#34d399" : (ratio <= 1.45 ? "#fbbf24" : "#fb7185");
      const deltaRefEntry = (!isHistoricalMonth && nicDeltaRefDoc?.nodes && typeof nicDeltaRefDoc.nodes === "object" && Object.prototype.hasOwnProperty.call(nicDeltaRefDoc.nodes, nid))
        ? nicDeltaRefDoc.nodes[nid]
        : null;
      const recentRatioInfo = (!needsMonthBaseline && deltaRefEntry)
        ? computeRecentLossRatio(deltaRefEntry, monthKey, netTotal, ratioDen, snapNode.captured_at || nicSnapshot.updated_at || "")
        : null;
      const recentColor = recentRatioInfo
        ? (recentRatioInfo.ratio <= 1.25 ? "#34d399" : (recentRatioInfo.ratio <= 1.45 ? "#fbbf24" : "#fb7185"))
        : "";
      const snapIso = snapNode.captured_at || nicSnapshot.updated_at || "";
      const snapTime = snapIso
        ? new Date(snapIso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false })
        : "";
      const nicScopeTag = isExtNic
        ? (snapNode.source === "metrics_proc_net_dev"
          ? (snapNode.month_baselined ? "本月网卡自动随报" : "网卡自动随报累计")
          : (snapNode.month_baselined ? "本月网卡增量" : "SSH 网卡累计"))
        : "物理网卡";
      const nicTip = `${nicScopeTag}入 ${formatTrafficBytes(netIn)} / 出 ${formatTrafficBytes(netOut)}`
        + (snapSbTotal > 0 ? ` · 快照同刻代理 ${formatTrafficBytes(snapSbTotal)}` : "")
        + (recentRatioInfo ? ` · 近${recentRatioInfo.windowLabel} Δ网卡 ${formatTrafficBytes(recentRatioInfo.deltaNetBytes)} / Δ代理 ${formatTrafficBytes(recentRatioInfo.deltaSbBytes)}` : "")
        + (snapNode.ram_total_mb ? ` · 内存 ${snapNode.ram_used_mb ?? "?"}/${snapNode.ram_total_mb}MB` : "")
        + (snapBadWal > 0 ? ` · ⚠️ 损坏WAL ${snapBadWal} 批` : "")
        + (snapNode.expires_at ? ` · 到期 ${snapNode.expires_at}` : "")
        + (snapTime ? ` · 审计同步于 ${snapTime}` : "");
      const badWalBadge = snapBadWal > 0
        ? ` &nbsp;·&nbsp; <span style="color:#fbbf24;font-weight:700;" title="节点 /var/lib/sing-box/pending 存在 ${snapBadWal} 个 HTTP 400 隔离 .bad 批次">⚠️ .bad WAL: ${snapBadWal}</span>`
        : "";
      const recentHtml = recentRatioInfo
        ? ` &nbsp;·&nbsp; <span title="近 ${escapeHtml(recentRatioInfo.windowLabel)} 增量损耗比 (Δ网卡 / 2×Δ代理)">近${escapeHtml(recentRatioInfo.windowLabel)} <strong style="color:${recentColor};">${recentRatioInfo.ratio.toFixed(2)}×</strong></span>`
        : "";
      const ratioHtml = needsMonthBaseline
        ? ` &nbsp;·&nbsp; <span style="color:#94a3b8;" title="跨月前未建立月度网卡基线，首次跨月后自动校准为精准月度倍率">待基准校准</span>`
        : (ratio > 0 ? ` &nbsp;·&nbsp; ${recentRatioInfo ? "月累计" : "损耗比"} <strong style="color:${ratioColor};">${ratio.toFixed(2)}×</strong>${recentHtml}` : "");
      nicHtml = `<div class="stat-nic" title="${escapeHtml(nicTip)}">网卡 <strong>${escapeHtml(formatTrafficBytes(netTotal))}</strong>${ratioHtml}${badWalBadge}</div>`;
    } else if (snapBadWal > 0 && !isHistoricalMonth) {
      nicHtml = `<div class="stat-nic" title="节点 /var/lib/sing-box/pending 存在 ${snapBadWal} 个 HTTP 400 隔离 .bad 批次"><span style="color:#fbbf24;font-weight:700;">⚠️ 检测到 ${snapBadWal} 个隔离 .bad WAL 批次</span></div>`;
    }

    nodeSummaryCards.push(`
      <div class="stat-card">
        <div class="stat-head">
          <span class="stat-node-title"><span class="hb-dot" style="background:${hbDotColor};box-shadow:0 0 6px ${hbDotColor};" title="末次心跳: ${escapeHtml(hbExact)}"></span>${escapeHtml(nLabel)} <small style="color:#64748b;">(${escapeHtml(nid)})</small></span>
          <span class="stat-pill">${grandTotal > 0 ? `占比 ${sharePct.toFixed(1)}%` : escapeHtml(monthKey)}</span>
        </div>
        <div class="stat-total">${escapeHtml(formatTrafficBytes(nTotal))}</div>
        <div class="stat-bar" title="上行 ${upPct.toFixed(1)}% · 下行 ${dnPct.toFixed(1)}%">
          <div class="stat-bar-up" style="width:${upPct.toFixed(1)}%;"></div>
          <div class="stat-bar-down" style="width:${dnPct.toFixed(1)}%;"></div>
        </div>
        <div class="stat-sub">↑ ${escapeHtml(formatTrafficBytes(nUp))} &nbsp;·&nbsp; ↓ ${escapeHtml(formatTrafficBytes(nDown))}</div>
        ${nicHtml}
        <div class="stat-meta" title="末次流量: ${escapeHtml(updExact)} | 末次心跳: ${escapeHtml(hbExact)}">${escapeHtml(hbLabel)} <span style="color:#475569;">· ${escapeHtml(updExact.replace(/^\d{4}\//, ""))}</span></div>
      </div>
    `);
  }

  for (const p of Object.values(poolStats)) {
    const pctClamped = Math.max(0, Math.min(100, Number(p.pct || 0)));
    const barColor = pctClamped >= 90 ? "#ef4444" : (pctClamped >= 70 ? "#f59e0b" : "#34d399");
    const isOver = p.usedBytes > p.quotaBytes;
    const exitTop = Object.entries(p.byExit || {})
      .map(([et, ev]) => [et, Number(ev.up || 0) + Number(ev.down || 0)])
      .filter(([, tot]) => tot > 0)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([et, tot]) => `${escapeHtml(et)} ${escapeHtml(formatTrafficBytes(tot))}`)
      .join(" · ");
    nodeSummaryCards.push(`
      <div class="stat-card" style="border-color:rgba(34,211,238,0.4);">
        <div class="stat-head">
          <span>🌐 ${escapeHtml(p.label)}共享池 <small style="color:#64748b;">(${escapeHtml(p.quotaGb)}GB · ${escapeHtml(p.resetDay)}号重置)</small></span>
          <span class="stat-pill">${escapeHtml(monthKey)}</span>
        </div>
        <div class="stat-total" style="color:${isOver ? '#f87171' : '#22d3ee'};">
          ${isOver ? `超额 +${escapeHtml(formatTrafficBytes(p.usedBytes - p.quotaBytes))}` : `余 ${escapeHtml(formatTrafficBytes(p.remainBytes))}`}
        </div>
        <div style="width:100%;height:6px;background:#0f172a;border-radius:999px;overflow:hidden;margin:0.45rem 0 0.35rem;border:1px solid #334155;">
          <div style="width:${pctClamped.toFixed(1)}%;height:100%;background:${barColor};"></div>
        </div>
        <div class="stat-sub">已用 ${escapeHtml(formatTrafficBytes(p.usedBytes))} (${Number(p.pct || 0).toFixed(1)}%) · ↑ ${escapeHtml(formatTrafficBytes(p.up))} / ↓ ${escapeHtml(formatTrafficBytes(p.down))}</div>
        <div class="stat-meta">${exitTop || "本月尚无落地转发消耗"}</div>
      </div>
    `);
  }

  const [tokenStatsList, subMetaList] = await loadTokenAuditMaps(env, tokenHashPepper || adminKey, tokens);

  // 先构建每条账号聚合数据，统一按【管理员置顶 -> 本月流量降序 -> UID 升序】排列，确保表格与图表药丸顺序完全一致
  const accountEntries = [];
  for (let tkIdx = 0; tkIdx < tokens.length; tkIdx++) {
    const tk = tokens[tkIdx];
    const stats = tokenStatsList[tkIdx];
    const subMeta = subMetaList[tkIdx];
    const name = whitelistMap[tk];
    const accObj = accountsMap?.[tk] || {};
    const uid = accObj.uid || "";
    const isAdm = isAdminToken(tk, accountsMap);
    const uTraffic = (uid && userTrafficByUid[uid]) ? userTrafficByUid[uid] : { up: 0, down: 0, byNode: {}, byPool: {}, byPoolExit: {}, byRetiredExit: 0 };
    const uTotal = uTraffic.up + uTraffic.down;
    accountEntries.push({ tk, stats, subMeta, name, uid, isAdm, uTraffic, uTotal });
  }
  accountEntries.sort((a, b) => {
    if (a.isAdm !== b.isAdm) return a.isAdm ? -1 : 1;
    if (b.uTotal !== a.uTotal) return b.uTotal - a.uTotal;
    return String(a.uid || a.name).localeCompare(String(b.uid || b.name));
  });

  let rows = "";
  const seenUids = new Set();
  const chartUsers = [];
  const csvExportRows = [];
  const staleSubUsers = [];
  const riskAlertUsers = [];
  const USER_CHART_PALETTE = ["#34d399", "#fbbf24", "#a78bfa", "#fb7185", "#22d3ee", "#fb923c", "#818cf8", "#2dd4bf"];
  let nonAdminColorIdx = 0;
  const pickUserColor = (isAdm) => {
    if (isAdm) return "#38bdf8";
    const col = USER_CHART_PALETTE[nonAdminColorIdx % USER_CHART_PALETTE.length];
    nonAdminColorIdx++;
    return col;
  };

  const buildUserBreakdown = (trafficObj) => {
    const perNodeParts = nodeIds.map(nid => {
      const nb = trafficObj.byNode?.[nid];
      if (!nb || (nb.up + nb.down) <= 0) return "";
      const nLabel = vmsMeta?.[nid]?.label || nid;
      return `<div class="node-bd-line">${escapeHtml(nLabel)}: <strong>${escapeHtml(formatTrafficBytes(nb.up + nb.down))}</strong></div>`;
    }).filter(Boolean);
    const perNodePlain = nodeIds.map(nid => {
      const nb = trafficObj.byNode?.[nid];
      if (!nb || (nb.up + nb.down) <= 0) return "";
      const nLabel = vmsMeta?.[nid]?.label || nid;
      return `${nLabel}:${formatTrafficBytes(nb.up + nb.down)}`;
    }).filter(Boolean);
    for (const [pid, pb] of Object.entries(trafficObj.byPool || {})) {
      if (!pb || (pb.up + pb.down) <= 0) continue;
      const pLabel = relayPoolsMeta?.[pid]?.label || pid;
      const exList = Object.entries(trafficObj.byPoolExit?.[pid] || {})
        .map(([et, ev]) => [et, Number(ev.up || 0) + Number(ev.down || 0)])
        .filter(([, tot]) => tot > 0)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([et, tot]) => `${escapeHtml(et)} ${escapeHtml(formatTrafficBytes(tot))}`)
        .join(" / ");
      perNodeParts.push(`<div class="node-bd-line">🌐 ${escapeHtml(pLabel)}: <strong>${escapeHtml(formatTrafficBytes(pb.up + pb.down))}</strong>${exList ? ` <small style="color:#94a3b8;">(${exList})</small>` : ""}</div>`);
      perNodePlain.push(`${pLabel}:${formatTrafficBytes(pb.up + pb.down)}`);
    }
    if (trafficObj.byRetiredExit > 0) {
      perNodeParts.push(`<div class="node-bd-line">已下线落地: <strong>${escapeHtml(formatTrafficBytes(trafficObj.byRetiredExit))}</strong></div>`);
      perNodePlain.push(`已下线落地:${formatTrafficBytes(trafficObj.byRetiredExit)}`);
    }
    return {
      html: perNodeParts.join("") || `<span style="color:#64748b;">暂无消耗</span>`,
      plain: perNodePlain
    };
  };

  for (const entry of accountEntries) {
    const { tk, stats, subMeta, name, uid, isAdm, uTraffic, uTotal } = entry;
    if (uid) {
      seenUids.add(uid);
      chartUsers.push({
        uid,
        label: name,
        color: pickUserColor(isAdm),
        isAdmin: isAdm
      });
    }

    const breakdown = buildUserBreakdown(uTraffic);
    const perNodePlain = breakdown.plain;
    const nodeBreakdownHtml = breakdown.html;

    const analysis = analyzeTokenStats(stats, nowMs);
    const { count, entries, ips24h, ips7d, subnets24h, level, reason } = analysis;
    const lastSeenIso = stats?.last_seen || "";
    const lastSeenMs = lastSeenIso ? Date.parse(lastSeenIso) : 0;
    const lastSeenExact = lastSeenIso ? new Date(lastSeenIso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }) : "未访问";
    const lastSeenRel = lastSeenIso ? formatRelativeTimeZh(lastSeenIso, nowMs) : "未访问";
    const rawSubIsoA = subMeta?.last_sub_at || "";
    const rawSubUaA = subMeta?.last_sub_ua || "";
    const subIsoA = (rawSubIsoA && (!rawSubUaA || isProxyClientUa(rawSubUaA))) ? rawSubIsoA : "";
    const rawSubIsoB = stats?.last_sub_at || "";
    const rawSubUaB = stats?.last_sub_ua || "";
    const subIsoB = (rawSubIsoB && (!rawSubUaB || isProxyClientUa(rawSubUaB))) ? rawSubIsoB : "";
    const subMsA = subIsoA ? (Date.parse(subIsoA) || 0) : 0;
    const subMsB = subIsoB ? (Date.parse(subIsoB) || 0) : 0;
    const lastSubMs = Math.max(subMsA, subMsB);
    const lastSubIso = subMsA >= subMsB ? subIsoA : subIsoB;
    const lastSubExact = lastSubIso ? new Date(lastSubIso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }) : "";
    const lastSubRel = lastSubIso ? formatRelativeTimeZh(lastSubIso, nowMs) : "";

    // 高流量但长期未更新订阅检测（优先取独立 submeta:<token> 时间戳；无 submeta 时仅采信最近一次携带代理客户端 UA 的 IP 访问时间，或全量 UA 均为代理客户端时才回退 lastSeenMs，杜绝网页/探测访问掩盖过期订阅）
    const uaKeys = Object.keys(stats?.uas || {});
    const hasAnyClientUa = uaKeys.some(u => isProxyClientUa(u));
    const allClientUas = uaKeys.length > 0 && uaKeys.every(u => isProxyClientUa(u));
    const hasOnlyBrowserUa = uaKeys.length > 0 && !hasAnyClientUa && uaKeys.every(u => /mozilla\/5\.0/i.test(u));
    let clientIpSubMs = 0;
    for (const ipInfo of Object.values(stats?.ips || {})) {
      if (ipInfo && typeof ipInfo === "object" && isProxyClientUa(ipInfo.ua)) {
        const ipTs = ipInfo.last_seen ? (Date.parse(ipInfo.last_seen) || 0) : 0;
        if (ipTs > clientIpSubMs) clientIpSubMs = ipTs;
      }
    }
    const effectiveSubMs = lastSubMs > 0
      ? lastSubMs
      : (clientIpSubMs > 0 ? clientIpSubMs : (allClientUas ? lastSeenMs : 0));
    const isStaleSub = (!isHistoricalMonth)
      && (uTotal >= 100 * 1024 * 1024)
      && (!effectiveSubMs || (latestChangelogMs > 0 && effectiveSubMs < latestChangelogMs));
    if (isStaleSub) {
      staleSubUsers.push(`${uid || name} (${formatTrafficBytes(uTotal)})`);
    }

    let riskBadge = `<span class="badge" style="background:#064e3b;color:#6ee7b7;">🟢 正常自用</span>`;
    let riskPlain = "正常自用";
    if (level === "high") {
      riskBadge = `<span class="badge" style="background:#7f1d1d;color:#fca5a5;">🔴 极高危 (${escapeHtml(reason)})</span>`;
      riskPlain = `极高危(${reason})`;
      riskAlertUsers.push(`${uid || name}: ${reason}`);
    } else if (level === "warn") {
      riskBadge = `<span class="badge" style="background:#78350f;color:#fde68a;">🟡 重点关注 (${escapeHtml(reason)})</span>`;
      riskPlain = `重点关注(${reason})`;
      riskAlertUsers.push(`${uid || name}: ${reason}`);
    }
    if (isStaleSub) {
      const effSubExact = effectiveSubMs > 0
        ? new Date(effectiveSubMs).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false })
        : "";
      const staleTip = lastSubExact
        ? `本月已消耗 ${formatTrafficBytes(uTotal)}，但上次客户端拉取订阅 (${lastSubExact}) 早于最新更新日志 (${latestChangelogDate})，建议提醒刷新订阅`
        : (effSubExact
          ? `本月已消耗 ${formatTrafficBytes(uTotal)}，但上次客户端访问 (${effSubExact}) 早于最新更新日志 (${latestChangelogDate})，建议提醒刷新订阅`
          : (hasOnlyBrowserUa && lastSeenMs
            ? `本月已消耗 ${formatTrafficBytes(uTotal)}，近期仅打开过网页控制台 (${lastSeenExact}) 尚未在客户端拉取新版订阅，建议提醒刷新`
            : (lastSeenMs
              ? `本月已消耗 ${formatTrafficBytes(uTotal)}，近期仅检测到网页或探测访问 (${lastSeenExact})、无有效客户端拉取记录，建议提醒刷新`
              : `本月已消耗 ${formatTrafficBytes(uTotal)}，但从未拉取新版订阅（可能仍在使用旧版 Brutal 订阅），建议提醒刷新`)));
      riskBadge += `<div style="margin-top:0.32rem;"><span class="badge badge-stale" title="${escapeHtml(staleTip)}">⚠️ 待刷新订阅</span></div>`;
    }

    let ipDetails = entries.slice(0, 4).map(item => {
      const cUpper = String(item.country || "").toUpperCase();
      const isForeign = cUpper !== "" && cUpper !== "CN" && cUpper !== "XX";
      const clientHint = formatUaClientHint(item.ua);
      const uaSuffix = clientHint ? ` · <span class="ua-chip">${escapeHtml(clientHint)}</span>` : "";
      const rawTip = item.ua ? ` title="完整 UA: ${escapeHtml(item.ua)}"` : "";
      const tag = `<span class="ip-entry"${rawTip}>${escapeHtml(item.ip)} (${escapeHtml(item.country)}${uaSuffix})</span>`;
      return isForeign ? `<span style="color:#fca5a5;font-weight:600;">⚠️ ${tag}</span>` : tag;
    }).join("<br>");
    if (entries.length > 4) ipDetails += `<br><span style="color:#64748b;">…等共 ${entries.length} 个历史 IP</span>`;
    if (!ipDetails) ipDetails = `<span style="color:#64748b;">无记录</span>`;

    const maskedTk = maskToken(tk);
    const resetId = await hmacSha256Hex(adminKey, "portal-reset-id-v2:" + tk);
    const uidBadge = uid ? ` <span style="color:#38bdf8;font-weight:600;">[${escapeHtml(uid)}]</span>` : "";
    const resetTrafficBtn = (uid && !isHistoricalMonth)
      ? `<button class="btn-reset" data-uid="${escapeHtml(uid)}" data-label="${escapeHtml(name)}" onclick="resetTraffic(this.dataset.uid, this.dataset.label)">清流量</button>`
      : "";
    const sparkCellHtml = (uid && !isHistoricalMonth)
      ? `<div class="spark-cell" data-spark-uid="${escapeHtml(uid)}" onclick="toggleChartUser(this.dataset.sparkUid)" title="点击在上方趋势图聚焦该账号的上/下行明细"><div class="spark-svg"></div><div class="spark-meta">12h: --</div></div>`
      : `<span style="color:#64748b;font-size:0.75rem;">${isHistoricalMonth ? "归档月" : "--"}</span>`;

    const uSharePct = grandTotal > 0 ? ((uTotal / grandTotal) * 100) : 0;
    csvExportRows.push({
      month: monthKey,
      uid: uid || "-",
      label: name,
      total_gb: Number((uTotal / (1024 ** 3)).toFixed(3)),
      up_gb: Number((uTraffic.up / (1024 ** 3)).toFixed(3)),
      down_gb: Number((uTraffic.down / (1024 ** 3)).toFixed(3)),
      share_pct: Number(uSharePct.toFixed(1)),
      nodes: perNodePlain.join(" | ") || "无",
      ips_24h: ips24h.length,
      subnets_24h: subnets24h,
      visits: count,
      last_seen: lastSeenExact,
      risk: riskPlain + (isStaleSub ? ";待刷新订阅" : "")
    });

    rows += `
      <tr class="acc-row" data-is-admin="${isAdm ? '1' : '0'}" data-sort-total="${uTotal}" data-sort-ts="${lastSeenMs || 0}" data-uid="${escapeHtml(uid)}">
        <td><strong>${escapeHtml(name)}</strong>${uidBadge}<br><small style="color:#94a3b8;">${escapeHtml(maskedTk)}</small></td>
        <td>
          <span style="font-weight:700;color:${uTotal > 0 ? '#38bdf8' : '#64748b'};font-size:0.95rem;">${escapeHtml(formatTrafficBytes(uTotal))}</span>${uTotal > 0 && grandTotal > 0 ? ` <small style="color:#64748b;">(${uSharePct.toFixed(1)}%)</small>` : ""}
          <br><small style="color:#94a3b8;">↑ ${escapeHtml(formatTrafficBytes(uTraffic.up))} / ↓ ${escapeHtml(formatTrafficBytes(uTraffic.down))}</small>
        </td>
        <td>${sparkCellHtml}</td>
        <td><div class="node-bd-wrap">${nodeBreakdownHtml}</div></td>
        <td>
          <span style="font-weight:700;color:${subnets24h >= 4 ? '#f87171' : '#34d399'}">${ips24h.length}</span> IP /
          <span style="font-weight:700;color:${subnets24h >= 4 ? '#f87171' : '#38bdf8'}">${subnets24h}</span> 段
          <br><small style="color:#64748b;">7d: ${ips7d.length} IP · 累计 ${count} 次</small>
        </td>
        <td><small style="color:#cbd5e1;line-height:1.5;display:inline-block;">${ipDetails}</small></td>
        <td title="${escapeHtml(lastSeenExact + (lastSubExact ? ` | 订阅拉取: ${lastSubExact}` : ""))}">
          <div style="color:${lastSeenMs ? '#e2e8f0' : '#64748b'};font-size:0.82rem;font-weight:600;white-space:nowrap;">${escapeHtml(lastSeenRel)}</div>
          ${lastSeenMs ? `<small style="color:#64748b;font-size:0.72rem;white-space:nowrap;">${escapeHtml(lastSeenExact.replace(/^\d{4}\//, ""))}</small>` : ""}
          ${lastSubMs ? `<div style="color:#34d399;font-size:0.71rem;white-space:nowrap;margin-top:0.12rem;" title="末次订阅拉取: ${escapeHtml(lastSubExact)}">订阅: ${escapeHtml(lastSubRel)}</div>` : ""}
        </td>
        <td>${riskBadge}</td>
        <td>
          <div style="display:flex;gap:0.32rem;flex-wrap:wrap;">
            <button class="btn-reset btn-copy-link" type="button" data-reset-id="${escapeHtml(resetId)}" data-label="${escapeHtml(name)}" onclick="copyUserPortalLink(this.dataset.resetId, this.dataset.label)" title="按需向服务端签发并复制该账号专属门户链接（DOM 零明文凭据）">🔗 复链接</button>
            ${!isHistoricalMonth ? `<button class="btn-reset" type="button" data-reset-id="${escapeHtml(resetId)}" data-masked="${escapeHtml(maskedTk)}" data-label="${escapeHtml(name)}" onclick="resetRecord(this.dataset.resetId, this.dataset.label, this.dataset.masked)">清访问</button>` : ""}
            ${resetTrafficBtn}
          </div>
        </td>
      </tr>
    `;
  }

  if (riskAlertUsers.length > 0) {
    alerts.unshift({ level: "danger", text: `防泄露重点关注: ${riskAlertUsers.join("、")}` });
  }
  if (staleSubUsers.length > 0) {
    alerts.push({ level: "warn", text: `以下活跃账号可能未刷新最新订阅（建议提醒更新）: ${staleSubUsers.join("、")}` });
  }
  if (openFbCount > 0) {
    alerts.push({ level: "info", text: `当前有 ${openFbCount} 条待处理的用户留言反馈`, href: "#feedbackMgrSection" });
  }

  // 展示已注销/过渡账号（如 legacy 等）的残留本月流量（按总流量降序）
  const orphanUidList = Object.entries(userTrafficByUid)
    .filter(([uid, v]) => !seenUids.has(uid) && (v.up + v.down) > 0)
    .sort((a, b) => (b[1].up + b[1].down) - (a[1].up + a[1].down));
  for (const [uid] of orphanUidList) {
    chartUsers.push({ uid, label: "历史/未归属", color: pickUserColor(false), isAdmin: false });
  }
  for (const uid of hourlySeenUids) {
    if (!seenUids.has(uid) && !chartUsers.some(u => u.uid === uid)) {
      chartUsers.push({ uid, label: "历史/未归属", color: pickUserColor(false), isAdmin: false });
    }
  }
  const visibleHourlyByNode = {};
  const visibleDailyByNode = {};
  for (const nid of nodeIds) {
    if (hourlyByNode[nid]) visibleHourlyByNode[nid] = hourlyByNode[nid];
    if (dailyByNode[nid]) visibleDailyByNode[nid] = dailyByNode[nid];
  }
  const hourlyChartPayload = {
    monthKey,
    isHistorical: isHistoricalMonth,
    hours24: isHistoricalMonth ? [] : slotKeys24h,
    days: dayKeysMonth,
    users: chartUsers,
    nodes: chartNodes,
    byNode24: isHistoricalMonth ? {} : visibleHourlyByNode,
    dailyByNode: visibleDailyByNode
  };

  const orphanUidRows = orphanUidList
    .map(([uid, v]) => {
      const oTotal = v.up + v.down;
      const oSharePct = grandTotal > 0 ? ((oTotal / grandTotal) * 100) : 0;
      const oBreakdown = buildUserBreakdown(v);
      csvExportRows.push({
        month: monthKey,
        uid: uid,
        label: "历史/未归属",
        total_gb: Number((oTotal / (1024 ** 3)).toFixed(3)),
        up_gb: Number((v.up / (1024 ** 3)).toFixed(3)),
        down_gb: Number((v.down / (1024 ** 3)).toFixed(3)),
        share_pct: Number(oSharePct.toFixed(1)),
        nodes: oBreakdown.plain.join(" | ") || "无",
        ips_24h: 0,
        subnets_24h: 0,
        visits: 0,
        last_seen: "历史账号",
        risk: "已移出白名单"
      });
      const oSparkHtml = !isHistoricalMonth
        ? `<div class="spark-cell" data-spark-uid="${escapeHtml(uid)}" onclick="toggleChartUser(this.dataset.sparkUid)" title="点击在上方趋势图聚焦该账号的上/下行明细"><div class="spark-svg"></div><div class="spark-meta">12h: --</div></div>`
        : `<span style="color:#64748b;font-size:0.75rem;">归档月</span>`;
      return `<tr class="orphan-row">
        <td><strong>历史/未归属</strong> <span style="color:#fbbf24;">[${escapeHtml(uid)}]</span></td>
        <td><span style="font-weight:700;color:#fbbf24;">${escapeHtml(formatTrafficBytes(oTotal))}</span><br><small style="color:#94a3b8;">↑ ${escapeHtml(formatTrafficBytes(v.up))} / ↓ ${escapeHtml(formatTrafficBytes(v.down))}</small></td>
        <td>${oSparkHtml}</td>
        <td><div class="node-bd-wrap">${oBreakdown.html}</div></td>
        <td colspan="4"><small style="color:#64748b;">已不在白名单的旧账号标识流量</small></td>
        <td>${isHistoricalMonth ? '<span style="color:#64748b;font-size:0.75rem;">归档只读</span>' : `<button class="btn-reset" data-uid="${escapeHtml(uid)}" data-label="${escapeHtml(uid)}" onclick="resetTraffic(this.dataset.uid, this.dataset.label)">清流量</button>`}</td>
      </tr>`;
    }).join("");

  const alertStripHtml = (isHistoricalMonth || alerts.length > 0) ? `
    <div class="alert-strip">
      ${isHistoricalMonth ? `<div class="alert-chip alert-archive">📅 当前正在查看历史归档月份 <strong>${escapeHtml(monthKey)}</strong>（只读模式，清空操作已锁定） <a href="/admin" style="color:#38bdf8;margin-left:0.4rem;">返回本月 (${escapeHtml(currentMonthKey)})</a></div>` : ""}
      ${alerts.map(a => {
        const cls = a.level === "danger" ? "alert-danger" : (a.level === "warn" ? "alert-warn" : "alert-info");
        const icon = a.level === "danger" ? "🚨" : (a.level === "warn" ? "⚠️" : "💬");
        const inner = a.href
          ? `<a href="${escapeHtml(a.href)}" style="color:inherit;text-decoration:none;">${icon} ${escapeHtml(a.text)} →</a>`
          : `${icon} ${escapeHtml(a.text)}`;
        return `<div class="alert-chip ${cls}">${inner}</div>`;
      }).join("")}
    </div>
  ` : "";

  const monthOptionsHtml = availableMonths.map(mk => {
    const lbl = mk === currentMonthKey ? `${mk} (本月)` : `${mk} (归档)`;
    return `<option value="${escapeHtml(mk)}"${mk === monthKey ? " selected" : ""}>📅 ${escapeHtml(lbl)}</option>`;
  }).join("");

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>网关安全审计与账号流量看板</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #0f172a; color: #f8fafc; padding: 1.75rem 1rem 2.5rem; display: flex; justify-content: center; }
    .container { max-width: 1320px; width: 100%; }
    .header { margin-bottom: 1.15rem; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.85rem; border-bottom: 1px solid #334155; padding-bottom: 0.95rem; }
    .header-actions { display: flex; gap: 0.48rem; align-items: center; flex-wrap: wrap; }
    h1 { font-size: 1.45rem; font-weight: 700; color: #fff; }
    .alert-strip { display: flex; flex-direction: column; gap: 0.45rem; margin-bottom: 1.15rem; }
    .alert-chip { padding: 0.55rem 0.9rem; border-radius: 9px; font-size: 0.82rem; font-weight: 600; display: flex; align-items: center; flex-wrap: wrap; gap: 0.35rem; border: 1px solid transparent; }
    .alert-danger { background: rgba(127, 29, 29, 0.35); border-color: rgba(248, 113, 113, 0.45); color: #fecaca; }
    .alert-warn { background: rgba(120, 53, 15, 0.32); border-color: rgba(251, 191, 36, 0.42); color: #fde68a; }
    .alert-info { background: rgba(14, 116, 144, 0.25); border-color: rgba(56, 189, 248, 0.38); color: #bae6fd; }
    .alert-archive { background: rgba(51, 65, 85, 0.5); border-color: rgba(148, 163, 184, 0.45); color: #e2e8f0; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(245px, 1fr)); gap: 0.95rem; margin-bottom: 1.35rem; }
    .stat-card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.05rem 1.2rem; box-shadow: 0 8px 20px rgba(0,0,0,0.35); display: flex; flex-direction: column; }
    .stat-card-global { background: linear-gradient(145deg, rgba(30,41,59,0.98) 0%, rgba(15,35,60,0.96) 100%); border-color: rgba(56, 189, 248, 0.42); }
    .stat-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; font-weight: 700; color: #e2e8f0; margin-bottom: 0.45rem; }
    .stat-node-title { display: inline-flex; align-items: center; gap: 0.42rem; min-width: 0; }
    .hb-dot { width: 8px; height: 8px; border-radius: 999px; display: inline-block; flex-shrink: 0; }
    .stat-pill { background: rgba(56, 189, 248, 0.14); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.35); padding: 0.12rem 0.5rem; border-radius: 999px; font-size: 0.72rem; white-space: nowrap; }
    .stat-pill.pill-archive { background: rgba(148, 163, 184, 0.18); color: #e2e8f0; border-color: rgba(148, 163, 184, 0.45); }
    .stat-total { font-size: 1.55rem; font-weight: 800; color: #34d399; letter-spacing: 0.01em; font-variant-numeric: tabular-nums; }
    .stat-bar { display: flex; width: 100%; height: 5px; background: #0f172a; border-radius: 999px; overflow: hidden; margin: 0.42rem 0 0.35rem; }
    .stat-bar-up { background: #fbbf24; height: 100%; }
    .stat-bar-down { background: #38bdf8; height: 100%; }
    .stat-sub { font-size: 0.81rem; color: #cbd5e1; font-variant-numeric: tabular-nums; }
    .stat-nic { font-size: 0.76rem; color: #94a3b8; margin-top: 0.35rem; padding: 0.22rem 0.5rem; background: rgba(15, 23, 42, 0.55); border: 1px solid rgba(51, 65, 85, 0.7); border-radius: 6px; font-variant-numeric: tabular-nums; }
    .stat-nic strong { color: #e2e8f0; }
    .stat-meta { font-size: 0.74rem; color: #64748b; margin-top: auto; padding-top: 0.45rem; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; overflow-x: auto; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    th { background: #0f172a; padding: 0.85rem 0.85rem; font-size: 0.77rem; color: #94a3b8; font-weight: 600; text-transform: uppercase; border-bottom: 1px solid #334155; white-space: nowrap; }
    th.sortable { cursor: pointer; user-select: none; transition: color 0.15s; }
    th.sortable:hover { color: #38bdf8; }
    td { padding: 0.82rem 0.85rem; font-size: 0.85rem; border-bottom: 1px solid #334155; vertical-align: middle; }
    tr:last-child td { border-bottom: none; }
    tr:hover { background: #243248; }
    .node-bd-wrap { display: flex; flex-direction: column; gap: 0.16rem; font-size: 0.78rem; color: #cbd5e1; }
    .node-bd-line { white-space: nowrap; font-variant-numeric: tabular-nums; }
    .ua-chip { color: #94a3b8; }
    .ip-entry { white-space: nowrap; }
    .badge { display: inline-block; padding: 0.23rem 0.52rem; border-radius: 5px; font-size: 0.74rem; font-weight: 600; white-space: nowrap; }
    .badge-stale { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.42); font-size: 0.71rem; padding: 0.18rem 0.46rem; }
    .btn-primary { background: #38bdf8; color: #0f172a; border: none; padding: 0.46rem 0.88rem; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 0.82rem; text-decoration: none; display: inline-flex; align-items: center; gap: 0.3rem; }
    .btn-primary:hover { background: #0ea5e9; }
    .btn-ghost { background: rgba(30, 41, 59, 0.9); color: #cbd5e1; border: 1px solid #475569; padding: 0.44rem 0.78rem; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 0.8rem; text-decoration: none; display: inline-flex; align-items: center; gap: 0.3rem; transition: all 0.15s; }
    .btn-ghost:hover { border-color: #38bdf8; color: #f8fafc; background: rgba(56, 189, 248, 0.12); }
    .btn-ghost.has-pending { border-color: rgba(251, 191, 36, 0.55); color: #fde68a; background: rgba(245, 158, 11, 0.12); }
    .danger-menu { position: relative; display: inline-block; }
    .danger-menu > summary { list-style: none; background: rgba(239, 68, 68, 0.13); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.42); padding: 0.44rem 0.78rem; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 0.8rem; user-select: none; }
    .danger-menu > summary::-webkit-details-marker { display: none; }
    .danger-menu[open] > summary, .danger-menu > summary:hover { background: rgba(239, 68, 68, 0.25); }
    .danger-menu-list { position: absolute; right: 0; top: calc(100% + 6px); min-width: 175px; background: #0f172a; border: 1px solid rgba(239, 68, 68, 0.45); border-radius: 9px; padding: 0.42rem; display: flex; flex-direction: column; gap: 0.35rem; z-index: 60; box-shadow: 0 14px 32px rgba(0,0,0,0.65); }
    .danger-menu-list .btn-danger { width: 100%; text-align: left; padding: 0.42rem 0.65rem; font-size: 0.78rem; }
    .btn-danger { background: rgba(239, 68, 68, 0.15); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); padding: 0.5rem 0.95rem; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 0.84rem; }
    .btn-danger:hover { background: rgba(239, 68, 68, 0.3); }
    .btn-reset { background: transparent; color: #94a3b8; border: 1px solid #475569; padding: 0.26rem 0.52rem; border-radius: 6px; font-size: 0.75rem; font-weight: 600; cursor: pointer; white-space: nowrap; }
    .btn-reset:hover { color: #fca5a5; border-color: #ef4444; background: rgba(239, 68, 68, 0.12); }
    .btn-copy-link:hover { color: #38bdf8; border-color: #38bdf8; background: rgba(56, 189, 248, 0.12); }
    .toast { position: fixed; bottom: 2rem; left: 50%; transform: translateX(-50%); background: #10b981; color: #fff; padding: 0.55rem 1.4rem; border-radius: 20px; font-size: 0.875rem; opacity: 0; transition: opacity 0.25s; pointer-events: none; z-index: 100; }
    .toast.show { opacity: 1; }
    .content-mgr-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; margin-top: 1.5rem; align-items: stretch; }
    .mgr-card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.15rem 1.25rem; box-shadow: 0 10px 25px rgba(0,0,0,0.35); display: flex; flex-direction: column; gap: 0.85rem; min-width: 0; }
    .mgr-head { display: flex; justify-content: space-between; align-items: center; gap: 0.6rem; flex-wrap: wrap; border-bottom: 1px solid #334155; padding-bottom: 0.65rem; }
    .mgr-head h2 { font-size: 1.02rem; font-weight: 700; color: #f8fafc; }
    .mgr-row { display: flex; gap: 0.55rem; align-items: center; flex-wrap: wrap; }
    .mgr-input, .mgr-select, .mgr-textarea { background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 6px; padding: 0.44rem 0.62rem; font-size: 0.82rem; outline: none; transition: border-color 0.15s; }
    .mgr-input:focus, .mgr-select:focus, .mgr-textarea:focus { border-color: #38bdf8; }
    .mgr-textarea { width: 100%; min-height: 145px; resize: vertical; line-height: 1.55; flex: 1; }
    .mgr-foot { display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
    .mgr-meta { font-size: 0.75rem; color: #64748b; }
    .mgr-log-list { display: flex; flex-direction: column; gap: 0.5rem; max-height: 260px; overflow-y: auto; padding-right: 0.2rem; }
    .mgr-log-item { display: flex; justify-content: space-between; align-items: flex-start; gap: 0.6rem; background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 0.55rem 0.7rem; }
    .mgr-log-item.hidden-front { opacity: 0.68; border-style: dashed; }
    .mgr-log-main { min-width: 0; flex: 1; font-size: 0.82rem; line-height: 1.45; color: #e2e8f0; word-break: break-word; }
    .mgr-log-meta { display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; margin-bottom: 0.22rem; font-size: 0.73rem; color: #94a3b8; }
    .mgr-log-badge { padding: 0.06rem 0.4rem; border-radius: 4px; background: rgba(56, 189, 248, 0.16); color: #38bdf8; font-weight: 600; }
    .mgr-log-front { padding: 0.05rem 0.38rem; border-radius: 999px; background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.3); font-size: 0.68rem; }
    .mgr-log-actions { display: flex; gap: 0.3rem; flex-shrink: 0; }
    .btn-mini { background: transparent; color: #94a3b8; border: 1px solid #475569; padding: 0.2rem 0.48rem; border-radius: 5px; font-size: 0.72rem; font-weight: 600; cursor: pointer; }
    .btn-mini:hover { color: #38bdf8; border-color: #38bdf8; }
    .btn-mini.del:hover { color: #fca5a5; border-color: #ef4444; background: rgba(239, 68, 68, 0.12); }
    @media (max-width: 900px) { .content-mgr-grid { grid-template-columns: 1fr; } }
    .fb-mgr-card { margin-top: 1.5rem; }
    .fb-filter-group { display: flex; gap: 0.35rem; flex-wrap: wrap; align-items: center; }
    .fb-filter-btn { background: #0f172a; color: #94a3b8; border: 1px solid #334155; padding: 0.24rem 0.6rem; border-radius: 999px; font-size: 0.74rem; font-weight: 600; cursor: pointer; }
    .fb-filter-btn.active { background: rgba(56, 189, 248, 0.16); color: #38bdf8; border-color: #38bdf8; }
    .fb-mgr-list { display: flex; flex-direction: column; gap: 0.65rem; max-height: 360px; overflow-y: auto; padding-right: 0.2rem; }
    .fb-mgr-item { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 0.75rem 0.85rem; display: flex; flex-direction: column; gap: 0.5rem; }
    .fb-mgr-item.hidden-front { opacity: 0.78; border-style: dashed; }
    .fb-mgr-top { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
    .fb-mgr-tags { display: flex; align-items: center; gap: 0.4rem; flex-wrap: wrap; font-size: 0.74rem; color: #94a3b8; }
    .fb-mgr-text { font-size: 0.86rem; color: #f1f5f9; line-height: 1.5; word-break: break-word; }
    .fb-mgr-controls { display: flex; gap: 0.45rem; align-items: center; flex-wrap: wrap; }
    .tips { background: #1e293b; border-left: 4px solid #38bdf8; padding: 1rem; border-radius: 8px; margin-top: 1.5rem; font-size: 0.86rem; color: #94a3b8; line-height: 1.65; }
    .flow-card { background: linear-gradient(180deg, rgba(30,41,59,0.96) 0%, rgba(19,29,47,0.98) 100%); border: 1px solid #334155; border-radius: 12px; padding: 1.1rem 1.25rem 0.95rem; margin-bottom: 1.4rem; box-shadow: 0 10px 26px rgba(0,0,0,0.42); position: relative; }
    .flow-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 0.8rem; flex-wrap: wrap; margin-bottom: 0.75rem; }
    .flow-title-wrap { display: flex; flex-direction: column; gap: 0.28rem; min-width: 0; }
    .flow-title-row { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
    .flow-title-row h2 { font-size: 1.02rem; font-weight: 700; color: #f8fafc; letter-spacing: 0.01em; }
    .flow-range-tabs { display: inline-flex; background: #0f172a; border: 1px solid #334155; border-radius: 999px; padding: 2px; gap: 2px; }
    .flow-range-btn { background: transparent; color: #94a3b8; border: none; padding: 0.18rem 0.56rem; border-radius: 999px; font-size: 0.72rem; font-weight: 600; cursor: pointer; transition: all 0.14s; }
    .flow-range-btn:hover { color: #e2e8f0; }
    .flow-range-btn.active { background: rgba(56, 189, 248, 0.2); color: #38bdf8; }
    .live-dot { width: 8px; height: 8px; border-radius: 999px; background: #34d399; position: relative; display: inline-block; flex-shrink: 0; box-shadow: 0 0 8px rgba(52,211,153,0.75); }
    .live-dot::after { content: ""; position: absolute; inset: -4px; border-radius: 999px; border: 1.5px solid rgba(52,211,153,0.55); animation: flowPulse 2.2s ease-out infinite; }
    @keyframes flowPulse { 0% { transform: scale(0.65); opacity: 0.9; } 100% { transform: scale(1.9); opacity: 0; } }
    .flow-sub { font-size: 0.78rem; color: #94a3b8; display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
    .flow-sub strong { color: #e2e8f0; font-weight: 700; }
    .flow-sub .peak-chip { color: #38bdf8; }
    .flow-controls { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; justify-content: flex-end; }
    .flow-node-select { padding: 0.28rem 0.6rem; font-size: 0.76rem; border-radius: 999px; cursor: pointer; }
    .flow-pills { display: flex; align-items: center; gap: 0.35rem; flex-wrap: wrap; }
    .flow-pill { display: inline-flex; align-items: center; gap: 0.35rem; background: #0f172a; color: #94a3b8; border: 1px solid #334155; padding: 0.24rem 0.62rem; border-radius: 999px; font-size: 0.74rem; font-weight: 600; cursor: pointer; transition: all 0.16s ease; white-space: nowrap; }
    .flow-pill:hover { color: #e2e8f0; border-color: #64748b; background: #162236; }
    .flow-pill.active { color: #f8fafc; background: rgba(56, 189, 248, 0.16); border-color: #38bdf8; box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.22); }
    .flow-dot { width: 7px; height: 7px; border-radius: 999px; display: inline-block; flex-shrink: 0; }
    .flow-pill-val { font-size: 0.68rem; color: #64748b; font-weight: 500; }
    .flow-pill.active .flow-pill-val { color: #bae6fd; }
    .flow-stage { position: relative; background: rgba(15, 23, 42, 0.62); border: 1px solid rgba(51, 65, 85, 0.75); border-radius: 10px; padding: 0.5rem 0.45rem 0.3rem; }
    .flow-svg-wrap { width: 100%; overflow-x: auto; overflow-y: hidden; }
    .flow-svg { display: block; width: 100%; min-width: 620px; height: auto; user-select: none; }
    @keyframes barGrowUp { from { transform: scaleY(0); opacity: 0.25; } to { transform: scaleY(1); opacity: 1; } }
    .flow-bar-group { transform-box: fill-box; transform-origin: center bottom; animation: barGrowUp 0.42s cubic-bezier(0.22, 1, 0.36, 1) both; }
    .flow-col-bg { fill: transparent; transition: fill 0.12s ease; }
    .flow-col-bg.hovered { fill: rgba(56, 189, 248, 0.08); }
    .flow-empty-banner { position: absolute; left: 50%; top: 46%; transform: translate(-50%, -50%); background: rgba(15, 23, 42, 0.88); border: 1px solid rgba(56, 189, 248, 0.32); color: #cbd5e1; padding: 0.45rem 0.95rem; border-radius: 999px; font-size: 0.78rem; white-space: nowrap; pointer-events: none; box-shadow: 0 8px 20px rgba(0,0,0,0.4); }
    .flow-tooltip { position: absolute; top: 0; left: 0; pointer-events: none; z-index: 35; min-width: 215px; max-width: 285px; background: rgba(15, 23, 42, 0.95); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); border: 1px solid rgba(56, 189, 248, 0.4); border-radius: 10px; padding: 0.62rem 0.78rem; box-shadow: 0 14px 32px rgba(0, 0, 0, 0.58); opacity: 0; transition: opacity 0.12s ease; font-size: 0.76rem; color: #e2e8f0; }
    .flow-tooltip.show { opacity: 1; }
    .flow-tt-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; font-weight: 700; color: #f8fafc; padding-bottom: 0.38rem; margin-bottom: 0.38rem; border-bottom: 1px solid #334155; }
    .flow-tt-now { font-size: 0.66rem; padding: 0.06rem 0.38rem; border-radius: 999px; background: rgba(52, 211, 153, 0.16); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.35); }
    .flow-tt-sum { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 0.38rem; }
    .flow-tt-sum strong { color: #38bdf8; font-size: 0.86rem; }
    .flow-tt-list { display: flex; flex-direction: column; gap: 0.24rem; }
    .flow-tt-row { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }
    .flow-tt-name { display: inline-flex; align-items: center; gap: 0.35rem; color: #cbd5e1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .flow-tt-val { color: #f8fafc; font-weight: 600; white-space: nowrap; font-variant-numeric: tabular-nums; }
    .flow-foot { display: flex; justify-content: space-between; align-items: center; gap: 0.65rem; flex-wrap: wrap; margin-top: 0.65rem; font-size: 0.74rem; color: #94a3b8; }
    .flow-legend { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
    .flow-legend-item { display: inline-flex; align-items: center; gap: 0.34rem; cursor: pointer; padding: 0.1rem 0.3rem; border-radius: 5px; transition: background 0.14s; }
    .flow-legend-item:hover { background: rgba(148, 163, 184, 0.12); color: #f8fafc; }
    .spark-cell { display: inline-flex; flex-direction: column; gap: 0.18rem; padding: 0.28rem 0.42rem; border-radius: 7px; border: 1px solid rgba(51, 65, 85, 0.75); background: rgba(15, 23, 42, 0.65); cursor: pointer; transition: border-color 0.15s, background 0.15s, box-shadow 0.15s; min-width: 108px; }
    .spark-cell:hover { border-color: #38bdf8; background: rgba(15, 23, 42, 0.95); }
    .spark-cell.active { border-color: #38bdf8; box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.35), 0 0 14px rgba(56, 189, 248, 0.16); background: rgba(14, 165, 233, 0.12); }
    .spark-svg { line-height: 0; }
    .spark-meta { font-size: 0.69rem; color: #94a3b8; font-variant-numeric: tabular-nums; display: flex; justify-content: space-between; align-items: center; gap: 0.35rem; }
    .spark-meta strong { color: #cbd5e1; font-weight: 600; }
    @media (prefers-reduced-motion: reduce) { .flow-bar-group, .live-dot::after { animation: none !important; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>🛡️ 私有网关安全审计与账号流量看板</h1>
        <small style="color:#94a3b8;">一人一密实时流量（30m WAL 增量 + 6h 空载心跳 · 统计周期 ${escapeHtml(monthKey)}） + 24h 防泄露滑动窗口</small>
      </div>
      <div class="header-actions">
        <select id="adminMonthSelect" class="mgr-select" onchange="switchAdminMonth(this.value)" title="切换查看历史归档月份（最近 6 个月）">
          ${monthOptionsHtml}
        </select>
        <a class="btn-ghost${openFbCount > 0 ? ' has-pending' : ''}" href="#feedbackMgrSection">💬 留言${openFbCount > 0 ? ` (${openFbCount})` : ""}</a>
        <button class="btn-ghost" type="button" onclick="exportAdminCsv()">📥 导出 CSV</button>
        ${adminResetId ? `<button class="btn-ghost" type="button" data-reset-id="${escapeHtml(adminResetId)}" onclick="openAdminPortal(this.dataset.resetId)" title="按需向服务端签发管理员前台链接">🌐 前台</button>` : ""}
        ${!isHistoricalMonth ? `<details class="danger-menu">
          <summary>⚠️ 维护清空 ▾</summary>
          <div class="danger-menu-list">
            <button class="btn-danger" type="button" onclick="resetRecord('__ALL__', '全部白名单访问记录')">🧹 清全部访问日志</button>
            ${Object.entries(poolStats).map(([pid, p]) => {
              const pLabel = p?.label || relayPoolsMeta?.[pid]?.label || pid;
              return `<button class="btn-danger" type="button" data-uid="${escapeHtml(`__POOL_${pid}__`)}" data-label="${escapeHtml(pLabel)}" onclick="resetTraffic(this.dataset.uid, this.dataset.label)">🌐 清${escapeHtml(pLabel)}流量</button>`;
            }).join("")}
            <button class="btn-danger" type="button" onclick="resetTraffic('__ALL__', '全部账号本月流量')">📊 清本月全员流量</button>
          </div>
        </details>` : ""}
        <button class="btn-primary" type="button" onclick="location.reload()">🔄 刷新</button>
        <button class="btn-ghost" type="button" onclick="logoutAdmin()" title="清除浏览器管理会话 Cookie">🚪 退出</button>
      </div>
    </div>

    ${alertStripHtml}

    ${nodeSummaryCards.length > 0 ? `<div class="stats-grid">${nodeSummaryCards.join("")}</div>` : ""}

    <div id="flowChartCard" class="flow-card">
      <div class="flow-head">
        <div class="flow-title-wrap">
          <div class="flow-title-row">
            <span class="live-dot"></span>
            <h2 id="flowChartTitle">📊 过去 12h 半小时流量脉搏</h2>
            <div class="flow-range-tabs" role="tablist">
              ${isHistoricalMonth ? "" : `<button id="flowRange-12h" class="flow-range-btn" type="button" onclick="selectChartRange('12h')">12h</button>
              <button id="flowRange-24h" class="flow-range-btn" type="button" onclick="selectChartRange('24h')">24h</button>`}
              <button id="flowRange-month" class="flow-range-btn" type="button" onclick="selectChartRange('month')">${isHistoricalMonth ? `${escapeHtml(monthKey)} 每日` : "本月每日"}</button>
            </div>
          </div>
          <div id="flowChartSummary" class="flow-sub">正在计算流量趋势...</div>
        </div>
        <div class="flow-controls">
          <select id="flowNodeSelect" class="mgr-select flow-node-select" onchange="selectChartNode(this.value)">
            <option value="__ALL__">🌐 全部节点</option>
            ${chartNodes.map(n => `<option value="${escapeHtml(n.id)}">${escapeHtml(n.label)}</option>`).join("")}
          </select>
          <div id="flowUserPills" class="flow-pills"></div>
        </div>
      </div>
      <div id="flowChartStage" class="flow-stage">
        <div id="flowSvgWrap" class="flow-svg-wrap"></div>
        <div id="flowEmptyBanner" class="flow-empty-banner" style="display:none;">${isHistoricalMonth ? "⏳ 历史归档月日桶最多回溯近 12 个月，超出范围请以表格月总计为准" : "⏳ 当前窗口尚无上报数据，将在下一次上报后自动点亮"}</div>
        <div id="flowTooltip" class="flow-tooltip"></div>
      </div>
      <div class="flow-foot">
        <div id="flowLegend" class="flow-legend"></div>
        <span id="flowHintText">${isHistoricalMonth ? "历史归档模式：日桶最多回溯近 12 个月，更早月份以表格月总计为准" : "点击任意账号药丸或下方表格「趋势」可切换该账号 ↑上行 / ↓下行 双色明细"}</span>
      </div>
    </div>

    <div class="card">
      <table id="adminAccountsTable">
        <thead>
          <tr>
            <th>授权身份</th>
            <th class="sortable" onclick="sortAccountsTable('total')" title="点击按本月流量升降序排列">本月总流量 (${escapeHtml(monthKey)}) <span id="sortIcon-total">↓</span></th>
            <th>${isHistoricalMonth ? "趋势" : "12h 趋势"}</th>
            <th>分节点实耗明细</th>
            <th>24h 活跃 (IP/网段)</th>
            <th>活跃来源明细 (最新优先)</th>
            <th class="sortable" onclick="sortAccountsTable('ts')" title="点击按最近活跃时间排列">最近一次活跃 <span id="sortIcon-ts">⇅</span></th>
            <th>状态与风险评级</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody id="adminAccountsTbody">
          ${rows}
          ${orphanUidRows}
        </tbody>
      </table>
    </div>

    <div class="content-mgr-grid">
      <div class="mgr-card">
        <div class="mgr-head">
          <h2>📢 网站公告管理</h2>
          <span class="mgr-meta">实时同步至控制台首页左侧</span>
        </div>
        <div class="mgr-row">
          <input id="annTitleInput" class="mgr-input" type="text" maxlength="40" placeholder="公告标题（如：网站公告）" style="flex:1;min-width:160px;" value="${escapeHtml(siteContent.announcement.title)}" />
          <select id="annLevelSelect" class="mgr-select">
            <option value="info"${siteContent.announcement.level === "info" ? " selected" : ""}>🔵 通知 (info)</option>
            <option value="success"${siteContent.announcement.level === "success" ? " selected" : ""}>🟢 正常 (success)</option>
            <option value="warn"${siteContent.announcement.level === "warn" ? " selected" : ""}>🟡 提醒 (warn)</option>
            <option value="danger"${siteContent.announcement.level === "danger" ? " selected" : ""}>🔴 重要 (danger)</option>
          </select>
        </div>
        <textarea id="annContentInput" class="mgr-textarea" maxlength="2000" placeholder="输入公告正文（支持多行换行，留空则显示暂无公告）">${escapeHtml(siteContent.announcement.content)}</textarea>
        <div class="mgr-foot">
          <span id="annUpdatedMeta" class="mgr-meta">上次保存: 尚未手动修改</span>
          <button class="btn-primary" type="button" onclick="saveAnnouncement()">💾 保存公告</button>
        </div>
      </div>

      <div class="mgr-card">
        <div class="mgr-head">
          <h2>📝 更新日志管理</h2>
          <div class="mgr-row" style="gap:0.4rem;">
            <label for="logLimitSelect" class="mgr-meta" style="color:#94a3b8;">前台展示</label>
            <select id="logLimitSelect" class="mgr-select" style="padding:0.28rem 0.5rem;font-size:0.78rem;" onchange="saveChangelogLimit()">
              ${[1, 2, 3, 4, 5, 6, 8, 10].map(n => `<option value="${n}"${siteContent.changelog_limit === n ? " selected" : ""}>最新 ${n} 条</option>`).join("")}
            </select>
          </div>
        </div>
        <div class="mgr-row">
          <input id="logDateInput" class="mgr-input" type="date" value="${escapeHtml(todayKey)}" style="width:136px;" />
          <select id="logTagSelect" class="mgr-select" style="width:88px;" onchange="syncLogRefreshDefault()">
            <option value="新增">新增</option>
            <option value="优化">优化</option>
            <option value="修复">修复</option>
            <option value="升级">升级</option>
            <option value="维护">维护</option>
            <option value="公告">公告</option>
          </select>
          <input id="logTextInput" class="mgr-input" type="text" maxlength="300" placeholder="输入更新内容（最多 300 字）" style="flex:1;min-width:180px;" />
        </div>
        <div class="mgr-row" style="justify-content:space-between;">
          <div class="mgr-row" style="gap:0.6rem;">
            <label style="display:inline-flex;align-items:center;gap:0.35rem;font-size:0.78rem;color:#cbd5e1;cursor:pointer;" title="勾选后，此日志时间晚于客户端末次订阅拉取时间的高流量账号将被标为『⚠️ 待刷新订阅』">
              <input id="logRequireRefreshInput" type="checkbox" checked />
              需要刷新订阅
            </label>
            <span id="logFormHint" class="mgr-meta">按日期倒序展示，前 N 条将自动出现在前台右侧</span>
          </div>
          <div class="mgr-row" style="gap:0.4rem;">
            <button id="logCancelBtn" class="btn-reset" type="button" style="display:none;" onclick="cancelEditLog()">取消编辑</button>
            <button id="logSubmitBtn" class="btn-primary" type="button" onclick="submitChangelog()">➕ 发布日志</button>
          </div>
        </div>
        <div id="mgrLogList" class="mgr-log-list"></div>
      </div>
    </div>

    <div id="feedbackMgrSection" class="mgr-card fb-mgr-card">
      <div class="mgr-head">
        <div class="mgr-row" style="gap:0.55rem;">
          <h2>💬 用户需求与 Bug 反馈管理</h2>
          <span id="fbMgrSummary" class="mgr-meta">加载中...</span>
        </div>
        <div class="mgr-row" style="gap:0.65rem;">
          <div class="fb-filter-group">
            <button id="fbFilter-all" class="fb-filter-btn active" type="button" onclick="setFbFilter('all')">全部</button>
            <button id="fbFilter-open" class="fb-filter-btn" type="button" onclick="setFbFilter('open')">待处理</button>
            <button id="fbFilter-progress" class="fb-filter-btn" type="button" onclick="setFbFilter('progress')">处理中</button>
            <button id="fbFilter-resolved" class="fb-filter-btn" type="button" onclick="setFbFilter('resolved')">已办结</button>
          </div>
          <div class="mgr-row" style="gap:0.35rem;">
            <label for="fbLimitSelect" class="mgr-meta" style="color:#94a3b8;">前台展示</label>
            <select id="fbLimitSelect" class="mgr-select" style="padding:0.28rem 0.5rem;font-size:0.78rem;" onchange="saveFeedbackLimit()">
              ${[1, 2, 3, 4, 5, 6, 8].map(n => `<option value="${n}"${siteFeedback.display_limit === n ? " selected" : ""}>最新 ${n} 条</option>`).join("")}
            </select>
          </div>
        </div>
      </div>
      <div id="mgrFeedbackList" class="fb-mgr-list"></div>
    </div>

    <div class="tips">
      <strong>💡 流量统计、心跳监控与防泄露说明：</strong><br>
      1. <strong>一人一密、WAL 增量上报与 6h 空载心跳</strong>：各账号按独立凭据在服务端精确统计应用层上/下行字节，每 30 分钟先 WAL 落盘再幂等上报至边缘 D1 + KV 双写存储（<code>PORTAL_DB</code> 主读 / <code>PORTAL_KV</code> 热备；无增量默认零写入，每 6 小时自动发送一次独立空载心跳以区分「空闲在线」与「上报失联」），同次写入同步归入 24h/48 槽滚动桶与 45 天日桶（保留最近 6 个月归档，支持顶部切换回看）。<br>
      2. <strong>物理网卡损耗倍率</strong>：WAL v1.7 节点（<code>REPORT_NIC=1</code>）每 30 分钟随流量上报自动附带物理网卡与 <code>.bad</code> WAL 状态（全线节点均随报 <code>bad_wal</code>），本地运行 <code>narwhal_cli.py audit [--with-ssh-nic]</code> 则同步独角鲸云及外部节点快照至 D1 <code>node_nic_snapshots</code> 与 KV <code>nic:node:&lt;id&gt;</code>（仅排查时可加 <code>--no-write</code> 纯只读）；损耗比 = 网卡总流量 ÷ (2 × 应用层流量)，原生 BBR 通常在 <strong>1.1× ~ 1.2×</strong>，长期高于 <strong>1.4×</strong> 可排查加密 BT/P2P 穿透、Brutal 重传或提醒高流量未刷新账号更新订阅。<br>
      3. <strong>防泄露与单点阻断</strong>：24h 内 ≤ 3 个 /24 网段（≤ 4 个 IP）且 7d 无境外非 CN IP 均判定为 🟢 正常自用；确认泄露时在 <code>nodes_registry.json</code> 移除对应 Token 后执行 <code>narwhal_cli.py sync-users --skip-active</code> 即可吊销该独立凭据。
    </div>
  </div>
  <div id="toast" class="toast"></div>
  <script>
    if (window.location.search) {
      var initQs = new URLSearchParams(window.location.search);
      if (initQs.has("key")) {
        initQs.delete("key");
        var cleanQs = initQs.toString();
        history.replaceState(null, "", "/admin" + (cleanQs ? "?" + cleanQs : ""));
      }
    }
    var adminMonthKey = ${safeJsonForScript(monthKey)};
    var adminCurrentMonthKey = ${safeJsonForScript(currentMonthKey)};
    var adminCsvRows = ${safeJsonForScript(csvExportRows)};
    let adminToastTimer = null;
    function showToast(msg, isErr) {
      const t = document.getElementById("toast");
      t.textContent = msg;
      t.style.background = isErr ? "#ef4444" : "#10b981";
      t.classList.add("show");
      clearTimeout(adminToastTimer);
      adminToastTimer = setTimeout(() => t.classList.remove("show"), 2200);
    }
    function switchAdminMonth(mk) {
      if (!mk) return;
      if (mk === adminCurrentMonthKey) {
        location.href = "/admin";
      } else {
        location.href = "/admin?month=" + encodeURIComponent(mk);
      }
    }
    async function logoutAdmin() {
      if (!confirm("确认退出当前管理会话并清除浏览器 Cookie 吗？")) return;
      try {
        var res = await fetch("/admin/logout", {
          method: "POST",
          credentials: "same-origin",
          headers: { "X-Admin-Action": "1" }
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        location.href = "/admin";
      } catch (e) {
        showToast("退出失败: " + e.message, true);
      }
    }
    async function fetchTokenShareUrl(tokenHash) {
      var res = await fetch("/admin/token-link", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Action": "1"
        },
        body: JSON.stringify({ token_hash: tokenHash })
      });
      var data = null;
      try { data = await res.json(); } catch (e) {}
      if (!res.ok || !data || !data.ok || !data.url) {
        throw new Error((data && data.error) ? data.error : ("HTTP " + res.status));
      }
      return data.url;
    }
    async function copyUserPortalLink(tokenHash, label) {
      if (!tokenHash) return;
      var okMsg = "已复制【" + (label || "账号") + "】专属门户链接";
      var urlPromise = null;
      var getUrlOnce = function() {
        if (!urlPromise) urlPromise = fetchTokenShareUrl(tokenHash);
        return urlPromise;
      };
      try {
        if (typeof ClipboardItem !== "undefined" && navigator.clipboard && navigator.clipboard.write) {
          var item = new ClipboardItem({
            "text/plain": getUrlOnce().then(function(u) {
              return new Blob([u], { type: "text/plain" });
            })
          });
          await navigator.clipboard.write([item]);
          showToast(okMsg);
          return;
        }
      } catch (e) {
        // 降级为常规异步签发 + writeText / execCommand（复用同一次签发结果，避免重复 POST）
      }
      try {
        var url = await getUrlOnce();
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(url).then(function() { showToast(okMsg); }, function() { fallbackCopyText(url, okMsg); });
        } else {
          fallbackCopyText(url, okMsg);
        }
      } catch (e) {
        showToast("签发链接失败: " + e.message, true);
      }
    }
    async function openAdminPortal(tokenHash) {
      if (!tokenHash) return;
      var win = window.open("", "_blank");
      if (win) { try { win.opener = null; } catch (e) {} }
      try {
        var url = await fetchTokenShareUrl(tokenHash);
        if (win) win.location.href = url;
        else location.href = url;
      } catch (e) {
        if (win) try { win.close(); } catch (err) {}
        showToast("打开前台失败: " + e.message, true);
      }
    }
    function fallbackCopyText(text, okMsg) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var copied = false;
      try { copied = Boolean(document.execCommand("copy")); } catch (e) { copied = false; }
      document.body.removeChild(ta);
      if (copied) {
        showToast(okMsg);
      } else {
        showToast("复制失败，请手动复制", true);
      }
    }
    function exportAdminCsv() {
      var rows = Array.isArray(adminCsvRows) ? adminCsvRows : [];
      var headers = ["月份", "UID", "授权身份", "总流量(GB)", "上行(GB)", "下行(GB)", "占比(%)", "分节点明细", "24h_IP数", "24h_网段数", "累计访问", "最近一次活跃", "风险与状态"];
      var escCsv = function(v) {
        var s = String(v == null ? "" : v);
        if ((/^[\\s\\t\\r\\n]*[=+\\-@]/.test(s) || /^[\\t\\r\\n]/.test(s)) && !/^\\s*-?\\d+(?:\\.\\d+)?\\s*$/.test(s)) {
          s = "'" + s;
        }
        return /[",\\r\\n]/.test(s) ? ('"' + s.replace(/"/g, '""') + '"') : s;
      };
      var lines = [headers.map(escCsv).join(",")];
      for (var i = 0; i < rows.length; i++) {
        var r = rows[i];
        lines.push([r.month, r.uid, r.label, r.total_gb, r.up_gb, r.down_gb, r.share_pct, r.nodes, r.ips_24h, r.subnets_24h, r.visits, r.last_seen, r.risk].map(escCsv).join(","));
      }
      var blob = new Blob(["\\uFEFF" + lines.join("\\r\\n")], { type: "text/csv;charset=utf-8;" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "portal-traffic-" + (adminMonthKey || "report") + ".csv";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function() { URL.revokeObjectURL(a.href); }, 1000);
      showToast("已导出 " + (adminMonthKey || "") + " CSV 账单");
    }
    var accSortState = { col: "total", dir: "desc" };
    function sortAccountsTable(col) {
      var tbody = document.getElementById("adminAccountsTbody");
      if (!tbody) return;
      if (accSortState.col === col) {
        accSortState.dir = accSortState.dir === "desc" ? "asc" : "desc";
      } else {
        accSortState.col = col;
        accSortState.dir = "desc";
      }
      var allTrs = Array.prototype.slice.call(tbody.querySelectorAll("tr.acc-row"));
      var orphanTrs = Array.prototype.slice.call(tbody.querySelectorAll("tr.orphan-row"));
      allTrs.sort(function(a, b) {
        var admA = a.getAttribute("data-is-admin") === "1" ? 0 : 1;
        var admB = b.getAttribute("data-is-admin") === "1" ? 0 : 1;
        if (admA !== admB) return admA - admB;
        var attr = col === "ts" ? "data-sort-ts" : "data-sort-total";
        var va = Number(a.getAttribute(attr) || 0);
        var vb = Number(b.getAttribute(attr) || 0);
        if (va !== vb) return accSortState.dir === "desc" ? (vb - va) : (va - vb);
        return String(a.getAttribute("data-uid") || "").localeCompare(String(b.getAttribute("data-uid") || ""));
      });
      for (var i = 0; i < allTrs.length; i++) tbody.appendChild(allTrs[i]);
      for (var j = 0; j < orphanTrs.length; j++) tbody.appendChild(orphanTrs[j]);
      var icTot = document.getElementById("sortIcon-total");
      var icTs = document.getElementById("sortIcon-ts");
      if (icTot) icTot.textContent = accSortState.col === "total" ? (accSortState.dir === "desc" ? "↓" : "↑") : "⇅";
      if (icTs) icTs.textContent = accSortState.col === "ts" ? (accSortState.dir === "desc" ? "↓" : "↑") : "⇅";
    }
    async function resetRecord(targetId, label, masked) {
      const tip = targetId === "__ALL__"
        ? "确认清空【全部】白名单 Token 的访问记录吗？此操作不可撤销。"
        : ("确认重置【" + label + " (" + (masked || "***") + ")】的访问记录吗？");
      if (!confirm(tip)) return;
      try {
        const res = await fetch("/admin/reset", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Admin-Action": "1"
          },
          body: JSON.stringify(targetId === "__ALL__" ? { scope: "access", token: "__ALL__" } : { scope: "access", token_hash: targetId })
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        showToast("已重置 " + (data.cleared?.length || 0) + " 条访问记录");
        setTimeout(() => location.reload(), 650);
      } catch (e) {
        showToast("重置失败: " + e.message, true);
      }
    }
    async function resetTraffic(uid, label) {
      const tip = uid === "__ALL__"
        ? ("确认清零【全部账号】本月 (" + (adminMonthKey || "") + ") 的流量统计吗？")
        : ("确认清零【" + label + " (" + uid + ")】本月 (" + (adminMonthKey || "") + ") 的流量统计吗？");
      if (!confirm(tip)) return;
      try {
        const res = await fetch("/admin/reset", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-Admin-Action": "1"
          },
          body: JSON.stringify({ scope: "traffic", uid: uid })
        });
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        showToast("已清零 " + (data.cleared?.length || 0) + " 项流量统计");
        setTimeout(() => location.reload(), 650);
      } catch (e) {
        showToast("清零失败: " + e.message, true);
      }
    }

    var siteContentState = ${safeJsonForScript(siteContent)};
    var editingLogId = "";
    var defaultTodayKey = ${safeJsonForScript(todayKey)};

    function escHtml(str) {
      return String(str == null ? "" : str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function formatCstMeta(iso) {
      if (!iso) return "使用默认展示内容";
      try {
        return new Date(iso).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
      } catch (e) {
        return iso;
      }
    }

    function renderContentManager() {
      var ann = (siteContentState && siteContentState.announcement) ? siteContentState.announcement : {};
      var metaEl = document.getElementById("annUpdatedMeta");
      if (metaEl) {
        metaEl.textContent = "上次保存: " + formatCstMeta(ann.updated_at);
      }
      var limSel = document.getElementById("logLimitSelect");
      if (limSel && siteContentState && siteContentState.changelog_limit) {
        limSel.value = String(siteContentState.changelog_limit);
      }
      var listEl = document.getElementById("mgrLogList");
      if (!listEl) return;
      var logs = (siteContentState && Array.isArray(siteContentState.changelogs)) ? siteContentState.changelogs : [];
      var limit = Number(siteContentState && siteContentState.changelog_limit) || 4;
      if (logs.length === 0) {
        listEl.innerHTML = '<div class="mgr-meta" style="padding:0.75rem 0;text-align:center;">暂无更新日志</div>';
        return;
      }
      var html = "";
      for (var i = 0; i < logs.length; i++) {
        var it = logs[i];
        var isFront = i < limit;
        html += '<div class="mgr-log-item' + (isFront ? '' : ' hidden-front') + '">';
        html += '<div class="mgr-log-main">';
        html += '<div class="mgr-log-meta">';
        html += '<span style="font-family:monospace;">' + escHtml(it.date) + '</span>';
        html += '<span class="mgr-log-badge">' + escHtml(it.tag || "更新") + '</span>';
        if (inferRequireSubRefresh(it)) {
          html += '<span class="mgr-log-badge" style="background:rgba(251,191,36,0.14);color:#fbbf24;border-color:rgba(251,191,36,0.35);">刷新提醒</span>';
        }
        if (isFront) {
          html += '<span class="mgr-log-front">前台展示</span>';
        }
        html += '</div>';
        html += '<div>' + escHtml(it.text) + '</div>';
        html += '</div>';
        html += '<div class="mgr-log-actions">';
        html += '<button class="btn-mini" type="button" data-log-id="' + escHtml(it.id) + '" onclick="startEditLog(this.dataset.logId)">编辑</button>';
        html += '<button class="btn-mini del" type="button" data-log-id="' + escHtml(it.id) + '" onclick="deleteLog(this.dataset.logId)">删除</button>';
        html += '</div>';
        html += '</div>';
      }
      listEl.innerHTML = html;
    }

    async function callContentApi(payload) {
      var res = await fetch("/admin/content", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Action": "1"
        },
        body: JSON.stringify(payload)
      });
      var data = null;
      try {
        data = await res.json();
      } catch (e) {}
      if (!res.ok || !data || !data.ok) {
        throw new Error((data && data.error) ? data.error : ("HTTP " + res.status));
      }
      siteContentState = data.content;
      renderContentManager();
      return data.content;
    }

    async function saveAnnouncement() {
      var title = (document.getElementById("annTitleInput").value || "").trim();
      var level = document.getElementById("annLevelSelect").value || "info";
      var content = document.getElementById("annContentInput").value || "";
      try {
        await callContentApi({
          action: "save_announcement",
          title: title,
          level: level,
          content: content
        });
        showToast("网站公告已保存并同步至前台");
      } catch (e) {
        showToast("保存失败: " + e.message, true);
      }
    }

    async function saveChangelogLimit() {
      var lim = parseInt(document.getElementById("logLimitSelect").value, 10);
      try {
        await callContentApi({
          action: "save_changelog_limit",
          changelog_limit: lim
        });
        showToast("前台展示条数已更新为最新 " + lim + " 条");
      } catch (e) {
        showToast("更新失败: " + e.message, true);
      }
    }

    function inferRequireSubRefresh(item) {
      if (!item || typeof item !== "object") return true;
      if (typeof item.require_sub_refresh === "boolean") return item.require_sub_refresh;
      var tag = String(item.tag || "");
      var text = String(item.text || "");
      if (/公告|维护/.test(tag)) return false;
      if (/公告|留言|管理会话|看板/.test(text) && !/订阅|节点|分流|Brutal|BBR|sing-box|Clash|Shadowrocket|IPv6/i.test(text)) {
        return false;
      }
      return true;
    }

    function syncLogRefreshDefault() {
      if (editingLogId) return;
      var tagSel = document.getElementById("logTagSelect");
      var reqEl = document.getElementById("logRequireRefreshInput");
      if (!tagSel || !reqEl) return;
      reqEl.checked = !/公告|维护/.test(String(tagSel.value || ""));
    }

    function startEditLog(id) {
      var logs = (siteContentState && Array.isArray(siteContentState.changelogs)) ? siteContentState.changelogs : [];
      var target = null;
      for (var i = 0; i < logs.length; i++) {
        if (logs[i].id === id) { target = logs[i]; break; }
      }
      if (!target) return;
      editingLogId = id;
      document.getElementById("logDateInput").value = target.date || defaultTodayKey;
      var tagSel = document.getElementById("logTagSelect");
      var hasTag = false;
      for (var j = 0; j < tagSel.options.length; j++) {
        if (tagSel.options[j].value === target.tag) { hasTag = true; break; }
      }
      if (!hasTag && target.tag) {
        var opt = document.createElement("option");
        opt.value = target.tag;
        opt.textContent = target.tag;
        tagSel.appendChild(opt);
      }
      tagSel.value = target.tag || "优化";
      document.getElementById("logTextInput").value = target.text || "";
      var reqEl = document.getElementById("logRequireRefreshInput");
      if (reqEl) reqEl.checked = inferRequireSubRefresh(target);
      document.getElementById("logSubmitBtn").textContent = "💾 保存修改";
      document.getElementById("logCancelBtn").style.display = "inline-block";
      document.getElementById("logFormHint").textContent = "正在编辑历史日志（保存后自动按日期排序）";
    }

    function cancelEditLog() {
      editingLogId = "";
      document.getElementById("logDateInput").value = defaultTodayKey;
      document.getElementById("logTagSelect").value = "新增";
      document.getElementById("logTextInput").value = "";
      var reqEl = document.getElementById("logRequireRefreshInput");
      if (reqEl) reqEl.checked = true;
      document.getElementById("logSubmitBtn").textContent = "➕ 发布日志";
      document.getElementById("logCancelBtn").style.display = "none";
      document.getElementById("logFormHint").textContent = "按日期倒序展示，前 N 条将自动出现在前台右侧";
    }

    async function submitChangelog() {
      var date = document.getElementById("logDateInput").value || defaultTodayKey;
      var tag = document.getElementById("logTagSelect").value || "更新";
      var text = (document.getElementById("logTextInput").value || "").trim();
      var reqEl = document.getElementById("logRequireRefreshInput");
      var requireSubRefresh = reqEl ? Boolean(reqEl.checked) : true;
      if (!text) {
        showToast("请先输入更新日志内容", true);
        return;
      }
      try {
        if (editingLogId) {
          await callContentApi({
            action: "update_changelog",
            id: editingLogId,
            date: date,
            tag: tag,
            text: text,
            require_sub_refresh: requireSubRefresh
          });
          cancelEditLog();
          showToast("更新日志已修改");
        } else {
          await callContentApi({
            action: "add_changelog",
            date: date,
            tag: tag,
            text: text,
            require_sub_refresh: requireSubRefresh
          });
          document.getElementById("logTextInput").value = "";
          showToast("新日志已发布至前台");
        }
      } catch (e) {
        showToast("提交失败: " + e.message, true);
      }
    }

    async function deleteLog(id) {
      if (!confirm("确认删除这条更新日志吗？")) return;
      try {
        await callContentApi({
          action: "delete_changelog",
          id: id
        });
        if (editingLogId === id) {
          cancelEditLog();
        }
        showToast("更新日志已删除");
      } catch (e) {
        showToast("删除失败: " + e.message, true);
      }
    }

    renderContentManager();

    var siteFeedbackState = ${safeJsonForScript(siteFeedback)};
    var fbFilterMode = "all";
    var ADMIN_FB_CAT = { node: "🌍 节点需求", rule: "🔀 分流优化", bug: "🐛 Bug反馈", other: "💡 其他建议" };
    var ADMIN_FB_PLAT = { all: "通用", ios: "iOS", android: "Android", windows: "Windows", macos: "macOS" };
    var ADMIN_FB_STAT = { open: "待处理", progress: "处理中", adopted: "已采纳", done: "已解决", closed: "暂不处理" };

    function setFbFilter(mode) {
      fbFilterMode = mode || "all";
      var modes = ["all", "open", "progress", "resolved"];
      for (var i = 0; i < modes.length; i++) {
        var b = document.getElementById("fbFilter-" + modes[i]);
        if (b) {
          if (modes[i] === fbFilterMode) b.classList.add("active");
          else b.classList.remove("active");
        }
      }
      renderFeedbackManager();
    }

    function renderFeedbackManager() {
      var items = (siteFeedbackState && Array.isArray(siteFeedbackState.items)) ? siteFeedbackState.items : [];
      var limit = Number(siteFeedbackState && siteFeedbackState.display_limit) || 3;
      var limSel = document.getElementById("fbLimitSelect");
      if (limSel && siteFeedbackState && siteFeedbackState.display_limit) {
        limSel.value = String(siteFeedbackState.display_limit);
      }
      var openCnt = 0, progCnt = 0;
      for (var k = 0; k < items.length; k++) {
        if (items[k].status === "open") openCnt++;
        else if (items[k].status === "progress") progCnt++;
      }
      var sumEl = document.getElementById("fbMgrSummary");
      if (sumEl) {
        sumEl.textContent = "待处理 " + openCnt + " · 处理中 " + progCnt + " · 共 " + items.length + " 条";
      }
      var listEl = document.getElementById("mgrFeedbackList");
      if (!listEl) return;

      var filtered = [];
      for (var i = 0; i < items.length; i++) {
        var it = items[i];
        var st = it.status || "open";
        if (fbFilterMode === "open" && st !== "open") continue;
        if (fbFilterMode === "progress" && st !== "progress") continue;
        if (fbFilterMode === "resolved" && st !== "adopted" && st !== "done" && st !== "closed") continue;
        filtered.push({ item: it, isFront: i < limit });
      }
      if (filtered.length === 0) {
        listEl.innerHTML = '<div class="mgr-meta" style="padding:1rem 0;text-align:center;">当前筛选下暂无用户留言</div>';
        return;
      }

      var statusKeys = ["open", "progress", "adopted", "done", "closed"];
      var html = "";
      for (var j = 0; j < filtered.length; j++) {
        var row = filtered[j];
        var f = row.item;
        var catText = ADMIN_FB_CAT[f.category] || ADMIN_FB_CAT.other;
        var platText = ADMIN_FB_PLAT[f.platform] || "通用";
        html += '<div class="fb-mgr-item' + (row.isFront ? '' : ' hidden-front') + '">';
        html += '<div class="fb-mgr-top">';
        html += '<div class="fb-mgr-tags">';
        html += '<span class="mgr-log-badge">' + escHtml(catText) + '</span>';
        html += '<span class="mgr-log-badge" style="background:rgba(148,163,184,0.14);color:#cbd5e1;">' + escHtml(platText) + '</span>';
        html += '<span style="color:#e2e8f0;font-weight:600;">' + escHtml(f.author || "专属授权") + '</span>';
        html += '<span>' + escHtml(formatCstMeta(f.created_at)) + '</span>';
        if (row.isFront) {
          html += '<span class="mgr-log-front">前台展示</span>';
        }
        html += '</div>';
        html += '<button class="btn-mini del" type="button" data-fb-id="' + escHtml(f.id) + '" onclick="deleteFeedbackItem(this.dataset.fbId)">删除</button>';
        html += '</div>';
        html += '<div class="fb-mgr-text">' + escHtml(f.text) + '</div>';
        html += '<div class="fb-mgr-controls">';
        html += '<select id="fbSt-' + escHtml(f.id) + '" class="mgr-select" style="width:108px;padding:0.35rem 0.5rem;font-size:0.78rem;">';
        for (var s = 0; s < statusKeys.length; s++) {
          var sk = statusKeys[s];
          html += '<option value="' + sk + '"' + (f.status === sk ? ' selected' : '') + '>' + escHtml(ADMIN_FB_STAT[sk]) + '</option>';
        }
        html += '</select>';
        html += '<input id="fbReply-' + escHtml(f.id) + '" class="mgr-input" type="text" maxlength="300" placeholder="填写给用户的回复（可选，保存后前台实时显示）" style="flex:1;min-width:200px;padding:0.36rem 0.6rem;font-size:0.8rem;" value="' + escHtml(f.reply || "") + '" />';
        html += '<button class="btn-primary" type="button" style="padding:0.36rem 0.75rem;font-size:0.78rem;" data-fb-id="' + escHtml(f.id) + '" onclick="saveFeedbackItem(this.dataset.fbId)">💾 保存回复</button>';
        html += '</div>';
        html += '</div>';
      }
      listEl.innerHTML = html;
    }

    async function callFeedbackAdminApi(payload) {
      var res = await fetch("/admin/feedback", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Action": "1"
        },
        body: JSON.stringify(payload)
      });
      var data = null;
      try { data = await res.json(); } catch (e) {}
      if (!res.ok || !data || !data.ok) {
        throw new Error((data && data.error) ? data.error : ("HTTP " + res.status));
      }
      siteFeedbackState = data.feedback;
      renderFeedbackManager();
      return data.feedback;
    }

    async function saveFeedbackLimit() {
      var lim = parseInt(document.getElementById("fbLimitSelect").value, 10);
      try {
        await callFeedbackAdminApi({ action: "save_limit", display_limit: lim });
        showToast("前台留言展示条数已更新为最新 " + lim + " 条");
      } catch (e) {
        showToast("更新失败: " + e.message, true);
      }
    }

    async function saveFeedbackItem(id) {
      var stEl = document.getElementById("fbSt-" + id);
      var rpEl = document.getElementById("fbReply-" + id);
      try {
        await callFeedbackAdminApi({
          action: "update_feedback",
          id: id,
          status: stEl ? stEl.value : "open",
          reply: rpEl ? rpEl.value : ""
        });
        showToast("反馈状态与回复已保存");
      } catch (e) {
        showToast("保存失败: " + e.message, true);
      }
    }

    async function deleteFeedbackItem(id) {
      if (!confirm("确认删除这条用户反馈吗？")) return;
      try {
        await callFeedbackAdminApi({ action: "delete_feedback", id: id });
        showToast("反馈已删除");
      } catch (e) {
        showToast("删除失败: " + e.message, true);
      }
    }

    renderFeedbackManager();

    var hourlyChartState = ${safeJsonForScript(hourlyChartPayload)};
    var flowRangeMode = (hourlyChartState && hourlyChartState.isHistorical) ? "month" : "12h";
    var flowSelectedNode = "__ALL__";
    var flowSelectedUid = "__ALL__";
    var flowCachedCols = [];

    function fmtBytesClient(bytes) {
      var n = Number(bytes || 0);
      if (!isFinite(n) || n <= 0) return "0 B";
      var units = ["B", "KB", "MB", "GB", "TB", "PB"];
      var idx = 0;
      while (n >= 1024 && idx < units.length - 1) {
        n /= 1024;
        idx++;
      }
      return idx === 0 ? (Math.round(n) + " B") : (n.toFixed(n >= 100 ? 1 : 2) + " " + units[idx]);
    }

    function fmtCompactBytes(bytes) {
      var n = Number(bytes || 0);
      if (!isFinite(n) || n <= 0) return "0";
      var units = ["B", "K", "M", "G", "T"];
      var idx = 0;
      while (n >= 1024 && idx < units.length - 1) {
        n /= 1024;
        idx++;
      }
      if (idx === 0) return Math.round(n) + "B";
      var dec = n >= 100 ? 0 : (n >= 10 ? 1 : 2);
      return Number(n.toFixed(dec)) + units[idx];
    }

    function niceByteCeiling(rawMax) {
      if (!rawMax || rawMax <= 0) return 10 * 1024 * 1024;
      var unit = 1;
      while (rawMax / unit >= 1024 && unit < Math.pow(1024, 4)) {
        unit *= 1024;
      }
      var v = rawMax / unit;
      var steps = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100, 120, 150, 200, 250, 300, 400, 500, 600, 800, 1024];
      for (var i = 0; i < steps.length; i++) {
        if (v <= steps[i]) return steps[i] * unit;
      }
      return Math.ceil(v) * unit;
    }

    function formatColRange(hk, mode) {
      if (mode === "month") {
        return String(hk || "") + " (全天)";
      }
      var parts = String(hk || "").split("T");
      var md = (parts[0] || "").slice(5).replace("-", "/");
      var hm = String(parts[1] || "00:00").split(":");
      var hh = parseInt(hm[0] || "0", 10);
      var mm = parseInt(hm[1] || "0", 10);
      var endMinTotal = (hh * 60 + mm + 30) % (24 * 60);
      var endHh = Math.floor(endMinTotal / 60);
      var endMm = endMinTotal % 60;
      var s1 = String(hh).padStart(2, "0") + ":" + String(mm).padStart(2, "0");
      var s2 = String(endHh).padStart(2, "0") + ":" + String(endMm).padStart(2, "0");
      return md + " " + s1 + " – " + s2;
    }

    function getFlowUsersMap() {
      var m = {};
      var list = (hourlyChartState && hourlyChartState.users) ? hourlyChartState.users : [];
      for (var i = 0; i < list.length; i++) m[list[i].uid] = list[i];
      return m;
    }

    function getFlowNodesMap() {
      var m = {};
      var list = (hourlyChartState && hourlyChartState.nodes) ? hourlyChartState.nodes : [];
      for (var i = 0; i < list.length; i++) m[list[i].id] = list[i];
      return m;
    }

    function getActiveSeriesDataset(mode) {
      if (mode === "month") {
        return {
          keys: (hourlyChartState && hourlyChartState.days) ? hourlyChartState.days : [],
          byNode: (hourlyChartState && hourlyChartState.dailyByNode) ? hourlyChartState.dailyByNode : {},
          offset: 0
        };
      }
      var h24 = (hourlyChartState && hourlyChartState.hours24) ? hourlyChartState.hours24 : [];
      var byNode24 = (hourlyChartState && hourlyChartState.byNode24) ? hourlyChartState.byNode24 : {};
      if (mode === "24h") {
        return { keys: h24, byNode: byNode24, offset: 0 };
      }
      var start = Math.max(0, h24.length - 24);
      return { keys: h24.slice(start), byNode: byNode24, offset: start };
    }

    function computeFlowColumns(nodeFilter, uidFilter, mode) {
      var ds = getActiveSeriesDataset(mode);
      var keys = ds.keys;
      var byNode = ds.byNode;
      var offset = ds.offset;
      var targetNodeIds = (nodeFilter === "__ALL__") ? Object.keys(byNode) : (byNode[nodeFilter] ? [nodeFilter] : []);
      var cols = [];
      for (var i = 0; i < keys.length; i++) {
        var col = { idx: i, hk: keys[i], total: 0, up: 0, down: 0, byUser: {}, byNode: {} };
        var srcIdx = i + offset;
        for (var n = 0; n < targetNodeIds.length; n++) {
          var nid = targetNodeIds[n];
          var slot = byNode[nid] ? byNode[nid][srcIdx] : null;
          if (!slot) continue;
          for (var uid in slot) {
            if (!Object.prototype.hasOwnProperty.call(slot, uid)) continue;
            if (uidFilter !== "__ALL__" && uid !== uidFilter) continue;
            var pair = slot[uid];
            var u = Number(pair[0] || 0);
            var d = Number(pair[1] || 0);
            if (u <= 0 && d <= 0) continue;
            col.up += u;
            col.down += d;
            col.total += u + d;
            if (!col.byUser[uid]) col.byUser[uid] = { up: 0, down: 0, total: 0 };
            col.byUser[uid].up += u;
            col.byUser[uid].down += d;
            col.byUser[uid].total += u + d;
            if (!col.byNode[nid]) col.byNode[nid] = { up: 0, down: 0, total: 0 };
            col.byNode[nid].up += u;
            col.byNode[nid].down += d;
            col.byNode[nid].total += u + d;
          }
        }
        cols.push(col);
      }
      return cols;
    }

    function computeUserWindowTotals(nodeFilter, mode) {
      var ds = getActiveSeriesDataset(mode);
      var byNode = ds.byNode;
      var offset = ds.offset;
      var hLen = ds.keys.length || 24;
      var targetNodeIds = (nodeFilter === "__ALL__") ? Object.keys(byNode) : (byNode[nodeFilter] ? [nodeFilter] : []);
      var totals = {};
      var series = {};
      for (var n = 0; n < targetNodeIds.length; n++) {
        var nMap = byNode[targetNodeIds[n]] || {};
        for (var hIdxStr in nMap) {
          if (!Object.prototype.hasOwnProperty.call(nMap, hIdxStr)) continue;
          var rawIdx = parseInt(hIdxStr, 10);
          var localIdx = rawIdx - offset;
          if (isNaN(rawIdx) || localIdx < 0 || localIdx >= hLen) continue;
          var slot = nMap[hIdxStr] || {};
          for (var uid in slot) {
            if (!Object.prototype.hasOwnProperty.call(slot, uid)) continue;
            var tot = Number(slot[uid][0] || 0) + Number(slot[uid][1] || 0);
            if (tot <= 0) continue;
            totals[uid] = (totals[uid] || 0) + tot;
            if (!series[uid]) {
              series[uid] = [];
              for (var z = 0; z < hLen; z++) series[uid].push(0);
            }
            series[uid][localIdx] += tot;
          }
        }
      }
      return { totals: totals, series: series, len: hLen };
    }

    function renderFlowUserPills(userTotals) {
      var wrap = document.getElementById("flowUserPills");
      if (!wrap) return;
      var users = (hourlyChartState && hourlyChartState.users) ? hourlyChartState.users : [];
      var allSum = 0;
      for (var k in userTotals) {
        if (Object.prototype.hasOwnProperty.call(userTotals, k)) allSum += userTotals[k];
      }
      var html = '<button type="button" class="flow-pill' + (flowSelectedUid === "__ALL__" ? ' active' : '') + '" data-uid="__ALL__" onclick="selectChartUser(this.dataset.uid)">'
        + '<span class="flow-dot" style="background:linear-gradient(135deg,#38bdf8,#34d399);"></span>'
        + '<span>全部堆叠</span>'
        + (allSum > 0 ? '<span class="flow-pill-val">' + escHtml(fmtCompactBytes(allSum)) + '</span>' : '')
        + '</button>';
      for (var i = 0; i < users.length; i++) {
        var u = users[i];
        var ut = userTotals[u.uid] || 0;
        var isAct = flowSelectedUid === u.uid;
        var styleStr = isAct ? (' style="border-color:' + escHtml(u.color) + ';background:rgba(56,189,248,0.14);"') : '';
        html += '<button type="button" class="flow-pill' + (isAct ? ' active' : '') + '"' + styleStr
          + ' data-uid="' + escHtml(u.uid) + '" onclick="selectChartUser(this.dataset.uid)">'
          + '<span class="flow-dot" style="background:' + escHtml(u.color) + ';"></span>'
          + '<span>' + escHtml(u.uid) + '</span>'
          + (ut > 0 ? '<span class="flow-pill-val">' + escHtml(fmtCompactBytes(ut)) + '</span>' : '')
          + '</button>';
      }
      wrap.innerHTML = html;
    }

    function renderTableSparklines(userTotals, userSeries, hLen) {
      var usersMap = getFlowUsersMap();
      var cells = document.querySelectorAll(".spark-cell[data-spark-uid]");
      var len = hLen || 24;
      for (var c = 0; c < cells.length; c++) {
        var el = cells[c];
        var uid = el.getAttribute("data-spark-uid") || "";
        var uInfo = usersMap[uid] || { color: "#38bdf8" };
        var arr = userSeries[uid] || null;
        var tot = userTotals[uid] || 0;
        if (flowSelectedUid === uid) el.classList.add("active");
        else el.classList.remove("active");
        var maxV = 0;
        if (arr) {
          for (var i = 0; i < arr.length; i++) {
            if (arr[i] > maxV) maxV = arr[i];
          }
        }
        var svgW = 96, svgH = 22, step = svgW / len, bw = 2.6;
        var bars = "";
        for (var j = 0; j < len; j++) {
          var v = arr ? arr[j] : 0;
          var x = (j * step + (step - bw) / 2).toFixed(2);
          if (v > 0 && maxV > 0) {
            var bh = Math.max(2.5, (v / maxV) * (svgH - 2));
            var y = (svgH - bh).toFixed(2);
            var op = (v === maxV) ? "1" : "0.78";
            bars += '<rect x="' + x + '" y="' + y + '" width="' + bw + '" height="' + bh.toFixed(2) + '" rx="1.2" fill="' + escHtml(uInfo.color) + '" fill-opacity="' + op + '"/>';
          } else {
            bars += '<rect x="' + x + '" y="' + (svgH - 2) + '" width="' + bw + '" height="2" rx="1" fill="#334155" fill-opacity="0.7"/>';
          }
        }
        var svgBox = el.querySelector(".spark-svg");
        var metaBox = el.querySelector(".spark-meta");
        if (svgBox) {
          svgBox.innerHTML = '<svg width="' + svgW + '" height="' + svgH + '" viewBox="0 0 ' + svgW + ' ' + svgH + '">' + bars + '</svg>';
        }
        if (metaBox) {
          metaBox.innerHTML = '<span>12h</span><strong style="color:' + (tot > 0 ? escHtml(uInfo.color) : '#64748b') + ';">' + escHtml(fmtBytesClient(tot)) + '</strong>';
        }
      }
    }

    function updateRangeTabUi() {
      var modes = ["12h", "24h", "month"];
      for (var i = 0; i < modes.length; i++) {
        var btn = document.getElementById("flowRange-" + modes[i]);
        if (btn) {
          if (modes[i] === flowRangeMode) btn.classList.add("active");
          else btn.classList.remove("active");
        }
      }
      var titleEl = document.getElementById("flowChartTitle");
      if (titleEl) {
        if (flowRangeMode === "24h") titleEl.textContent = "📊 过去 24h 半小时流量脉搏";
        else if (flowRangeMode === "month") titleEl.textContent = "📊 " + (hourlyChartState.monthKey || "本月") + " 每日流量趋势";
        else titleEl.textContent = "📊 过去 12h 半小时流量脉搏";
      }
    }

    function renderFlowChart() {
      var wrap = document.getElementById("flowSvgWrap");
      if (!wrap || !hourlyChartState) return;
      updateRangeTabUi();
      var users = hourlyChartState.users || [];
      var usersMap = getFlowUsersMap();
      var winStats = computeUserWindowTotals(flowSelectedNode, flowRangeMode);
      renderFlowUserPills(winStats.totals);
      if (!hourlyChartState.isHistorical) {
        var spark12 = computeUserWindowTotals(flowSelectedNode, "12h");
        renderTableSparklines(spark12.totals, spark12.series, spark12.len);
      }

      var cols = computeFlowColumns(flowSelectedNode, flowSelectedUid, flowRangeMode);
      flowCachedCols = cols;
      var totalWin = 0, upWin = 0, downWin = 0, peakVal = 0, peakIdx = -1;
      for (var i = 0; i < cols.length; i++) {
        totalWin += cols[i].total;
        upWin += cols[i].up;
        downWin += cols[i].down;
        if (cols[i].total > peakVal) {
          peakVal = cols[i].total;
          peakIdx = i;
        }
      }
      var avgVal = cols.length > 0 ? (totalWin / cols.length) : 0;
      var unitLabel = flowRangeMode === "month" ? "/天" : "/30m";
      var rangeLabel = flowRangeMode === "month" ? ((hourlyChartState.monthKey || "本月") + " 日桶合计") : (flowRangeMode + " 合计");

      var sumEl = document.getElementById("flowChartSummary");
      if (sumEl) {
        var scopeText = flowSelectedUid === "__ALL__"
          ? "全员堆叠"
          : (escHtml((usersMap[flowSelectedUid] && usersMap[flowSelectedUid].label) ? usersMap[flowSelectedUid].label : flowSelectedUid) + " [" + escHtml(flowSelectedUid) + "]");
        var peakTag = "";
        if (peakIdx >= 0 && peakVal > 0) {
          var peakKeyDisp = flowRangeMode === "month" ? cols[peakIdx].hk.slice(5) : cols[peakIdx].hk.slice(11);
          peakTag = '<span class="peak-chip">峰值 ' + escHtml(peakKeyDisp) + ' (' + escHtml(fmtBytesClient(peakVal)) + ')</span>';
        } else {
          peakTag = '<span>暂无峰值</span>';
        }
        sumEl.innerHTML = '<span>视角: <strong>' + scopeText + '</strong></span>'
          + '<span>·</span><span>' + escHtml(rangeLabel) + ' <strong>' + escHtml(fmtBytesClient(totalWin)) + '</strong> (↑ ' + escHtml(fmtCompactBytes(upWin)) + ' / ↓ ' + escHtml(fmtCompactBytes(downWin)) + ')</span>'
          + '<span>·</span>' + peakTag
          + '<span>·</span><span>均值 <strong>' + escHtml(fmtBytesClient(avgVal)) + unitLabel + '</strong></span>';
      }

      var emptyBanner = document.getElementById("flowEmptyBanner");
      if (emptyBanner) {
        emptyBanner.style.display = (totalWin <= 0) ? "block" : "none";
      }

      var W = 960, H = 228;
      var padL = 56, padR = 16, padT = 22, padB = 34;
      var plotW = W - padL - padR;
      var plotH = H - padT - padB;
      var baseY = padT + plotH;
      var nCols = cols.length;
      if (nCols === 0) {
        wrap.innerHTML = "";
        return;
      }
      var slotW = plotW / nCols;
      var barW = flowRangeMode === "24h"
        ? Math.min(13, Math.max(8, slotW * 0.66))
        : Math.min(24, Math.max(10, slotW * 0.62));
      var yMax = niceByteCeiling(peakVal > 0 ? peakVal * 1.15 : 0);

      var defs = '<defs>';
      defs += '<linearGradient id="fg-down" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#38bdf8" stop-opacity="0.98"/><stop offset="100%" stop-color="#0284c7" stop-opacity="0.65"/></linearGradient>';
      defs += '<linearGradient id="fg-up" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#fbbf24" stop-opacity="0.98"/><stop offset="100%" stop-color="#d97706" stop-opacity="0.72"/></linearGradient>';
      for (var uIdx = 0; uIdx < users.length; uIdx++) {
        var uCol = users[uIdx].color;
        defs += '<linearGradient id="fg-u-' + uIdx + '" x1="0" y1="0" x2="0" y2="1">'
          + '<stop offset="0%" stop-color="' + escHtml(uCol) + '" stop-opacity="0.96"/>'
          + '<stop offset="100%" stop-color="' + escHtml(uCol) + '" stop-opacity="0.52"/>'
          + '</linearGradient>';
      }
      var uidToGrad = {};
      for (var uMapI = 0; uMapI < users.length; uMapI++) {
        uidToGrad[users[uMapI].uid] = "url(#fg-u-" + uMapI + ")";
      }

      var gridSvg = "";
      var tickFracs = [0, 0.25, 0.5, 0.75, 1];
      for (var tf = 0; tf < tickFracs.length; tf++) {
        var gy = (baseY - tickFracs[tf] * plotH).toFixed(1);
        var gVal = yMax * tickFracs[tf];
        gridSvg += '<line x1="' + padL + '" y1="' + gy + '" x2="' + (W - padR) + '" y2="' + gy + '" stroke="' + (tf === 0 ? '#334155' : 'rgba(51,65,85,0.52)') + '" stroke-width="1"' + (tf === 0 ? '' : ' stroke-dasharray="3,4"') + '/>';
        gridSvg += '<text x="' + (padL - 8) + '" y="' + (Number(gy) + 3.5).toFixed(1) + '" text-anchor="end" fill="#64748b" font-size="10.5">' + escHtml(tf === 0 ? "0" : fmtCompactBytes(gVal)) + '</text>';
      }

      var avgSvg = "";
      if (totalWin > 0 && avgVal > 0) {
        var avgY = baseY - (avgVal / yMax) * plotH;
        if (avgY > padT + 10 && avgY < baseY - 10) {
          var badgeW = 108;
          var badgeOnLeft = (peakIdx >= nCols - 5);
          var badgeX = badgeOnLeft ? (padL + 8) : (W - padR - badgeW - 4);
          var badgeY = Math.max(padT + 2, avgY - 17);
          avgSvg += '<line x1="' + padL + '" y1="' + avgY.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + avgY.toFixed(1) + '" stroke="rgba(148,163,184,0.55)" stroke-width="1" stroke-dasharray="5,4"/>';
          avgSvg += '<rect x="' + badgeX + '" y="' + badgeY.toFixed(1) + '" width="' + badgeW + '" height="15" rx="4" fill="rgba(15,23,42,0.92)" stroke="rgba(148,163,184,0.35)"/>';
          avgSvg += '<text x="' + (badgeX + badgeW / 2) + '" y="' + (badgeY + 10.8).toFixed(1) + '" text-anchor="middle" fill="#cbd5e1" font-size="9.5">均值 ' + escHtml(fmtCompactBytes(avgVal)) + unitLabel + '</text>';
        }
      }

      var midnightIdx = -1;
      if (flowRangeMode !== "month") {
        for (var mi = 0; mi < nCols; mi++) {
          if (cols[mi].hk.slice(11) === "00:00") { midnightIdx = mi; break; }
        }
      }

      var colsBgSvg = "";
      var barsSvg = "";
      var axisSvg = "";
      var hitsSvg = "";

      for (var idx = 0; idx < nCols; idx++) {
        var col = cols[idx];
        var cx = padL + idx * slotW + slotW / 2;
        var bx = cx - barW / 2;
        var isLast = (idx === nCols - 1);
        var isPeak = (idx === peakIdx && peakVal > 0);
        colsBgSvg += '<rect id="flowColBg-' + idx + '" class="flow-col-bg" x="' + (padL + idx * slotW + 1).toFixed(1) + '" y="' + padT + '" width="' + Math.max(2, slotW - 2).toFixed(1) + '" height="' + plotH + '" rx="6"/>';
        barsSvg += '<rect x="' + bx.toFixed(1) + '" y="' + (baseY - 3) + '" width="' + barW.toFixed(1) + '" height="3" rx="1.5" fill="rgba(148,163,184,0.16)"/>';

        if (col.total > 0) {
          var totalH = Math.max(5, (col.total / yMax) * plotH);
          var topY = baseY - totalH;
          var clipId = "fc-clip-" + idx;
          defs += '<clipPath id="' + clipId + '"><rect x="' + bx.toFixed(1) + '" y="' + topY.toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + (totalH + 5).toFixed(1) + '" rx="3.5" ry="3.5"/></clipPath>';

          var segs = [];
          if (flowSelectedUid !== "__ALL__") {
            if (col.down > 0) segs.push({ val: col.down, fill: "url(#fg-down)" });
            if (col.up > 0) segs.push({ val: col.up, fill: "url(#fg-up)" });
          } else {
            for (var s = 0; s < users.length; s++) {
              var su = users[s].uid;
              if (col.byUser[su] && col.byUser[su].total > 0) {
                segs.push({ val: col.byUser[su].total, fill: uidToGrad[su] || "#38bdf8" });
              }
            }
          }

          var curY = baseY;
          var groupInner = "";
          for (var g = 0; g < segs.length; g++) {
            var remH = curY - topY;
            if (remH <= 0.05) break;
            var sh = (g === segs.length - 1) ? remH : Math.max(2, (segs[g].val / col.total) * totalH);
            if (sh > remH) sh = remH;
            var sy = curY - sh;
            var drawH = sh - (g > 0 ? 0.8 : 0);
            if (drawH > 0.2) {
              groupInner += '<rect x="' + bx.toFixed(1) + '" y="' + sy.toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + drawH.toFixed(1) + '" fill="' + segs[g].fill + '"/>';
            }
            curY = sy;
          }
          barsSvg += '<g class="flow-bar-group" style="animation-delay:' + Math.min(280, idx * 10) + 'ms;">';
          barsSvg += '<g clip-path="url(#' + clipId + ')">' + groupInner + '</g>';
          if (isPeak) {
            barsSvg += '<rect x="' + (bx + 1.5).toFixed(1) + '" y="' + topY.toFixed(1) + '" width="' + Math.max(2, barW - 3).toFixed(1) + '" height="2" rx="1" fill="#f8fafc" fill-opacity="0.9"/>';
            barsSvg += '<text x="' + cx.toFixed(1) + '" y="' + Math.max(11, topY - 5).toFixed(1) + '" text-anchor="middle" fill="#e2e8f0" font-size="9.5" font-weight="700">' + escHtml(fmtCompactBytes(col.total)) + '</text>';
          }
          barsSvg += '</g>';
        }

        if (flowRangeMode === "month") {
          var dayStep = nCols <= 10 ? 1 : (nCols <= 20 ? 2 : 4);
          var nearEnd = !isLast && (nCols - 1 - idx) < Math.max(1, Math.floor(dayStep / 2));
          if (isLast || idx === 0 || (idx % dayStep === 0 && !nearEnd)) {
            var dayLbl = col.hk.slice(5).replace("-", "/");
            axisSvg += '<text x="' + cx.toFixed(1) + '" y="' + (baseY + 15) + '" text-anchor="middle" fill="' + (isLast ? "#38bdf8" : "#64748b") + '" font-size="10"' + (isLast ? ' font-weight="700"' : '') + '>' + escHtml(dayLbl) + '</text>';
            if (isLast) {
              axisSvg += '<circle cx="' + cx.toFixed(1) + '" cy="' + (baseY + 24) + '" r="2.3" fill="#34d399"/>';
            }
          }
        } else {
          var hmStr = col.hk.slice(11);
          var isMidnight = (hmStr === "00:00");
          var tickStep = flowRangeMode === "24h" ? 8 : 4;
          var minGap = flowRangeMode === "24h" ? 2 : 1;
          var midnightCrowdsLast = isMidnight && !isLast && (nCols - 1 - idx) <= minGap;
          var nearSpecial = (midnightIdx >= 0 && Math.abs(idx - midnightIdx) <= minGap) || Math.abs(idx - (nCols - 1)) <= minGap;
          if (isLast || (isMidnight && !midnightCrowdsLast) || (idx % tickStep === 0 && !nearSpecial)) {
            var lblColor = isLast ? "#38bdf8" : (isMidnight ? "#cbd5e1" : "#64748b");
            axisSvg += '<text x="' + cx.toFixed(1) + '" y="' + (baseY + 15) + '" text-anchor="middle" fill="' + lblColor + '" font-size="10"' + (isLast ? ' font-weight="700"' : '') + '>' + escHtml(hmStr) + '</text>';
            if (isMidnight) {
              axisSvg += '<text x="' + cx.toFixed(1) + '" y="' + (baseY + 27) + '" text-anchor="middle" fill="#38bdf8" font-size="9">' + escHtml(col.hk.slice(5, 10).replace("-", "/")) + '</text>';
            } else if (isLast) {
              axisSvg += '<circle cx="' + cx.toFixed(1) + '" cy="' + (baseY + 24) + '" r="2.3" fill="#34d399"/>';
            }
          }
        }

        hitsSvg += '<rect class="flow-hit" data-col-idx="' + idx + '" x="' + (padL + idx * slotW).toFixed(1) + '" y="' + padT + '" width="' + slotW.toFixed(1) + '" height="' + (plotH + padB) + '" fill="transparent" style="cursor:pointer;"/>';
      }

      defs += '</defs>';
      wrap.innerHTML = '<svg class="flow-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet">'
        + defs + gridSvg + colsBgSvg + barsSvg + avgSvg + axisSvg + hitsSvg + '</svg>';

      var legEl = document.getElementById("flowLegend");
      if (legEl) {
        if (flowSelectedUid !== "__ALL__") {
          legEl.innerHTML = '<span class="flow-legend-item" data-uid="__ALL__" onclick="selectChartUser(this.dataset.uid)"><span class="flow-dot" style="background:#38bdf8;"></span><span>↓ 下行 (' + escHtml(fmtBytesClient(downWin)) + ')</span></span>'
            + '<span class="flow-legend-item" data-uid="__ALL__" onclick="selectChartUser(this.dataset.uid)"><span class="flow-dot" style="background:#fbbf24;"></span><span>↑ 上行 (' + escHtml(fmtBytesClient(upWin)) + ')</span></span>'
            + '<span class="flow-legend-item" style="color:#38bdf8;" data-uid="__ALL__" onclick="selectChartUser(this.dataset.uid)">↩ 返回全员堆叠</span>';
        } else {
          var lHtml = "";
          for (var l = 0; l < users.length; l++) {
            var lu = users[l];
            lHtml += '<span class="flow-legend-item" data-uid="' + escHtml(lu.uid) + '" onclick="selectChartUser(this.dataset.uid)">'
              + '<span class="flow-dot" style="background:' + escHtml(lu.color) + ';"></span>'
              + '<span>' + escHtml(lu.label) + ' [' + escHtml(lu.uid) + ']</span></span>';
          }
          legEl.innerHTML = lHtml;
        }
      }
    }

    function showFlowTooltip(colIdx, clientX, clientY) {
      var tt = document.getElementById("flowTooltip");
      var stage = document.getElementById("flowChartStage");
      if (!tt || !stage || !flowCachedCols[colIdx]) return;
      var col = flowCachedCols[colIdx];
      var usersMap = getFlowUsersMap();
      var nodesMap = getFlowNodesMap();
      var isNow = (colIdx === flowCachedCols.length - 1) && (!hourlyChartState.isHistorical);
      var nowPill = flowRangeMode === "month" ? "今日" : "当前半小时";

      var html = '<div class="flow-tt-head"><span>' + escHtml(formatColRange(col.hk, flowRangeMode)) + '</span>'
        + (isNow ? '<span class="flow-tt-now">' + nowPill + '</span>' : '') + '</div>';
      html += '<div class="flow-tt-sum"><span>' + (flowRangeMode === "month" ? "当日总计" : "本时段总计") + '</span><strong>' + escHtml(fmtBytesClient(col.total)) + '</strong></div>';
      if (col.total <= 0) {
        html += '<div style="color:#64748b;">该时段无活跃流量消耗</div>';
      } else {
        html += '<div style="color:#94a3b8;font-size:0.71rem;margin-bottom:0.4rem;">↑ 上行 ' + escHtml(fmtBytesClient(col.up)) + ' &nbsp;·&nbsp; ↓ 下行 ' + escHtml(fmtBytesClient(col.down)) + '</div>';
        html += '<div class="flow-tt-list">';
        if (flowSelectedUid !== "__ALL__") {
          var nItems = [];
          for (var nid in col.byNode) {
            if (Object.prototype.hasOwnProperty.call(col.byNode, nid)) {
              nItems.push({ nid: nid, v: col.byNode[nid] });
            }
          }
          nItems.sort(function(a, b) { return b.v.total - a.v.total; });
          for (var ni = 0; ni < nItems.length; ni++) {
            var nMeta = nodesMap[nItems[ni].nid] || { label: nItems[ni].nid };
            var nPct = col.total > 0 ? Math.round((nItems[ni].v.total / col.total) * 100) : 0;
            html += '<div class="flow-tt-row"><span class="flow-tt-name"><span class="flow-dot" style="background:#38bdf8;"></span>' + escHtml(nMeta.label) + '</span>'
              + '<span class="flow-tt-val">' + escHtml(fmtBytesClient(nItems[ni].v.total)) + ' <small style="color:#64748b;">' + nPct + '%</small></span></div>';
          }
        } else {
          var uItems = [];
          for (var uid in col.byUser) {
            if (Object.prototype.hasOwnProperty.call(col.byUser, uid)) {
              uItems.push({ uid: uid, v: col.byUser[uid] });
            }
          }
          uItems.sort(function(a, b) { return b.v.total - a.v.total; });
          for (var ui = 0; ui < uItems.length; ui++) {
            var uMeta = usersMap[uItems[ui].uid] || { label: uItems[ui].uid, color: "#38bdf8" };
            var uPct = col.total > 0 ? Math.round((uItems[ui].v.total / col.total) * 100) : 0;
            html += '<div class="flow-tt-row"><span class="flow-tt-name"><span class="flow-dot" style="background:' + escHtml(uMeta.color) + ';"></span>' + escHtml(uMeta.label) + ' [' + escHtml(uItems[ui].uid) + ']</span>'
              + '<span class="flow-tt-val">' + escHtml(fmtBytesClient(uItems[ui].v.total)) + ' <small style="color:#64748b;">' + uPct + '%</small></span></div>';
          }
        }
        html += '</div>';
      }
      tt.innerHTML = html;
      tt.classList.add("show");

      var rect = stage.getBoundingClientRect();
      var relX = clientX - rect.left;
      var relY = clientY - rect.top;
      var ttW = tt.offsetWidth || 235;
      var ttH = tt.offsetHeight || 110;
      var left = (relX + 16 + ttW > rect.width) ? Math.max(8, relX - ttW - 14) : (relX + 14);
      var top = Math.max(8, Math.min(rect.height - ttH - 8, relY - ttH * 0.45));
      tt.style.left = left + "px";
      tt.style.top = top + "px";
    }

    var flowActiveHoverIdx = -1;
    function setFlowHoverCol(newIdx) {
      if (flowActiveHoverIdx === newIdx) return;
      if (flowActiveHoverIdx >= 0) {
        var prev = document.getElementById("flowColBg-" + flowActiveHoverIdx);
        if (prev) prev.classList.remove("hovered");
      }
      flowActiveHoverIdx = newIdx;
      if (newIdx >= 0) {
        var cur = document.getElementById("flowColBg-" + newIdx);
        if (cur) cur.classList.add("hovered");
      }
    }

    function hideFlowTooltip() {
      setFlowHoverCol(-1);
      var tt = document.getElementById("flowTooltip");
      if (tt) tt.classList.remove("show");
    }

    function bindFlowTooltipEvents() {
      var wrap = document.getElementById("flowSvgWrap");
      if (!wrap) return;
      wrap.addEventListener("mousemove", function(e) {
        var hit = e.target && e.target.closest ? e.target.closest(".flow-hit") : null;
        if (!hit) { hideFlowTooltip(); return; }
        var idx = parseInt(hit.getAttribute("data-col-idx"), 10);
        if (isNaN(idx)) { hideFlowTooltip(); return; }
        setFlowHoverCol(idx);
        showFlowTooltip(idx, e.clientX, e.clientY);
      });
      wrap.addEventListener("mouseleave", hideFlowTooltip);
      wrap.addEventListener("click", function(e) {
        var hit = e.target && e.target.closest ? e.target.closest(".flow-hit") : null;
        if (!hit) return;
        var idx = parseInt(hit.getAttribute("data-col-idx"), 10);
        if (!isNaN(idx)) {
          setFlowHoverCol(idx);
          showFlowTooltip(idx, e.clientX, e.clientY);
        }
      });
    }

    function selectChartRange(mode) {
      if (mode !== "12h" && mode !== "24h" && mode !== "month") return;
      if (hourlyChartState && hourlyChartState.isHistorical && mode !== "month") return;
      flowRangeMode = mode;
      hideFlowTooltip();
      renderFlowChart();
    }

    function selectChartNode(nid) {
      flowSelectedNode = nid || "__ALL__";
      hideFlowTooltip();
      renderFlowChart();
    }

    function selectChartUser(uid) {
      flowSelectedUid = uid || "__ALL__";
      hideFlowTooltip();
      renderFlowChart();
    }

    function toggleChartUser(uid) {
      if (!uid) return;
      flowSelectedUid = (flowSelectedUid === uid) ? "__ALL__" : uid;
      hideFlowTooltip();
      renderFlowChart();
      var card = document.getElementById("flowChartCard");
      if (card && card.scrollIntoView) {
        card.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    }

    bindFlowTooltipEvents();
    renderFlowChart();
  </script>
</body>
</html>`;
}


export { renderAdminDashboard };
