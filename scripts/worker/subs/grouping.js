const SUPPORTED_NODE_TYPES = new Set(["hysteria2", "anytls", "vless"]);

function resolveNodePort(n) {
  const direct = Number(n?.port);
  if (Number.isInteger(direct) && direct >= 1 && direct <= 65535) {
    return direct;
  }
  const portsStr = String(n?.ports || "").trim();
  if (portsStr) {
    const m = portsStr.match(/\d+/);
    if (m) {
      const p = Number(m[0]);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
    }
  }
  if (Array.isArray(n?.singbox_ports) && n.singbox_ports.length > 0) {
    const m = String(n.singbox_ports[0] || "").match(/\d+/);
    if (m) {
      const p = Number(m[0]);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
    }
  }
  return 0;
}

function filterRenderableNodes(nodes = []) {
  const valid = (Array.isArray(nodes) ? nodes : []).filter(n => {
    if (!n || typeof n !== "object" || !SUPPORTED_NODE_TYPES.has(n.type)) return false;
    if (!String(n.server || "").trim()) return false;
    const hasHop = n.type === "hysteria2" && Array.isArray(n.singbox_ports) && n.singbox_ports.length > 0;
    return resolveNodePort(n) > 0 || hasHop;
  });
  const byTitle = new Map();
  for (const n of valid) {
    if (n.title && !byTitle.has(n.title)) byTitle.set(n.title, n);
  }
  const memo = new Map();
  const hasValidChain = (title, visiting) => {
    if (memo.has(title)) return memo.get(title);
    const node = byTitle.get(title);
    if (!node) return false;
    if (!node.detour) { memo.set(title, true); return true; }
    if (visiting.has(title)) return false;
    visiting.add(title);
    const ok = hasValidChain(node.detour, visiting);
    visiting.delete(title);
    memo.set(title, ok);
    return ok;
  };
  return valid.filter(n => !n.detour || hasValidChain(n.title, new Set()));
}

function partitionNodeGroups(nodes = [], poolStats = {}) {
  const primaryNodes = [];
  const groupMap = new Map();
  for (const n of nodes) {
    if (n?.group) {
      const gName = String(n.group);
      if (!groupMap.has(gName)) {
        groupMap.set(gName, { groupName: gName, poolId: n.pool || "", nodes: [] });
      }
      groupMap.get(gName).nodes.push(n);
    } else {
      primaryNodes.push(n);
    }
  }
  const groups = [];
  for (const g of groupMap.values()) {
    const pStat = g.poolId ? poolStats?.[g.poolId] : null;
    groups.push({
      ...g,
      infoTag: pStat?.infoTag || ""
    });
  }
  return { primaryNodes, groups };
}


function topoSortNodesByDetour(nodes = []) {
  const list = Array.isArray(nodes) ? nodes : [];
  const byTitle = new Map();
  for (const n of list) {
    if (n?.title && !byTitle.has(n.title)) byTitle.set(n.title, n);
  }
  const ordered = [];
  const visited = new Set();
  const visiting = new Set();
  const visit = (n) => {
    if (!n || visited.has(n) || visiting.has(n)) return;
    visiting.add(n);
    if (n.detour && byTitle.has(n.detour)) {
      visit(byTitle.get(n.detour));
    }
    visiting.delete(n);
    visited.add(n);
    ordered.push(n);
  };
  for (const n of list) visit(n);
  return ordered;
}


function formatQuotaInfoTag(poolStat) {
  const quotaGb = Number(poolStat?.quotaGb || 100);
  const resetDay = Number(poolStat?.resetDay || 1);
  const usedBytes = Number(poolStat?.usedBytes || 0);
  const quotaBytes = quotaGb * 1024 * 1024 * 1024;
  const remainBytes = Math.max(0, quotaBytes - usedBytes);
  const overBytes = Math.max(0, usedBytes - quotaBytes);
  if (usedBytes > quotaBytes) {
    return `⚠️ 落地超额: +${(overBytes / (1024 ** 3)).toFixed(1)}/${quotaGb}G (${resetDay}号重置)`;
  }
  return `📊 落地余量: ${(remainBytes / (1024 ** 3)).toFixed(1)}/${quotaGb}G (${resetDay}号重置)`;
}


export {
  SUPPORTED_NODE_TYPES,
  resolveNodePort,
  filterRenderableNodes,
  partitionNodeGroups,
  topoSortNodesByDetour,
  formatQuotaInfoTag
};
