import { topoSortNodesByDetour } from "../subs/grouping.js";

function inferGeoFromTitle(title) {
  const t = String(title || "");
  if (t.includes("日本") || t.includes("🇯🇵") || t.includes("东京")) return { lat: 35.68, lon: 139.77, city: "Tokyo", color: "#10b981", glow: "#34d399", estOffset: 5 };
  if (t.includes("美南") || t.includes("休斯顿") || t.includes("达拉斯")) return { lat: 29.76, lon: -95.37, city: "Houston", color: "#818cf8", glow: "#a5b4fc", estOffset: 125 };
  if (t.includes("硅谷") || t.includes("帕罗奥图") || t.includes("圣何塞") || t.includes("旧金山")) return { lat: 37.44, lon: -122.14, city: "Palo Alto", color: "#818cf8", glow: "#a5b4fc", estOffset: 105 };
  if (t.includes("美西") || t.includes("洛杉矶") || t.includes("西雅图")) return { lat: 34.05, lon: -118.24, city: "Los Angeles", color: "#818cf8", glow: "#a5b4fc", estOffset: 115 };
  if (t.includes("纽约")) return { lat: 40.71, lon: -74.00, city: "New York", color: "#818cf8", glow: "#a5b4fc", estOffset: 130 };
  if (t.includes("美东") || t.includes("弗吉尼亚") || t.includes("🇺🇸")) return { lat: 39.04, lon: -77.49, city: "Virginia", color: "#818cf8", glow: "#a5b4fc", estOffset: 130 };
  if (t.includes("加拿大") || t.includes("多伦多") || t.includes("🇨🇦")) return { lat: 43.65, lon: -79.38, city: "Toronto", color: "#818cf8", glow: "#a5b4fc", estOffset: 135 };
  if (t.includes("台湾") || t.includes("🇹🇼")) return { lat: 25.03, lon: 121.57, city: "Taipei", color: "#22d3ee", glow: "#67e8f9", estOffset: 22 };
  if (t.includes("香港") || t.includes("🇭🇰")) return { lat: 22.32, lon: 114.17, city: "Hong Kong", color: "#10b981", glow: "#34d399", estOffset: 15 };
  if (t.includes("新加坡") || t.includes("🇸🇬")) return { lat: 1.35, lon: 103.82, city: "Singapore", color: "#10b981", glow: "#34d399", estOffset: 35 };
  if (t.includes("曼谷") || t.includes("泰国") || t.includes("🇹🇭")) return { lat: 13.76, lon: 100.50, city: "Bangkok", color: "#22d3ee", glow: "#67e8f9", estOffset: 45 };
  if (t.includes("韩国") || t.includes("🇰🇷")) return { lat: 37.57, lon: 126.98, city: "Seoul", color: "#10b981", glow: "#34d399", estOffset: 20 };
  if (t.includes("瑞典") || t.includes("斯德哥尔摩") || t.includes("🇸🇪")) return { lat: 59.33, lon: 18.07, city: "Stockholm", color: "#a78bfa", glow: "#c4b5fd", estOffset: 150 };
  if (t.includes("英国") || t.includes("伦敦") || t.includes("🇬🇧")) return { lat: 51.51, lon: -0.13, city: "London", color: "#a78bfa", glow: "#c4b5fd", estOffset: 140 };
  if (t.includes("德国") || t.includes("法兰克福") || t.includes("🇩🇪")) return { lat: 50.11, lon: 8.68, city: "Frankfurt", color: "#a78bfa", glow: "#c4b5fd", estOffset: 135 };
  if (t.includes("荷兰") || t.includes("阿姆斯特丹") || t.includes("🇳🇱")) return { lat: 52.37, lon: 4.89, city: "Amsterdam", color: "#a78bfa", glow: "#c4b5fd", estOffset: 138 };
  if (t.includes("法国") || t.includes("巴黎") || t.includes("🇫🇷")) return { lat: 48.86, lon: 2.35, city: "Paris", color: "#a78bfa", glow: "#c4b5fd", estOffset: 142 };
  if (t.includes("比利时") || t.includes("布鲁塞尔") || t.includes("🇧🇪")) return { lat: 50.85, lon: 4.35, city: "Brussels", color: "#a78bfa", glow: "#c4b5fd", estOffset: 140 };
  if (t.includes("奥地利") || t.includes("维也纳") || t.includes("🇦🇹")) return { lat: 48.21, lon: 16.37, city: "Vienna", color: "#a78bfa", glow: "#c4b5fd", estOffset: 145 };
  if (t.includes("意大利") || t.includes("米兰") || t.includes("🇮🇹")) return { lat: 45.46, lon: 9.19, city: "Milan", color: "#a78bfa", glow: "#c4b5fd", estOffset: 148 };
  if (t.includes("罗马尼亚") || t.includes("布加勒斯特") || t.includes("🇷🇴")) return { lat: 44.43, lon: 26.10, city: "Bucharest", color: "#a78bfa", glow: "#c4b5fd", estOffset: 155 };
  return { lat: 35.0, lon: 135.0, city: "Edge", color: "#38bdf8", glow: "#7dd3fc", estOffset: 50 };
}

function countNodePorts(n) {
  if (Array.isArray(n.singbox_ports) && n.singbox_ports.length > 0) return n.singbox_ports.length;
  if (n.ports) return String(n.ports).split(",").map(s => s.trim()).filter(Boolean).length;
  return 0;
}

function buildTopologyData(clientInfo, nodes = []) {
  const mapNodes = [
    {
      id: "client",
      name: "📍 当前访问客户端",
      subName: `${clientInfo.city} (${clientInfo.ip})`,
      lat: clientInfo.lat,
      lon: clientInfo.lon,
      color: "#38bdf8",
      glow: "#38bdf8",
      type: "client",
      estOffset: 0,
      specs: [
        ["接入类型", "边缘访问发起端"],
        ["来源 IP", clientInfo.ip],
        ["接入归属", `${clientInfo.city} (${clientInfo.country})`],
        ["状态", "🟢 已授权安全加密"]
      ],
      ping: 0,
      pingStr: "本机"
    }
  ];
  const mapLinks = [];
  const serverMap = new Map();
  const titleMap = new Map();
  const serverChainModes = new Map();
  const pairLinkCounts = new Map();

  // 按物理服务器聚合直连节点：优先建顶层优选主节点，同机备用 Brutal 节点合并展示其速率档位，防止同坐标重叠与 serverMap 覆盖
  const directNodesOrdered = [
    ...nodes.filter(n => !n.detour && !n.pool && !n.group),
    ...nodes.filter(n => !n.detour && !n.pool && Boolean(n.group))
  ];
  for (const n of directNodesOrdered) {
    const existingObj = n.server ? serverMap.get(n.server) : null;
    if (existingObj) {
      titleMap.set(n.title, existingObj);
      if (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0) {
        const bwSpec = existingObj.specs.find(s => s[0] === "带宽协商");
        const brutalTag = `备用 Brutal ${n.up_mbps}/${n.down_mbps}M`;
        if (bwSpec && !String(bwSpec[1]).includes(brutalTag)) {
          bwSpec[1] = `${bwSpec[1]} · ${brutalTag}`;
        }
      }
      if (n.type === "anytls") {
        const protoSpec = existingObj.specs.find(s => s[0] === "核心协议");
        const anyTag = `AnyTLS TCP:${n.port}`;
        if (protoSpec && !String(protoSpec[1]).includes(anyTag)) {
          protoSpec[1] = `${protoSpec[1]} + ${anyTag}`;
        }
      }
      continue;
    }
    const geo = inferGeoFromTitle(n.title);
    const id = String(n.id || n.title);
    const portCount = countNodePorts(n);
    const protoDesc = n.type === "hysteria2"
      ? `Hysteria 2 (${portCount > 1 ? `${portCount}端口跳跃 · ` : ""}${n.port})`
      : (n.type === "anytls" ? `AnyTLS (${n.port})` : `${String(n.type || "vless").toUpperCase()} (${n.port})`);
    const bwDesc = n.type === "anytls"
      ? "TLS 1.3 + ML-KEM"
      : ((Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0)
        ? `Brutal ${n.up_mbps}/${n.down_mbps}M`
        : "原生 QUIC BBR");
    const obj = {
      id,
      name: n.title,
      subName: `${geo.city} · ${n.server}`,
      lat: geo.lat,
      lon: geo.lon,
      color: geo.color,
      glow: geo.glow,
      type: "server",
      estOffset: geo.estOffset,
      specs: [
        ["服务器 IP", String(n.server || "")],
        ["核心协议", protoDesc],
        ["带宽协商", bwDesc],
        ["安全状态", "🟢 实时运行中"],
        ["边缘估算", "⚡ 探测中..."]
      ],
      ping: geo.estOffset + 30,
      pingStr: `~${geo.estOffset + 30} ms`
    };
    mapNodes.push(obj);
    serverMap.set(n.server, obj);
    titleMap.set(n.title, obj);
    mapLinks.push({
      from: "client",
      to: id,
      color: geo.color,
      speed: geo.estOffset < 60 ? 0.0008 : 0.00045,
      curvature: geo.estOffset < 60 ? 0.28 : 0.38,
      label: n.title
    });
  }

  const chainedOrdered = topoSortNodesByDetour(nodes);
  for (const n of chainedOrdered) {
    if (!n.detour && !n.pool) continue;
    const entryTitle = n.detour || n.relay_entry_title;
    const entryNode = titleMap.get(entryTitle);
    const isWarp = /warp/i.test(String(n.title || "") + " " + String(n.id || ""));
    let targetNode = (!n.pool && n.server) ? serverMap.get(n.server) : null;
    if (!targetNode) {
      const geo = inferGeoFromTitle(n.title);
      const isSameAsEntry = entryNode && Math.abs(geo.lat - entryNode.lat) < 1 && Math.abs(geo.lon - entryNode.lon) < 1;
      const plotLat = isSameAsEntry ? geo.lat - 1.5 : geo.lat;
      const plotLon = isSameAsEntry ? geo.lon - 2.2 : geo.lon;
      targetNode = {
        id: String(n.id || n.title),
        name: n.title,
        subName: n.pool ? `${geo.city} · 服务端转发 (${entryTitle || "中转"})` : `${geo.city} · ${n.server}`,
        lat: plotLat,
        lon: plotLon,
        color: isWarp ? "#c084fc" : (n.pool ? "#22d3ee" : "#f59e0b"),
        glow: isWarp ? "#d8b4fe" : (n.pool ? "#67e8f9" : "#fbbf24"),
        type: "server",
        estOffset: geo.estOffset,
        specs: [
          ["入口节点", String(n.server || "")],
          ["核心协议", n.pool ? `服务端转发 (${entryTitle || "入口"} -> ${geo.city})` : `链式中转 (${n.detour} -> ${n.port})`],
          ["边缘估算", "⚡ 探测中..."]
        ],
        ping: geo.estOffset + 30,
        pingStr: `~${geo.estOffset + 30} ms`
      };
      mapNodes.push(targetNode);
      if (!n.pool) serverMap.set(n.server, targetNode);
    } else {
      if (!serverChainModes.has(n.server)) {
        serverChainModes.set(n.server, { baseProto: targetNode.specs[1][1], modes: new Set() });
      }
      const meta = serverChainModes.get(n.server);
      meta.modes.add(isWarp ? `Zero Trust WARP (${n.port})` : (n.type === "hysteria2" ? `Hy2 UDP热备 (${n.port})` : `原生落地 (${n.port})`));
      targetNode.specs[1] = ["核心协议", `${meta.baseProto} + 链式: ${[...meta.modes].join(" / ")}`];
    }
    if (targetNode && n.title && !titleMap.has(n.title)) {
      titleMap.set(n.title, targetNode);
    }
    if (entryNode && targetNode) {
      const pairKey = `${entryNode.id}->${targetNode.id}`;
      const idx = pairLinkCounts.get(pairKey) || 0;
      pairLinkCounts.set(pairKey, idx + 1);
      const linkColor = isWarp ? "#c084fc" : ((n.type === "hysteria2" || n.pool) ? "#22d3ee" : "#f59e0b");
      mapLinks.push({
        from: entryNode.id,
        to: targetNode.id,
        color: linkColor,
        speed: isWarp ? 0.00048 : (n.pool ? 0.00056 : (n.type === "hysteria2" ? 0.00054 : 0.00058)),
        curvature: idx === 0 ? -0.26 : -0.44 - (idx - 1) * 0.14,
        label: n.title
      });
    }
  }
  return { mapNodes, mapLinks };
}


export {
  inferGeoFromTitle,
  countNodePorts,
  buildTopologyData
};
