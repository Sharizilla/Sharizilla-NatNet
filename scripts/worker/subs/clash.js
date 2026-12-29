import {
  ROOT_DOMAIN,
  PORTAL_DIRECT_HOSTS,
  PORTAL_DIRECT_IPS,
  IPV6_DIRECT_HOSTS,
  EXTRA_IPV6_DIRECT_CIDRS,
  CN_CARRIER_IPV6_CIDRS,
  PUBLIC_DIRECT_BYPASS_DOMAINS,
  LOCAL_BYPASS_DOMAINS,
  CN_CLOUD_DRIVE_DIRECT_DOMAINS,
  ONEDRIVE_DIRECT_DOMAINS,
  QQ_WECHAT_DIRECT_DOMAINS,
  QQ_WECHAT_DIRECT_IP_CIDRS,
  QQ_WECHAT_DIRECT_PROCESSES,
  BT_P2P_REJECT_PROCESSES,
  extractNodeDirectIpv4Cidrs,
  GOOGLE_FORCE_PROXY_DOMAINS
} from "../rules.js";
import { resolveNodePort, filterRenderableNodes, partitionNodeGroups, topoSortNodesByDetour } from "./grouping.js";

function parseHopIntervalSeconds(raw, fallback = 60) {
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 5) return Math.round(raw);
  const s = String(raw ?? "").trim().toLowerCase();
  if (!s) return fallback;
  const m = s.match(/^(\d+(?:\.\d+)?)\s*(s|m|h)?$/);
  if (!m) return fallback;
  const num = Number(m[1]);
  const unit = m[2] || "s";
  const sec = unit === "h" ? num * 3600 : (unit === "m" ? num * 60 : num);
  return Number.isFinite(sec) && sec >= 5 ? Math.round(sec) : fallback;
}

function buildClashStyleProxyBlocks(nodes = []) {
  return nodes.map(n => {
    if (!n || typeof n !== "object") return "";
    const port = resolveNodePort(n);
    if (!port) return "";
    if (n.type === "hysteria2") {
      const lines = [
        `  - name: ${JSON.stringify(String(n.title || ""))}`,
        `    type: hysteria2`,
        `    server: ${JSON.stringify(String(n.server || ""))}`,
        `    port: ${port}`,
      ];
      if (n.ports) {
        lines.push(`    ports: ${JSON.stringify(String(n.ports))}`);
        lines.push(`    hop-interval: ${parseHopIntervalSeconds(n.hop_interval, 60)}`);
      }
      if (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0) {
        lines.push(`    up: "${Number(n.up_mbps)} Mbps"`);
        lines.push(`    down: "${Number(n.down_mbps)} Mbps"`);
      }
      lines.push(`    password: ${JSON.stringify(String(n.password || ""))}`);
      lines.push(`    sni: ${JSON.stringify(String(n.sni || "bing.com"))}`);
      if (n.cert_sha256) {
        lines.push(`    fingerprint: ${JSON.stringify(String(n.cert_sha256))}`);
        lines.push(`    skip-cert-verify: false`);
      } else {
        lines.push(`    skip-cert-verify: true`);
      }
      if (n.detour) lines.push(`    dialer-proxy: ${JSON.stringify(String(n.detour))}`);
      return lines.join("\n");
    }
    if (n.type === "anytls") {
      const lines = [
        `  - name: ${JSON.stringify(String(n.title || ""))}`,
        `    type: anytls`,
        `    server: ${JSON.stringify(String(n.server || ""))}`,
        `    port: ${port}`,
        `    password: ${JSON.stringify(String(n.password || ""))}`,
        `    udp: true`,
        `    client-fingerprint: chrome`,
        `    sni: ${JSON.stringify(String(n.sni || "bing.com"))}`,
      ];
      if (n.cert_sha256) {
        lines.push(`    fingerprint: ${JSON.stringify(String(n.cert_sha256))}`);
        lines.push(`    skip-cert-verify: false`);
      } else {
        lines.push(`    skip-cert-verify: true`);
      }
      if (n.detour) lines.push(`    dialer-proxy: ${JSON.stringify(String(n.detour))}`);
      return lines.join("\n");
    }
    if (n.type !== "vless") return "";
    const lines = [
      `  - name: ${JSON.stringify(String(n.title || ""))}`,
      `    type: vless`,
      `    server: ${JSON.stringify(String(n.server || ""))}`,
      `    port: ${port}`,
      `    uuid: ${JSON.stringify(String(n.uuid || ""))}`,
      `    network: ${JSON.stringify(String(n.network || "tcp"))}`,
      `    udp: true`,
      `    tls: true`,
      `    servername: ${JSON.stringify(String(n.sni || ""))}`,
      `    client-fingerprint: chrome`,
      `    reality-opts:`,
      `      public-key: ${JSON.stringify(String(n.pbk || ""))}`,
      `      short-id: ${JSON.stringify(String(n.sid ?? ""))}`,
    ];
    if (n.flow && !n.detour) lines.push(`    flow: ${JSON.stringify(String(n.flow))}`);
    if (n.detour) lines.push(`    dialer-proxy: ${JSON.stringify(String(n.detour))}`);
    return lines.join("\n");
  }).filter(Boolean).join("\n");
}

function buildClashInfoProxyBlocks(groups = []) {
  const blocks = [];
  const seenInfoTags = new Set();
  for (const g of groups) {
    if (!g.infoTag || seenInfoTags.has(g.infoTag)) continue;
    seenInfoTags.add(g.infoTag);
    blocks.push(
      `  - name: ${JSON.stringify(g.infoTag)}\n` +
      `    type: socks5\n` +
      `    server: 127.0.0.1\n` +
      `    port: 1`
    );
  }
  return blocks.join("\n");
}


function generateShadowrocketYaml(nodes = [], poolStats = {}) {
  const validNodes = filterRenderableNodes(nodes).filter(n => resolveNodePort(n) > 0);
  const { groups } = partitionNodeGroups(validNodes, poolStats);
  const sortedNodes = topoSortNodesByDetour(validNodes);
  const baseBlocks = buildClashStyleProxyBlocks(sortedNodes);
  const infoBlocks = buildClashInfoProxyBlocks(groups);
  const allBlocks = [baseBlocks, infoBlocks].filter(Boolean).join("\n");
  return allBlocks ? `proxies:\n${allBlocks}\n` : `proxies: []\n`;
}

function generateClashYaml(nodes = [], poolStats = {}, options = {}) {
  const validNodes = filterRenderableNodes(nodes).filter(n => resolveNodePort(n) > 0);
  const { primaryNodes, groups } = partitionNodeGroups(validNodes, poolStats);
  const sortedNodes = topoSortNodesByDetour(validNodes);
  const baseProxyBlocks = buildClashStyleProxyBlocks(sortedNodes);
  const infoProxyBlocks = buildClashInfoProxyBlocks(groups);
  const proxyBlocks = [baseProxyBlocks, infoProxyBlocks].filter(Boolean).join("\n");
  const proxiesSection = proxyBlocks ? `proxies:\n${proxyBlocks}` : `proxies: []`;

  const primaryRefLines = primaryNodes.map(n => `      - ${JSON.stringify(n.title)}`);
  const groupRefLines = groups.map(g => `      - ${JSON.stringify(g.groupName)}`);
  const allMainRefs = [...primaryRefLines, ...groupRefLines];
  const selectRefs = allMainRefs.length > 0
    ? `${allMainRefs.join("\n")}\n      - DIRECT`
    : `      - DIRECT`;

  const extraGroupBlocks = groups.map(g => {
    const memberLines = g.nodes.map(n => `      - ${JSON.stringify(n.title)}`);
    if (g.infoTag) memberLines.push(`      - ${JSON.stringify(g.infoTag)}`);
    return `  - name: ${JSON.stringify(g.groupName)}\n    type: select\n    proxies:\n${memberLines.join("\n")}`;
  }).join("\n");
  const proxyGroupsYaml = extraGroupBlocks ? `${selectRefs}\n${extraGroupBlocks}` : selectRefs;
  const clashLocalPolicyLines = LOCAL_BYPASS_DOMAINS.map(
    d => `    "+.${d}": "system#disable-ipv6=true"`
  ).join("\n");
  const clashPublicDirectPolicyLines = PUBLIC_DIRECT_BYPASS_DOMAINS.map(
    d => `    "+.${d}":\n      - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true\n      - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true`
  ).join("\n");
  const clashCnCloudDriveFilterLines = CN_CLOUD_DRIVE_DIRECT_DOMAINS.map(
    d => `    - "+.${d}"`
  ).join("\n");
  const clashCnCloudDrivePolicyLines = CN_CLOUD_DRIVE_DIRECT_DOMAINS.map(
    d => `    "+.${d}":\n      - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true\n      - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true`
  ).join("\n");
  const clashCnCloudDriveRuleLines = CN_CLOUD_DRIVE_DIRECT_DOMAINS.map(
    d => `  - DOMAIN-SUFFIX,${d},DIRECT`
  ).join("\n");
  const clashOneDriveFilterLines = ONEDRIVE_DIRECT_DOMAINS.map(
    d => `    - "+.${d}"`
  ).join("\n");
  const clashOneDrivePolicyLines = ONEDRIVE_DIRECT_DOMAINS.map(
    d => `    "+.${d}":\n      - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true\n      - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true`
  ).join("\n");
  const clashOneDriveRuleLines = ONEDRIVE_DIRECT_DOMAINS.map(
    d => `  - DOMAIN-SUFFIX,${d},DIRECT`
  ).join("\n");
  const clashQqWechatFilterLines = QQ_WECHAT_DIRECT_DOMAINS.map(
    d => `    - "+.${d}"`
  ).join("\n");
  const clashQqWechatPolicyLines = QQ_WECHAT_DIRECT_DOMAINS.map(
    d => `    "+.${d}":\n      - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true\n      - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true`
  ).join("\n");
  const clashQqWechatRuleLines = QQ_WECHAT_DIRECT_DOMAINS.map(
    d => `  - DOMAIN-SUFFIX,${d},DIRECT`
  ).join("\n");
  const clashQqWechatIpNoResolveLines = QQ_WECHAT_DIRECT_IP_CIDRS.map(
    c => `  - IP-CIDR,${c},DIRECT,no-resolve`
  ).join("\n");
  const clashQqWechatIpResolveLines = QQ_WECHAT_DIRECT_IP_CIDRS.map(
    c => `  - IP-CIDR,${c},DIRECT`
  ).join("\n");
  const clashQqWechatProcessRuleLines = QQ_WECHAT_DIRECT_PROCESSES.map(
    p => `  - PROCESS-NAME,${p},DIRECT`
  ).join("\n");
  const clashBtProcessRejectLines = BT_P2P_REJECT_PROCESSES.map(
    p => `  - PROCESS-NAME,${p},REJECT`
  ).join("\n");
  const directBypassNodes = Array.isArray(options?.directBypassNodes) ? options.directBypassNodes : nodes;
  const nodeDirectIpv4Cidrs = extractNodeDirectIpv4Cidrs(directBypassNodes);
  const clashNodeIpv4NoResolveLines = nodeDirectIpv4Cidrs.map(
    c => `  - IP-CIDR,${c},DIRECT,no-resolve`
  ).join("\n");
  const clashNodeIpv4Block = clashNodeIpv4NoResolveLines ? `${clashNodeIpv4NoResolveLines}\n` : "";
  const clashNodeIpv4ResolveLines = nodeDirectIpv4Cidrs.map(
    c => `  - IP-CIDR,${c},DIRECT`
  ).join("\n");
  const clashNodeIpv4ResolveBlock = clashNodeIpv4ResolveLines ? `${clashNodeIpv4ResolveLines}\n` : "";
  const clashGooglePolicyLines = GOOGLE_FORCE_PROXY_DOMAINS.map(
    d => `    "+.${d}":\n      - https://8.8.8.8/dns-query#disable-ipv6=true&disable-qtype-65=true\n      - https://1.1.1.1/dns-query#disable-ipv6=true&disable-qtype-65=true`
  ).join("\n");
  const rootLower = ROOT_DOMAIN.toLowerCase();
  const rootSuffix = "." + rootLower;
  const extraPortalFilterHosts = PORTAL_DIRECT_HOSTS.filter(
    h => {
      const hl = String(h || "").toLowerCase();
      return hl && hl !== rootLower && !hl.endsWith(rootSuffix);
    }
  );
  const clashPortalExtraFilterLines = extraPortalFilterHosts.length > 0
    ? "\n" + extraPortalFilterHosts.map(h => `    - ${JSON.stringify(h)}`).join("\n")
    : "";
  const clashPortalExtraRuleBlock = extraPortalFilterHosts.length > 0
    ? extraPortalFilterHosts.map(h => `  - DOMAIN,${h},DIRECT`).join("\n") + "\n"
    : "";
  const extraIpv6FilterHosts = IPV6_DIRECT_HOSTS.filter(
    h => {
      const hl = String(h || "").toLowerCase();
      return hl && hl !== rootLower && !hl.endsWith(rootSuffix);
    }
  );
  const clashIpv6DirectFilterLines = extraIpv6FilterHosts.length > 0
    ? "\n" + extraIpv6FilterHosts.map(h => `    - ${JSON.stringify(h)}`).join("\n")
    : "";
  const clashIpv6DirectPolicyLines = IPV6_DIRECT_HOSTS.map(
    h => `    ${JSON.stringify(h)}:\n      - https://223.5.5.5/dns-query\n      - https://1.12.12.12/dns-query`
  ).join("\n");
  const clashIpv6DirectBlock = clashIpv6DirectPolicyLines ? `${clashIpv6DirectPolicyLines}\n` : "";
  const clashIpv6DirectRuleLines = IPV6_DIRECT_HOSTS.map(
    h => `  - DOMAIN,${h},DIRECT`
  ).join("\n");
  const clashIpv6DirectRuleBlock = clashIpv6DirectRuleLines ? `${clashIpv6DirectRuleLines}\n` : "";
  const allDirectIpv6Cidrs = Array.from(new Set([...CN_CARRIER_IPV6_CIDRS, ...EXTRA_IPV6_DIRECT_CIDRS]));
  const clashCarrierIpv6RuleLines = allDirectIpv6Cidrs.map(
    c => `  - IP-CIDR6,${c},DIRECT,no-resolve`
  ).join("\n");
  const clashCarrierIpv6Block = clashCarrierIpv6RuleLines ? `${clashCarrierIpv6RuleLines}\n` : "";
  const clashGoogleQuicRejectLines = GOOGLE_FORCE_PROXY_DOMAINS.map(
    d => `  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`
  ).join("\n");
  const clashGoogleRuleLines = GOOGLE_FORCE_PROXY_DOMAINS.map(
    d => `  - DOMAIN-SUFFIX,${d},🚀 节点选择`
  ).join("\n");

  const clashPortalHostsLines = PORTAL_DIRECT_HOSTS.map(
    h => `  ${JSON.stringify(h)}:\n` + PORTAL_DIRECT_IPS.map(ip => `    - ${ip}`).join("\n")
  ).join("\n");

  return `port: 7890
socks-port: 7891
mixed-port: 7897
allow-lan: false
mode: rule
log-level: warning
ipv6: true

hosts:
${clashPortalHostsLines}

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

dns:
  enable: true
  use-hosts: true
  listen: 127.0.0.1:1053
  ipv6: true
  respect-rules: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.arpa"
    - "geosite:private"
    - "+.${ROOT_DOMAIN}"${clashPortalExtraFilterLines}${clashIpv6DirectFilterLines}
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "+.ntp.org.cn"
    - "+.pool.ntp.org"
    - "+.time.windows.com"
    - "+.time.apple.com"
    - "+.time.cloudflare.com"
    - "time.*.com"
    - "ntp.*.com"
    - "localhost.ptlogin2.qq.com"
    - "localhost.sec.qq.com"
${clashCnCloudDriveFilterLines}
${clashOneDriveFilterLines}
${clashQqWechatFilterLines}
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  direct-nameserver:
    - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true
    - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true
  direct-nameserver-follow-policy: true
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true
    - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true
  nameserver-policy:
${clashIpv6DirectBlock}${clashLocalPolicyLines}
${clashPublicDirectPolicyLines}
${clashCnCloudDrivePolicyLines}
${clashOneDrivePolicyLines}
${clashQqWechatPolicyLines}
${clashGooglePolicyLines}
    "geosite:private": "system#disable-ipv6=true"
    "geosite:cn":
      - https://223.5.5.5/dns-query#disable-ipv6=true&disable-qtype-65=true
      - https://1.12.12.12/dns-query#disable-ipv6=true&disable-qtype-65=true
  nameserver:
    - https://8.8.8.8/dns-query#disable-ipv6=true&disable-qtype-65=true
    - https://1.1.1.1/dns-query#disable-ipv6=true&disable-qtype-65=true

${proxiesSection}

proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
${proxyGroupsYaml}

rules:
  - GEOIP,lan,DIRECT,no-resolve
${clashCarrierIpv6Block}  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
${clashBtProcessRejectLines}
${clashNodeIpv4Block}  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,1.12.12.12/32,DIRECT,no-resolve
  - IP-CIDR,119.29.29.29/32,DIRECT,no-resolve
  - IP-CIDR,8.128.0.0/10,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
${clashQqWechatIpNoResolveLines}
${clashPortalExtraRuleBlock}${clashIpv6DirectRuleBlock}  - DOMAIN-SUFFIX,${ROOT_DOMAIN},DIRECT
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT
  - DOMAIN-SUFFIX,msftncsi.com,DIRECT
  - DOMAIN-SUFFIX,arpa,DIRECT
  - DOMAIN-SUFFIX,ntp.org.cn,DIRECT
  - DOMAIN-SUFFIX,pool.ntp.org,DIRECT
  - DOMAIN-SUFFIX,time.windows.com,DIRECT
  - DOMAIN-SUFFIX,time.apple.com,DIRECT
  - DOMAIN-SUFFIX,time.cloudflare.com,DIRECT
${clashCnCloudDriveRuleLines}
${clashOneDriveRuleLines}
${clashQqWechatRuleLines}
${clashQqWechatProcessRuleLines}
${clashGoogleQuicRejectLines}
${clashGoogleRuleLines}
  - GEOSITE,category-ads-all,REJECT
  - GEOSITE,cn,DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,geolocation-!cn)),REJECT
  - GEOSITE,geolocation-!cn,🚀 节点选择
  - GEOIP,lan,DIRECT
${clashNodeIpv4ResolveBlock}  - IP-CIDR,8.128.0.0/10,DIRECT
${clashQqWechatIpResolveLines}
  - GEOIP,CN,DIRECT
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - IP-CIDR6,::/0,REJECT,no-resolve
  - MATCH,🚀 节点选择
`;
}


export {
  parseHopIntervalSeconds,
  buildClashStyleProxyBlocks,
  buildClashInfoProxyBlocks,
  generateShadowrocketYaml,
  generateClashYaml
};
