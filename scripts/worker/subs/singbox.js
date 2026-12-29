import {
  PORTAL_DIRECT_HOSTS,
  IPV6_DIRECT_HOSTS,
  EXTRA_IPV6_DIRECT_CIDRS,
  CN_CARRIER_IPV6_CIDRS,
  buildPortalPredefinedHosts,
  PUBLIC_DIRECT_BYPASS_DOMAINS,
  LOCAL_BYPASS_DOMAINS,
  DIRECT_BYPASS_DNS_DOMAINS,
  CN_CLOUD_DRIVE_DIRECT_DOMAINS,
  ONEDRIVE_DIRECT_DOMAINS,
  QQ_WECHAT_DIRECT_DOMAINS,
  QQ_WECHAT_DIRECT_IP_CIDRS,
  QQ_WECHAT_DIRECT_PROCESSES,
  BT_P2P_REJECT_PROCESSES,
  extractNodeDirectIpv4Cidrs,
  GOOGLE_FORCE_PROXY_DOMAINS
} from "../rules.js";
import { resolveNodePort, filterRenderableNodes, partitionNodeGroups } from "./grouping.js";

function normalizeSingboxDuration(raw, fallback = "60s") {
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 5) {
    return `${Math.round(raw)}s`;
  }
  const s = String(raw ?? "").trim();
  if (!s) return fallback;
  if (/^\d+(?:\.\d+)?$/.test(s)) {
    const n = Number(s);
    return Number.isFinite(n) && n >= 5 ? `${Math.round(n)}s` : fallback;
  }
  const m = s.match(/^(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)$/);
  if (m) {
    const num = Number(m[1]);
    const unit = m[2];
    const mult = unit === "h" ? 3600 : unit === "m" ? 60 : unit === "s" ? 1 : unit === "ms" ? 1e-3 : (unit === "us" || unit === "µs") ? 1e-6 : 1e-9;
    const sec = num * mult;
    return Number.isFinite(sec) && sec >= 5 ? s : fallback;
  }
  return fallback;
}


function buildSingboxNodeOutbound(n) {
  if (!n || typeof n !== "object") return null;
  const resolvedPort = resolveNodePort(n);
  if (n.type === "hysteria2") {
    const tlsCfg = {
      enabled: true,
      server_name: n.sni || "bing.com",
      insecure: n.spki_sha256 ? false : (n.insecure !== false)
    };
    if (n.spki_sha256) {
      tlsCfg.certificate_public_key_sha256 = [n.spki_sha256];
    }
    const hasHopPorts = Array.isArray(n.singbox_ports) && n.singbox_ports.length > 0;
    if (!hasHopPorts && !resolvedPort) return null;
    const ob = {
      type: "hysteria2",
      tag: n.title,
      server: n.server,
      ...(hasHopPorts
        ? { server_ports: n.singbox_ports, hop_interval: normalizeSingboxDuration(n.hop_interval, "60s") }
        : { server_port: resolvedPort }),
      password: n.password,
      tls: tlsCfg
    };
    if (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0) {
      ob.up_mbps = Number(n.up_mbps);
      ob.down_mbps = Number(n.down_mbps);
    }
    if (n.detour) ob.detour = n.detour;
    return ob;
  }

  if (n.type === "anytls") {
    if (!resolvedPort) return null;
    const tlsCfg = {
      enabled: true,
      server_name: n.sni || "bing.com",
      utls: { enabled: true, fingerprint: "chrome" },
      insecure: n.spki_sha256 ? false : (n.insecure !== false)
    };
    if (n.spki_sha256) {
      tlsCfg.certificate_public_key_sha256 = [n.spki_sha256];
    }
    const ob = {
      type: "anytls",
      tag: n.title,
      server: n.server,
      server_port: resolvedPort,
      password: n.password,
      ...(!n.detour ? { tcp_keep_alive_interval: "15s" } : {}),
      tls: tlsCfg
    };
    if (n.detour) ob.detour = n.detour;
    return ob;
  }

  if (n.type !== "vless" || !resolvedPort) {
    return null;
  }

  const ob = {
    type: "vless",
    tag: n.title,
    server: n.server,
    server_port: resolvedPort,
    uuid: n.uuid,
    ...(n.network === "udp" ? { network: "udp" } : {}),
    packet_encoding: "xudp",
    ...(!n.detour ? { tcp_keep_alive_interval: "15s" } : {}),
    tls: {
      enabled: true,
      server_name: n.sni,
      utls: { enabled: true, fingerprint: "chrome" },
      reality: {
        enabled: true,
        public_key: n.pbk,
        short_id: n.sid ?? ""
      }
    }
  };
  if (n.flow && !n.detour) ob.flow = n.flow;
  if (n.detour) ob.detour = n.detour;
  return ob;
}


const SUPPORTED_UPDATE_CLIENT_RE = /\b(SFW|SFA|SFM)(?:\/|\s+)v?(\d+)\.(\d+)\.(\d+)\b/i;
const EXCLUDED_UPDATE_CLIENT_RE = /\b(SFI|SFT|SFL)\b/i;
const UPDATE_SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)$/;

function _parseSemverParts(raw) {
  const m = UPDATE_SEMVER_RE.exec(String(raw || "").trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function parseClientUpdateVersion(rawUa) {
  const s = String(rawUa || "").trim();
  if (!s || s === "unknown" || EXCLUDED_UPDATE_CLIENT_RE.test(s)) return null;
  const m = SUPPORTED_UPDATE_CLIENT_RE.exec(s);
  if (!m) return null;
  return {
    client: m[1].toUpperCase(),
    version: `${Number(m[2])}.${Number(m[3])}.${Number(m[4])}`,
    parts: [Number(m[2]), Number(m[3]), Number(m[4])]
  };
}

function isSemverOlder(currentVer, latestVer) {
  const cur = _parseSemverParts(currentVer);
  const lat = _parseSemverParts(latestVer);
  if (!cur || !lat) return false;
  for (let i = 0; i < 3; i++) {
    if (cur[i] !== lat[i]) return cur[i] < lat[i];
  }
  return false;
}

function buildClientUpdateTip(rawUa, latestVersion) {
  const latParts = _parseSemverParts(latestVersion);
  if (!latParts) return null;
  const parsed = parseClientUpdateVersion(rawUa);
  if (!parsed) return null;
  const normLatest = `${latParts[0]}.${latParts[1]}.${latParts[2]}`;
  if (!isSemverOlder(parsed.version, normLatest)) return null;
  return {
    client: parsed.client,
    currentVersion: parsed.version,
    latestVersion: normLatest,
    tag: `⬆️ 有可用更新 v${normLatest}`
  };
}

function buildSingboxGroupedOutbounds(nodes = [], poolStats = {}, defaultPrimaryTag = null, options = {}) {
  const validNodes = filterRenderableNodes(nodes);
  const { primaryNodes, groups } = partitionNodeGroups(validNodes, poolStats);
  const nodeOutbounds = validNodes.map(buildSingboxNodeOutbound).filter(Boolean);
  const primaryTags = primaryNodes.map(n => n.title);
  const groupTags = groups.map(g => g.groupName);
  const mainRefs = [...primaryTags, ...groupTags];
  const selectorOutbounds = mainRefs.length > 0 ? [...mainRefs, "direct"] : ["direct"];

  const rawTipTag = String(options?.updateTipTag || "").trim();
  const reservedTags = new Set(["🚀 节点选择", "direct", "direct-portal", "direct-v6", ...validNodes.map(n => n.title), ...groupTags]);
  const safeTipTargets = primaryTags.length > 0 ? [...primaryTags] : [...groupTags];
  const updateTipSelector = (rawTipTag && mainRefs.length > 0 && safeTipTargets.length > 0 && !reservedTags.has(rawTipTag))
    ? {
        type: "selector",
        tag: rawTipTag,
        outbounds: safeTipTargets,
        default: safeTipTargets[0]
      }
    : null;
  if (updateTipSelector) {
    selectorOutbounds.push(updateTipSelector.tag);
  }

  const mainSelector = {
    type: "selector",
    tag: "🚀 节点选择",
    outbounds: selectorOutbounds
  };
  if (defaultPrimaryTag && selectorOutbounds.includes(defaultPrimaryTag)) {
    mainSelector.default = defaultPrimaryTag;
  }

  const groupSelectors = [];
  for (const g of groups) {
    const memberTags = g.nodes.map(n => n.title);
    if (memberTags.length === 0) continue;
    const gSel = {
      type: "selector",
      tag: g.groupName,
      outbounds: [...memberTags],
      default: memberTags[0]
    };
    groupSelectors.push(gSel);
  }
  if (updateTipSelector) {
    groupSelectors.push(updateTipSelector);
  }

  return [
    mainSelector,
    ...groupSelectors,
    ...nodeOutbounds,
    {
      type: "direct",
      tag: "direct-portal",
      connect_timeout: "2s",
      domain_resolver: {
        server: "dns-portal",
        strategy: "ipv4_only"
      }
    },
    {
      type: "direct",
      tag: "direct-v6",
      domain_resolver: {
        server: "dns-direct",
        strategy: "prefer_ipv6"
      }
    },
    { type: "direct", tag: "direct" }
  ];
}

function buildTunInbound(serverSafe = false) {
  return serverSafe
    ? {
        type: "tun",
        tag: "tun-in",
        interface_name: "tun0",
        address: ["172.19.0.1/30"],
        mtu: 1300,
        auto_route: true,
        strict_route: false,
        route_exclude_address: [
          "192.168.0.0/16",
          "10.0.0.0/8",
          "172.16.0.0/12",
          "100.64.0.0/10",
          "224.0.0.0/4",
          "255.255.255.255/32"
        ],
        stack: "system"
      }
    : {
        type: "tun",
        tag: "tun-in",
        address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        mtu: 1300,
        auto_route: true,
        strict_route: true,
        route_exclude_address: [
          "224.0.0.0/4",
          "255.255.255.255/32",
          "ff00::/8"
        ],
        stack: "system"
      };
}

function generateSingboxJson(nodes = [], poolStats = {}, options = {}) {
  const serverSafe = Boolean(options && options.serverSafe);
  const enableProcessRules = Boolean(options && (options.enableProcessRules !== undefined ? options.enableProcessRules : serverSafe));
  const updateTip = (!serverSafe && options?.userAgent && options?.latestClientVersion)
    ? buildClientUpdateTip(options.userAgent, options.latestClientVersion)
    : null;
  const outbounds = buildSingboxGroupedOutbounds(nodes, poolStats, null, updateTip ? { updateTipTag: updateTip.tag } : {});
  const tunInbound = buildTunInbound(serverSafe);
  const directBypassNodes = Array.isArray(options?.directBypassNodes) ? options.directBypassNodes : nodes;
  const nodeDirectIpv4Cidrs = extractNodeDirectIpv4Cidrs(directBypassNodes);

  const cfg = {
    log: { level: "warn" },
    experimental: {
      cache_file: {
        enabled: true,
        store_fakeip: true
      }
    },
    http_clients: [
      {
        tag: "rule-set-client",
        detour: "🚀 节点选择"
      }
    ],
    dns: {
      servers: [
        { tag: "dns-remote", type: "tls", server: "8.8.8.8", detour: "🚀 节点选择" },
        { tag: "dns-direct", type: "https", server: "223.5.5.5", path: "/dns-query" },
        { tag: "dns-portal", type: "hosts", predefined: buildPortalPredefinedHosts() },
        { tag: "dns-local", type: "local" },
        { tag: "dns-fakeip", type: "fakeip", inet4_range: "198.18.0.0/15", ...(serverSafe ? {} : { inet6_range: "fc00::/18" }) }
      ],
      rules: [
        ...(IPV6_DIRECT_HOSTS.length > 0 ? [
          serverSafe
            ? { domain: IPV6_DIRECT_HOSTS, query_type: ["A", "AAAA"], server: "dns-direct" }
            : { domain: IPV6_DIRECT_HOSTS, query_type: ["A", "AAAA"], action: "route", server: "dns-fakeip", rewrite_ttl: 1 }
        ] : []),
        {
          query_type: ["AAAA", "HTTPS", "SVCB"],
          action: "predefined",
          rcode: "NOERROR"
        },
        {
          domain_suffix: LOCAL_BYPASS_DOMAINS,
          server: "dns-local"
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          server: "dns-portal"
        },
        {
          domain_suffix: PUBLIC_DIRECT_BYPASS_DOMAINS,
          server: "dns-direct"
        },
        {
          domain_suffix: CN_CLOUD_DRIVE_DIRECT_DOMAINS,
          server: "dns-direct"
        },
        {
          domain_suffix: ONEDRIVE_DIRECT_DOMAINS,
          server: "dns-direct"
        },
        {
          domain_suffix: QQ_WECHAT_DIRECT_DOMAINS,
          server: "dns-direct"
        },
        {
          domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS,
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS,
          server: "dns-remote"
        },
        {
          rule_set: "geosite-category-ads-all",
          action: "predefined",
          rcode: "REFUSED"
        },
        {
          rule_set: "geosite-cn",
          server: "dns-direct"
        },
        {
          rule_set: "geosite-geolocation-!cn",
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          rule_set: "geosite-geolocation-!cn",
          server: "dns-remote"
        },
        {
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        }
      ],
      final: "dns-remote",
      strategy: "prefer_ipv4"
    },
    inbounds: [
      tunInbound,
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 2080
      }
    ],
    outbounds: outbounds,
    route: {
      default_domain_resolver: { server: "dns-direct", strategy: "ipv4_only" },
      default_http_client: "rule-set-client",
      rule_set: [
        {
          tag: "geosite-category-ads-all",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
          update_interval: "24h"
        },
        {
          tag: "geosite-cn",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
          update_interval: "24h"
        },
        {
          tag: "geosite-geolocation-!cn",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
          update_interval: "24h"
        },
        {
          tag: "geoip-cn",
          type: "remote",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
          update_interval: "24h"
        }
      ],
      rules: [
        { action: "sniff", timeout: "1s" },
        { protocol: "dns", action: "hijack-dns" },
        { protocol: "bittorrent", action: "reject" },
        ...(enableProcessRules && BT_P2P_REJECT_PROCESSES.length > 0 ? [{ process_name: BT_P2P_REJECT_PROCESSES, action: "reject" }] : []),
        { domain: PORTAL_DIRECT_HOSTS, outbound: "direct-portal" },
        ...(IPV6_DIRECT_HOSTS.length > 0 ? [{ domain: IPV6_DIRECT_HOSTS, outbound: "direct-v6" }] : []),
        { ip_is_private: true, outbound: "direct" },
        { ip_cidr: ["100.64.0.0/10", "223.5.5.5/32", "8.128.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8", ...nodeDirectIpv4Cidrs, ...CN_CARRIER_IPV6_CIDRS, ...EXTRA_IPV6_DIRECT_CIDRS, ...QQ_WECHAT_DIRECT_IP_CIDRS], outbound: "direct" },
        { domain_suffix: DIRECT_BYPASS_DNS_DOMAINS, outbound: "direct" },
        { domain_suffix: CN_CLOUD_DRIVE_DIRECT_DOMAINS, outbound: "direct" },
        { domain_suffix: ONEDRIVE_DIRECT_DOMAINS, outbound: "direct" },
        { domain_suffix: QQ_WECHAT_DIRECT_DOMAINS, outbound: "direct" },
        ...(enableProcessRules && !serverSafe && QQ_WECHAT_DIRECT_PROCESSES.length > 0 ? [{ process_name: QQ_WECHAT_DIRECT_PROCESSES, outbound: "direct" }] : []),
        { domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS, port: 443, network: "udp", action: "reject" },
        { domain_suffix: GOOGLE_FORCE_PROXY_DOMAINS, outbound: "🚀 节点选择" },
        { rule_set: "geosite-category-ads-all", action: "reject" },
        { rule_set: "geosite-cn", outbound: "direct" },
        { rule_set: "geosite-geolocation-!cn", port: 443, network: "udp", action: "reject" },
        { rule_set: "geosite-geolocation-!cn", outbound: "🚀 节点选择" },
        { action: "resolve", server: "dns-remote", strategy: "ipv4_only" },
        { ip_is_private: true, outbound: "direct" },
        { ip_cidr: ["100.64.0.0/10", "8.128.0.0/10", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8", ...nodeDirectIpv4Cidrs, ...QQ_WECHAT_DIRECT_IP_CIDRS], outbound: "direct" },
        { rule_set: "geoip-cn", outbound: "direct" },
        { port: 443, network: "udp", action: "reject" },
        { ip_cidr: ["::/0"], action: "reject" }
      ],
      final: "🚀 节点选择",
      auto_detect_interface: true
    }
  };

  return JSON.stringify(cfg, null, 2);
}

function generateSingboxGlobalJson(nodes = [], poolStats = {}, options = {}) {
  const serverSafe = Boolean(options && options.serverSafe);
  const enableProcessRules = Boolean(options && (options.enableProcessRules !== undefined ? options.enableProcessRules : serverSafe));
  const validNodes = filterRenderableNodes(nodes);
  const { primaryNodes, groups } = partitionNodeGroups(validNodes, poolStats);
  const primaryTags = primaryNodes.map(n => n.title);
  const groupTags = groups.map(g => g.groupName);
  const defaultWarpTag = primaryTags.find(t => /warp/i.test(String(t || "")))
    || primaryTags[0]
    || groupTags[0]
    || "direct";
  const outbounds = buildSingboxGroupedOutbounds(nodes, poolStats, defaultWarpTag);
  const tunInbound = buildTunInbound(serverSafe);
  const directBypassNodes = Array.isArray(options?.directBypassNodes) ? options.directBypassNodes : nodes;
  const nodeDirectIpv4Cidrs = extractNodeDirectIpv4Cidrs(directBypassNodes);

  const cfg = {
    log: { level: "warn" },
    experimental: {
      cache_file: {
        enabled: true,
        store_fakeip: true
      }
    },
    dns: {
      servers: [
        { tag: "dns-remote", type: "tls", server: "8.8.8.8", detour: "🚀 节点选择" },
        { tag: "dns-direct", type: "https", server: "223.5.5.5", path: "/dns-query" },
        { tag: "dns-portal", type: "hosts", predefined: buildPortalPredefinedHosts() },
        { tag: "dns-local", type: "local" },
        { tag: "dns-fakeip", type: "fakeip", inet4_range: "198.18.0.0/15", ...(serverSafe ? {} : { inet6_range: "fc00::/18" }) }
      ],
      rules: [
        ...(IPV6_DIRECT_HOSTS.length > 0 ? [
          serverSafe
            ? { domain: IPV6_DIRECT_HOSTS, query_type: ["A", "AAAA"], server: "dns-direct" }
            : { domain: IPV6_DIRECT_HOSTS, query_type: ["A", "AAAA"], action: "route", server: "dns-fakeip", rewrite_ttl: 1 }
        ] : []),
        {
          query_type: ["AAAA", "HTTPS", "SVCB"],
          action: "predefined",
          rcode: "NOERROR"
        },
        {
          domain_suffix: LOCAL_BYPASS_DOMAINS,
          server: "dns-local"
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        },
        {
          domain: PORTAL_DIRECT_HOSTS,
          server: "dns-portal"
        },
        {
          domain_suffix: PUBLIC_DIRECT_BYPASS_DOMAINS,
          server: "dns-direct"
        },
        {
          query_type: ["A"],
          action: "route",
          server: "dns-fakeip",
          rewrite_ttl: 1
        }
      ],
      final: "dns-remote",
      strategy: "prefer_ipv4"
    },
    inbounds: [
      tunInbound,
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 2080
      }
    ],
    outbounds: outbounds,
    route: {
      default_domain_resolver: { server: "dns-direct", strategy: "ipv4_only" },
      rules: [
        { action: "sniff", timeout: "1s" },
        { protocol: "dns", action: "hijack-dns" },
        { protocol: "bittorrent", action: "reject" },
        ...(enableProcessRules && BT_P2P_REJECT_PROCESSES.length > 0 ? [{ process_name: BT_P2P_REJECT_PROCESSES, action: "reject" }] : []),
        { domain: PORTAL_DIRECT_HOSTS, outbound: "direct-portal" },
        ...(IPV6_DIRECT_HOSTS.length > 0 ? [{ domain: IPV6_DIRECT_HOSTS, outbound: "direct-v6" }] : []),
        { ip_is_private: true, outbound: "direct" },
        { ip_cidr: ["100.64.0.0/10", "223.5.5.5/32", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8", ...nodeDirectIpv4Cidrs, ...EXTRA_IPV6_DIRECT_CIDRS], outbound: "direct" },
        { domain_suffix: DIRECT_BYPASS_DNS_DOMAINS, outbound: "direct" },
        { port: 443, network: "udp", action: "reject" },
        { ip_cidr: ["::/0"], action: "reject" }
      ],
      final: "🚀 节点选择",
      auto_detect_interface: true
    }
  };

  return JSON.stringify(cfg, null, 2);
}


export {
  normalizeSingboxDuration,
  parseClientUpdateVersion,
  isSemverOlder,
  buildClientUpdateTip,
  buildSingboxNodeOutbound,
  buildSingboxGroupedOutbounds,
  buildTunInbound,
  generateSingboxJson,
  generateSingboxGlobalJson
};
