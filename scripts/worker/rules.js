import {
  ROOT_DOMAIN,
  CUSTOM_HOSTNAME,
  PORTAL_DIRECT_IPS,
  IPV6_DIRECT_HOSTS,
  EXTRA_IPV6_DIRECT_CIDRS
} from "./build_env.js";

import { CLIENT_DOWNLOAD_PATHS } from "./api/downloads.js";

const ALLOWED_PATHS = new Set(["/", "/index.html", "/sub.txt", "/shadowrocket.yaml", "/sing-box.json", "/sing-box-global.json", "/clash.yaml", "/admin", "/admin/reset", "/admin/content", "/admin/feedback", "/admin/logout", "/admin/token-link", "/api/feedback", "/api/prefs", "/ping", "/api/metrics", "/assets/flora.js", "/assets/flora.css", ...CLIENT_DOWNLOAD_PATHS]);

const PORTAL_DIRECT_HOSTS = [CUSTOM_HOSTNAME];
const CN_CARRIER_IPV6_CIDRS = [
  "2408:8000::/20",
  "2409:8000::/20",
  "240e::/18",
  "240c::/18",
  "240a:4000::/20",
  "2001:da8::/32"
];

function buildPortalPredefinedHosts() {
  const map = {};
  for (const h of PORTAL_DIRECT_HOSTS) {
    map[h] = PORTAL_DIRECT_IPS;
  }
  return map;
}

const PUBLIC_DIRECT_BYPASS_DOMAINS = [
  ROOT_DOMAIN,
  "msftconnecttest.com",
  "msftncsi.com",
  "ntp.org.cn",
  "pool.ntp.org",
  "time.windows.com",
  "time.apple.com",
  "time.cloudflare.com"
];

const LOCAL_BYPASS_DOMAINS = [
  "local",
  "lan",
  "arpa"
];

const DIRECT_BYPASS_DNS_DOMAINS = [
  ...PUBLIC_DIRECT_BYPASS_DOMAINS,
  ...LOCAL_BYPASS_DOMAINS
];

const CN_CLOUD_DRIVE_DIRECT_DOMAINS = [
  "alipan.com",
  "aliyundrive.com",
  "aliyundrive.net",
  "aliyuncs.com",
  "115.com",
  "115cdn.com",
  "115cdn.net",
  "quark.cn",
  "myquark.cn",
  "pan.baidu.com",
  "baidupcs.com"
];

// OneDrive 同步 / 存储 / SharePoint / CloudDrive2 (Graph API) 核心直连域名
// 刻意保留 onedrive.live.com (含 skyapi.onedrive.live.com) 走代理，规避 223.5.5.5 DNS 污染与网页端 SNI 阻断；
// 网页触发的实际文件上传/下载流会落入 my.microsoftpersonalcontent.com / *.files.1drv.com / *.sharepoint.com 直连。
const ONEDRIVE_DIRECT_DOMAINS = [
  "onedrive.com",
  "onedrive.co",
  "onedrive.co.uk",
  "onedrive.eu",
  "onedrive.net",
  "onedrive.org",
  "1drv.com",
  "1drv.ms",
  "microsoftpersonalcontent.com",
  "sharepoint.com",
  "sharepointonline.com",
  "storage.live.com",
  "livefilestore.com",
  "storage.msn.com",
  "oneclient.sfx.ms",
  "spoprod-a.akamaihd.net",
  "photos.live.com",
  "skydrive.wns.windows.com",
  "d.docs.live.net",
  "svc.ms",
  "graph.microsoft.com"
];

// QQ (NTQQ/TIM/移动端) 与 微信 (Weixin/WeChat/小程序/微信支付) 核心直连域名
// 前置直连防冷启动落入 FakeIP、防 Clash FakeIP 破坏音视频/MMTLS/登录，并覆盖 geosite-cn 未收录的 wechatpay.com/wechatos.net 等域（不含独立广告域）。
const QQ_WECHAT_DIRECT_DOMAINS = [
  "qq.com",
  "qq.com.cn",
  "qq.cn.com",
  "qqmail.com",
  "foxmail.com",
  "qzone.com",
  "imqq.com",
  "qpic.cn",
  "qlogo.cn",
  "gtimg.cn",
  "gtimg.com",
  "gtimg.com.cn",
  "idqqimg.com",
  "weiyun.com",
  "url.cn",
  "wechat.com",
  "weixin.com",
  "weixinbridge.com",
  "servicewechat.com",
  "wechatpay.com",
  "wechatpay.cn",
  "wechatapp.com",
  "wechatos.net",
  "wechatlegal.net",
  "weixinsxy.com",
  "tenpay.com",
  "tenpayglobal.com",
  "wxcloudrun.com",
  "wxgateway.com",
  "wxlivecdn.com",
  "qlivecdn.com",
  "mmbizurl.cn",
  "wxaurl.cn",
  "wxmpurl.cn",
  "iot-tencent.com",
  "apd-pcdnwxlogin.teg.tencent-cloud.net"
];

// QQ / 微信核心直连 IP 段（经 APNIC 核验为腾讯主干及微信海外长连接节点，防裸 IP / HTTPDNS 漏入代理）
const QQ_WECHAT_DIRECT_IP_CIDRS = [
  "101.32.104.4/32",
  "101.32.104.41/32",
  "101.32.104.56/32",
  "101.32.118.25/32",
  "101.32.133.16/32",
  "101.32.133.53/32",
  "101.32.133.209/32",
  "103.7.28.0/22",
  "103.238.16.0/23",
  "109.244.0.0/16",
  "129.226.3.47/32",
  "129.226.107.244/32",
  "203.205.128.0/17"
];

// 桌面端 QQ / 微信进程直连列表（用于 /clash.yaml，以及桌面端 SFW/SFM 拉取 /sing-box.json 时的进程直连；移动端 SFI/SFA 与 ?mode=server 自动豁免不注入）
const QQ_WECHAT_DIRECT_PROCESSES = [
  "QQ.exe",
  "QQEX.exe",
  "TIM.exe",
  "Weixin.exe",
  "WeixinExt.exe",
  "WeChat.exe",
  "WeChatAppEx.exe",
  "QQ",
  "WeChat",
  "Weixin"
];

// 桌面/服务器端 BT / P2P 进程本地拦截列表（防 MSE/PE 加密 BT 穿透代理节点引发 DMCA 风险；用于 /clash.yaml 及桌面/服务器 /sing-box*.json，移动端 SFI/SFA 自动豁免不注入 process_name）
const BT_P2P_REJECT_PROCESSES = [
  "aria2c.exe",
  "aria2c",
  "aria2.exe",
  "aria2",
  "qbittorrent.exe",
  "qbittorrent",
  "qbittorrent-nox",
  "BitComet.exe",
  "BitComet_x64.exe",
  "uTorrent.exe",
  "utorrent",
  "BitTorrent.exe",
  "Transmission",
  "transmission-qt.exe",
  "transmission-qt",
  "transmission-gtk",
  "transmission-cli",
  "transmission-daemon",
  "rtorrent",
  "ktorrent",
  "Thunder.exe",
  "Thunder",
  "ThunderService.exe",
  "xunlei.exe",
  "DownloadSDKServer.exe",
  "BitSpirit.exe",
  "Motrix.exe",
  "motrix",
  "fdm.exe",
  "tixati.exe",
  "deluge.exe",
  "deluge",
  "deluged",
  "webtorrent"
];

// 提取活跃代理节点的公网单播 IPv4 字面量 (x.x.x.x/32) 供客户端 TUN/路由前置直连豁免，防止本机开启 TUN 时 SSH 运维或本地回连被劫持进代理隧道自锁
function extractNodeDirectIpv4Cidrs(nodes = []) {
  if (!Array.isArray(nodes) || nodes.length === 0) return [];
  const seen = new Set();
  const cidrs = [];
  for (const n of nodes) {
    const raw = String((n && n.server) || "").trim();
    const m = raw.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) continue;
    const o = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (o.some(v => !Number.isInteger(v) || v < 0 || v > 255)) continue;
    const [a, b] = o;
    // 排除保留/私网/回环/链路本地/CGNAT/组播段（已由 ip_is_private / 100.64.0.0/10 / 224.0.0.0/4 覆盖）
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    ) {
      continue;
    }
    const cidr = `${o[0]}.${o[1]}.${o[2]}.${o[3]}/32`;
    if (!seen.has(cidr)) {
      seen.add(cidr);
      cidrs.push(cidr);
    }
  }
  return cidrs;
}

const GOOGLE_FORCE_PROXY_DOMAINS = [
  "google.com",
  "google.cn",
  "googleapis.com",
  "googleapis.cn",
  "gstatic.com",
  "gstatic.cn",
  "googleusercontent.com",
  "googlevideo.com",
  "youtube.com",
  "ytimg.com",
  "ggpht.com",
  "gvt1.com",
  "gvt2.com",
  "gvt3.com",
  "pki.goog",
  "withgoogle.com",
  "deepmind.com",
  "ai.google.dev",
  "g.co",
  "goo.gl",
  "android.com",
  "chromium.org",
  "1e100.net",
  "recaptcha.net"
];

export {
  ROOT_DOMAIN,
  CUSTOM_HOSTNAME,
  ALLOWED_PATHS,
  PORTAL_DIRECT_HOSTS,
  PORTAL_DIRECT_IPS,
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
};
