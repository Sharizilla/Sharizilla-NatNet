import { resolveNodePort } from "./grouping.js";

function formatSingleNodeLink(n) {
  if (!n || n.detour) {
    return null; // 标准单节点 URI 协议不支持跨协议链式 detour，避免在 v2rayN/小火箭中生成裸连死节点
  }
  const rawHost = String(n.server || "").trim();
  const port = resolveNodePort(n);
  if (!rawHost || !port) {
    return null;
  }
  const hostPart = (rawHost.includes(":") && !rawHost.startsWith("[")) ? `[${rawHost}]` : rawHost;
  const titlePart = encodeURIComponent(String(n.title || ""));
  if (n.type === "hysteria2") {
    const encMport = n.ports ? encodeURIComponent(String(n.ports)).replace(/%2C/gi, ",") : "";
    const mportParam = encMport ? `mport=${encMport}&` : "";
    const pinParam = n.cert_sha256 ? `insecure=0&pinSHA256=${encodeURIComponent(String(n.cert_sha256))}` : "insecure=1";
    const bwParam = (Number(n.up_mbps) > 0 && Number(n.down_mbps) > 0)
      ? `&upmbps=${Number(n.up_mbps)}&downmbps=${Number(n.down_mbps)}`
      : "";
    const encPwd = encodeURIComponent(String(n.password || ""));
    const encSni = encodeURIComponent(String(n.sni || "bing.com"));
    return `hysteria2://${encPwd}@${hostPart}:${port}?${mportParam}${pinParam}&sni=${encSni}${bwParam}#${titlePart}`;
  }
  if (n.type === "anytls") {
    const pinParam = n.cert_sha256 ? `insecure=0&pinSHA256=${encodeURIComponent(String(n.cert_sha256))}` : "insecure=1";
    const encPwd = encodeURIComponent(String(n.password || ""));
    const encSni = encodeURIComponent(String(n.sni || "bing.com"));
    return `anytls://${encPwd}@${hostPart}:${port}?sni=${encSni}&fp=chrome&${pinParam}#${titlePart}`;
  }
  if (n.type !== "vless") {
    return null;
  }
  const encUuid = encodeURIComponent(String(n.uuid || ""));
  const encSni = encodeURIComponent(String(n.sni || ""));
  const encPbk = encodeURIComponent(String(n.pbk || ""));
  const encSid = encodeURIComponent(String(n.sid ?? ""));
  const encNet = encodeURIComponent(String(n.network || "tcp"));
  let link = `vless://${encUuid}@${hostPart}:${port}?encryption=none&security=reality&sni=${encSni}&fp=chrome&pbk=${encPbk}&sid=${encSid}&type=${encNet}&uot=1`;
  if (n.flow) link += `&flow=${encodeURIComponent(String(n.flow))}`;
  link += `#${titlePart}`;
  return link;
}


function getDirectUriLinks(nodes) {
  const links = [];
  for (const n of nodes) {
    const uri = formatSingleNodeLink(n);
    if (uri) links.push(uri);
  }
  return links;
}


export {
  formatSingleNodeLink,
  getDirectUriLinks
};
