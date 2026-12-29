import {
  FALLBACK_WHITELIST_MAP,
  FALLBACK_ADMIN_KEY,
  FALLBACK_REPORT_SECRET,
  FALLBACK_NODES,
  FALLBACK_ACCOUNTS_MAP,
  FALLBACK_VMS_META,
  FALLBACK_RELAY_POOLS_META,
  SECRET_MANIFEST
} from "./build_env.js";

function safeParseJson(raw, fallback) {
  if (!raw || typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw);
  } catch (e) {
    return fallback;
  }
}

function readSecretText(env, baseKey) {
  const manifestKeys = SECRET_MANIFEST && Array.isArray(SECRET_MANIFEST[baseKey])
    ? SECRET_MANIFEST[baseKey]
    : null;
  if (manifestKeys && manifestKeys.length > 0) {
    const parts = [];
    for (const k of manifestKeys) {
      const v = env?.[k];
      if (typeof v !== "string" || v.length === 0) return "";
      parts.push(v);
    }
    return parts.join("");
  }
  const direct = env?.[baseKey];
  if (typeof direct === "string" && direct.length > 0) return direct;
  const parts = [];
  for (let i = 0; i < 12; i++) {
    const part = env?.[`${baseKey}_${i}`];
    if (typeof part !== "string" || part.length === 0) break;
    parts.push(part);
  }
  return parts.length > 0 ? parts.join("") : "";
}

const _SECRET_JSON_CACHE = new Map();
function deepFreeze(obj) {
  if (!obj || typeof obj !== "object" || Object.isFrozen(obj)) return obj;
  Object.freeze(obj);
  for (const v of Object.values(obj)) {
    if (v && typeof v === "object") deepFreeze(v);
  }
  return obj;
}
function readCachedSecretJson(env, baseKey, fallback) {
  const raw = readSecretText(env, baseKey);
  if (!raw) return fallback;
  const cached = _SECRET_JSON_CACHE.get(baseKey);
  if (cached && cached.raw === raw) {
    return cached.val;
  }
  const parsed = deepFreeze(safeParseJson(raw, fallback));
  _SECRET_JSON_CACHE.set(baseKey, { raw, val: parsed });
  return parsed;
}

function getRuntimeConfig(env) {
  const whitelistMap = readCachedSecretJson(env, "WHITELIST_JSON", FALLBACK_WHITELIST_MAP) || {};
  const adminKey = (typeof env?.ADMIN_KEY === "string" && env.ADMIN_KEY.length > 0)
    ? env.ADMIN_KEY
    : FALLBACK_ADMIN_KEY;
  const reportSecret = (typeof env?.REPORT_SECRET === "string" && env.REPORT_SECRET.length > 0)
    ? env.REPORT_SECRET
    : FALLBACK_REPORT_SECRET;
  const tokenHashPepper = (typeof env?.TOKEN_HASH_PEPPER === "string" && env.TOKEN_HASH_PEPPER.length > 0)
    ? env.TOKEN_HASH_PEPPER
    : adminKey;
  const nodes = readCachedSecretJson(env, "NODES_JSON", FALLBACK_NODES);
  const accountsMap = readCachedSecretJson(env, "ACCOUNTS_JSON", FALLBACK_ACCOUNTS_MAP) || {};
  const vmsMeta = readCachedSecretJson(env, "VMS_META_JSON", FALLBACK_VMS_META) || {};
  const relayPoolsMeta = readCachedSecretJson(env, "RELAY_POOLS_META_JSON", FALLBACK_RELAY_POOLS_META) || {};
  return {
    whitelistMap,
    adminKey,
    tokenHashPepper,
    reportSecret,
    nodes: Array.isArray(nodes) ? nodes : [],
    accountsMap,
    vmsMeta,
    relayPoolsMeta
  };
}

function resolveNodesForToken(nodes = [], token = "", accountsMap = {}, isAdminUser = false) {
  const visibleNodes = (Array.isArray(nodes) ? nodes : []).filter(n => !n?.disabled && (!n?.admin_only || isAdminUser));
  const acc = (token && accountsMap && Object.prototype.hasOwnProperty.call(accountsMap, token))
    ? accountsMap[token]
    : null;
  // Fail-Closed：普通用户缺失独立账号表时严禁回退下发内置 u_admin 凭据
  if (!acc) return isAdminUser ? visibleNodes : [];
  const hy2Map = acc.hy2_pwds || {};
  const vlessMap = acc.vless_uuids || {};
  const resolved = [];
  for (const n of visibleNodes) {
    const explicitCredKey = typeof n?.cred_key === "string" && n.cred_key.length > 0 ? n.cred_key : "";
    const credKey = explicitCredKey || n?.vm_id;
    const isSharedCred = n?.shared_cred === true;
    if (!credKey) {
      if (isSharedCred || isAdminUser) resolved.push(n);
      continue;
    }
    if (n.type === "hysteria2" || n.type === "anytls") {
      // Fail-Closed: when node explicitly specifies cred_key (e.g. relay pool exit), NEVER fall back to entry vm_id direct password
      const hasExplicit = Boolean(explicitCredKey) && Object.prototype.hasOwnProperty.call(hy2Map, explicitCredKey);
      const hasKey = Object.prototype.hasOwnProperty.call(hy2Map, credKey);
      const userPwd = explicitCredKey ? (hasExplicit ? hy2Map[explicitCredKey] : "") : (hasKey ? hy2Map[credKey] : "");
      if (isSharedCred) {
        resolved.push(n);
      } else if (userPwd) {
        resolved.push({ ...n, password: userPwd });
      } else if (isAdminUser && n.password) {
        resolved.push(n);
      }
      continue;
    }
    if (n.type === "vless") {
      const hasExplicit = Boolean(explicitCredKey) && Object.prototype.hasOwnProperty.call(vlessMap, explicitCredKey);
      const hasKey = Object.prototype.hasOwnProperty.call(vlessMap, credKey);
      const userUuid = explicitCredKey ? (hasExplicit ? vlessMap[explicitCredKey] : "") : (hasKey ? vlessMap[credKey] : "");
      if (isSharedCred) {
        resolved.push(n);
      } else if (userUuid) {
        resolved.push({ ...n, uuid: userUuid });
      } else if (isAdminUser && n.uuid) {
        resolved.push(n);
      }
      continue;
    }
    if (isAdminUser) resolved.push(n);
  }
  // 不动点 + 环检测：剔除引用已被过滤/隐藏父节点或形成环路的悬空 detour 链式节点，避免客户端加载报错
  const byTitle = new Map();
  for (const n of resolved) {
    if (n?.title && !byTitle.has(n.title)) byTitle.set(n.title, n);
  }
  const validMemo = new Map();
  const checkValid = (title, visiting) => {
    if (validMemo.has(title)) return validMemo.get(title);
    const node = byTitle.get(title);
    if (!node) return false;
    if (!node.detour) {
      validMemo.set(title, true);
      return true;
    }
    if (visiting.has(title)) return false;
    visiting.add(title);
    const ok = checkValid(node.detour, visiting);
    visiting.delete(title);
    validMemo.set(title, ok);
    return ok;
  };
  return resolved.filter(n => !n.detour || checkValid(n.title, new Set()));
}

export {
  safeParseJson,
  readSecretText,
  deepFreeze,
  readCachedSecretJson,
  getRuntimeConfig,
  resolveNodesForToken
};
