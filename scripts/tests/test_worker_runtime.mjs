import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { makeMockKv, makeMockD1, hmacHex, makeCtx } from "./mock_cf_env.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const workerSrcDir = path.resolve(__dirname, "..", "worker");

// Load worker in a temp copy with EXTRA_IPV6_DIRECT_CIDRS configured so custom CIDR injection is also tested
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "narwhal-worker-test-"));
fs.cpSync(workerSrcDir, tmpDir, { recursive: true });
const envJsPath = path.join(tmpDir, "build_env.js");
const envTpl = fs.readFileSync(path.join(tmpDir, "build_env.template.js"), "utf-8");
const renderedEnv = envTpl
  .replace("__WHITELIST_JSON__", "{}")
  .replace("__ADMIN_KEY_JSON__", '""')
  .replace("__REPORT_SECRET_JSON__", '""')
  .replace("__NODES_JSON__", "[]")
  .replace("__ACCOUNTS_JSON__", "{}")
  .replace("__VMS_META_JSON__", "{}")
  .replace("__RELAY_POOLS_META_JSON__", "{}")
  .replace("__SECRET_MANIFEST_JSON__", "{}")
  .replace("__ROOT_DOMAIN_JSON__", '"example.com"')
  .replace("__CUSTOM_HOSTNAME_JSON__", '"sub.example.com"')
  .replace("__PORTAL_DIRECT_IPS_JSON__", '["162.159.137.42","172.66.43.10","172.64.155.1"]')
  .replace("__IPV6_DIRECT_HOSTS_JSON__", '["gpu-wan.example.com"]')
  .replace("__IPV6_DIRECT_CIDRS_JSON__", '["240e:1234::/32"]')
  .replace("__STORAGE_MODE_JSON__", '"kv_only"');
fs.writeFileSync(envJsPath, renderedEnv, "utf-8");
const worker = (await import(pathToFileURL(path.join(tmpDir, "index.js")).href)).default;
const { isProxyClientUa, isDesktopSingboxRequest, getCurrentMonthKey, getRollingMinMonthKey, getMonthDateBounds, getBillingCycleStartDateKey } = await import(pathToFileURL(path.join(tmpDir, "time_utils.js")).href);
const {
  d1RecordAccess,
  d1RecordTrafficBatch,
  d1ListNodeTrafficRecords,
  d1LoadTokenAuditMaps,
  d1SavePortalDoc,
  d1MergeExternalNicSnapshotFromReport,
  d1ResetTraffic,
  tokenHashForD1,
  NIC_DELTA_REF_DOC_KEY,
  updateNicDeltaRefEntry,
  computeRecentLossRatio
} = await import(pathToFileURL(path.join(tmpDir, "storage", "d1_adapter.js")).href);
const { clearCachedAdminRevokedBeforeMs } = await import(pathToFileURL(path.join(tmpDir, "storage", "index.js")).href);
const {
  normalizeSingboxDuration,
  parseClientUpdateVersion,
  isSemverOlder,
  buildClientUpdateTip
} = await import(pathToFileURL(path.join(tmpDir, "subs", "singbox.js")).href);
const { kvRecordAccess } = await import(pathToFileURL(path.join(tmpDir, "storage", "kv_adapter.js")).href);
const { extractNodeDirectIpv4Cidrs } = await import(pathToFileURL(path.join(tmpDir, "rules.js")).href);
const {
  clearSingboxVersionCache,
  resolveSingboxClientVersion,
  handleClientDownload
} = await import(pathToFileURL(path.join(tmpDir, "api", "downloads.js")).href);

async function main() {
  const kv = makeMockKv();
  const REPORT_SECRET = "test-report-secret-12345";
  const ADMIN_KEY = "test-admin-key-99999";
  const ADMIN_TOKEN = "tk_admin_aaa";
  const USER_TOKEN = "tk_user_bbb";

  const whitelist = { [ADMIN_TOKEN]: "Admin", [USER_TOKEN]: "Alice" };
  const accounts = {
    [ADMIN_TOKEN]: {
      uid: "u_admin",
      hy2_pwds: { "11111111": "adm_jp_pwd", "33333333": "adm_fr_pwd" },
      vless_uuids: { "33333333": "11111111-1111-4111-8111-111111111111" }
    },
    [USER_TOKEN]: {
      uid: "u1",
      hy2_pwds: { "11111111": "u1_jp_pwd" },
      vless_uuids: { "33333333": "22222222-2222-4222-8222-222222222222" }
    }
  };
  const nodes = [
    {
      id: "jp",
      title: "🇯🇵 优选-日本",
      type: "hysteria2",
      server: "198.51.100.10",
      port: 32194,
      ports: "32194,36281",
      singbox_ports: ["32194:32194", "36281:36281"],
      hop_interval: 45,
      password: "fallback_admin_pwd",
      sni: "bing.com",
      cert_sha256: "abcdef0123",
      spki_sha256: "spki123",
      vm_id: "11111111"
    },
    {
      id: "fr_vless",
      title: "🇫🇷 法国-直连",
      type: "vless",
      server: "203.0.113.10",
      port: 23618,
      uuid: "fallback_uuid",
      sni: "itunes.apple.com",
      pbk: "pub_key_1",
      sid: undefined,
      vm_id: "33333333"
    },
    {
      id: "hop2",
      title: "🇫🇷 法国-日转",
      type: "vless",
      server: "203.0.113.10",
      port: 23618,
      uuid: "fallback_uuid",
      sni: "itunes.apple.com",
      pbk: "pub_key_1",
      sid: "abcd",
      detour: "🇯🇵 优选-日本",
      group: "🔄 中转落地",
      vm_id: "33333333"
    },
    {
      id: "hop3",
      title: "🇺🇸 美西-三跳",
      type: "vless",
      server: "93.184.216.81",
      port: 45953,
      uuid: "shared_uuid",
      sni: "itunes.apple.com",
      pbk: "pub_key_2",
      sid: "",
      detour: "🇫🇷 法国-日转",
      shared_cred: true,
      group: "🔄 中转落地",
      vm_id: "55555555"
    },
    {
      id: "pool_exit_1",
      title: "🇭🇰 香港-落地",
      type: "hysteria2",
      server: "198.51.100.10",
      port: 32194,
      password: "adm_pool_only",
      sni: "bing.com",
      pool: "pool_hk",
      group: "🌐 落地A",
      admin_only: true,
      vm_id: "11111111"
    },
    {
      id: "pool_exit_2",
      title: "🇸🇬 新加坡-落地",
      type: "hysteria2",
      server: "198.51.100.10",
      port: 32194,
      password: "adm_pool_only",
      sni: "bing.com",
      pool: "pool_hk",
      group: "🌐 落地B",
      admin_only: true,
      vm_id: "11111111"
    }
  ];
  const vmsMeta = {
    "11111111": { label: "🇯🇵 日本", full_id: "11111111-full", region: "JP" },
    "33333333": { label: "🇫🇷 法国", full_id: "33333333-full", region: "FR" }
  };
  const relayPoolsMeta = {
    pool_hk: {
      label: "落地池",
      group: "🌐 落地A",
      entry_short_id: "11111111",
      quota_gb: 100,
      reset_day: 1,
      offset_bytes: 5 * 1024 ** 3,
      offset_month: "2025-01",
      exits: { hk: { title: "香港", region: "HK" } }
    }
  };
  const env = {
    PORTAL_KV: kv,
    ADMIN_KEY,
    REPORT_SECRET,
    WHITELIST_JSON: JSON.stringify(whitelist),
    NODES_JSON: JSON.stringify(nodes),
    ACCOUNTS_JSON: JSON.stringify(accounts),
    VMS_META_JSON: JSON.stringify(vmsMeta),
    RELAY_POOLS_META_JSON: JSON.stringify(relayPoolsMeta)
  };
  const ctx = makeCtx();

  // 1. /sing-box.json desktop/mobile: FakeIPv6 + normalized hop_interval + EXTRA_IPV6_DIRECT_CIDRS + no process_name
  {
    const res = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`), env, ctx);
    assert.equal(res.status, 200);
    const cfg = await res.json();
    assert.equal(cfg.dns.servers.find(s => s.tag === "dns-fakeip").inet6_range, "fc00::/18");
    assert.equal(cfg.dns.rules[0].server, "dns-fakeip");
    assert.equal(cfg.dns.rules[0].action, "route");
    const jpOb = cfg.outbounds.find(o => o.tag === "🇯🇵 优选-日本");
    assert.equal(jpOb.hop_interval, "45s");
    assert.equal(jpOb.password, "u1_jp_pwd");
    const frVlessOb = cfg.outbounds.find(o => o.tag === "🇫🇷 法国-直连");
    const hop2Ob = cfg.outbounds.find(o => o.tag === "🇫🇷 法国-日转");
    assert.equal(frVlessOb.network, undefined, "VLESS outbound must omit network:'tcp' so xudp UDP + TCP both work");
    assert.equal(hop2Ob.network, undefined, "Detour VLESS outbound must omit network:'tcp'");
    assert.equal(hop2Ob.tcp_keep_alive_interval, undefined, "Detour outbound must omit tcp_keep_alive_interval");
    assert.ok(cfg.route.rules.some(r => Array.isArray(r.ip_cidr) && r.ip_cidr.includes("240e:1234::/32")));
    assert.ok(cfg.route.rules.some(r => r.protocol === "bittorrent" && r.action === "reject"), "Must reject BitTorrent protocol on client");
    assert.ok(!JSON.stringify(cfg).includes('"process_name"'), "Must NOT inject process_name (iOS SFI)");
    assert.ok(!cfg.outbounds.some(o => o.tag === "🇭🇰 香港-落地"));
  }

  // 2. /sing-box.json?mode=server: IPv4-only FakeIP + dns-direct for IPV6_DIRECT_HOSTS
  {
    const res = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}&mode=server`), env, ctx);
    assert.equal(res.status, 200);
    const cfg = await res.json();
    assert.equal(cfg.dns.servers.find(s => s.tag === "dns-fakeip").inet6_range, undefined);
    assert.equal(cfg.dns.rules[0].server, "dns-direct");
    assert.deepEqual(cfg.inbounds[0].address, ["172.19.0.1/30"]);
  }

  // 3. /sing-box-global.json: non-admin 404; admin zero CN_CARRIER_IPV6_CIDRS + FakeIPv6
  {
    assert.equal((await worker.fetch(new Request(`https://sub.example.com/sing-box-global.json?token=${USER_TOKEN}`), env, ctx)).status, 404);
    const res = await worker.fetch(new Request(`https://sub.example.com/sing-box-global.json?token=${ADMIN_TOKEN}`), env, ctx);
    assert.equal(res.status, 200);
    const cfg = await res.json();
    const rawStr = JSON.stringify(cfg);
    assert.ok(!rawStr.includes("2408:8000::/20"), "Global mode MUST NOT leak CN IPv6");
    assert.ok(rawStr.includes("240e:1234::/32"));
    assert.ok(cfg.route.rules.some(r => r.protocol === "bittorrent" && r.action === "reject"), "Global mode must reject BitTorrent protocol on client");
    assert.ok(!rawStr.includes('"process_name"'), "Global mode must NOT inject process_name (iOS SFI)");
    assert.equal(cfg.dns.servers.find(s => s.tag === "dns-fakeip").inet6_range, "fc00::/18");
  }

  // 4. /clash.yaml: sniffer + deduplicated infoTag + offset_month scoping
  {
    const res = await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${ADMIN_TOKEN}`), env, ctx);
    assert.equal(res.status, 200);
    const yml = await res.text();
    assert.ok(yml.includes("\nsniffer:\n  enable: true\n"));
    assert.ok(yml.includes("direct-nameserver-follow-policy: true"), "Mihomo DIRECT must follow nameserver-policy for IPv6 hosts");
    assert.ok(yml.includes('"+.lan"'), "Clash fake-ip-filter must include +.lan");
    assert.ok(yml.includes("IP-CIDR6,240e:1234::/32,DIRECT,no-resolve"));
    assert.ok(yml.includes("PROCESS-NAME,aria2c.exe,REJECT"), "Clash must reject aria2c.exe BT/P2P process");
    assert.ok(yml.includes("PROCESS-NAME,aria2.exe,REJECT"), "Clash must reject aria2.exe BT/P2P process");
    assert.ok(yml.includes("PROCESS-NAME,aria2,REJECT"), "Clash must reject aria2 BT/P2P process");
    assert.ok(yml.includes("PROCESS-NAME,qbittorrent.exe,REJECT"), "Clash must reject qbittorrent.exe BT/P2P process");
    assert.equal((yml.match(/type: socks5\n    server: 127\.0\.0\.1\n    port: 1/g) || []).length, 1);
    assert.ok(yml.includes("100.0/100G"));
  }

  // 5. /sub.txt: no sid=undefined, mport comma preserved, skips detour
  {
    const res = await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}`), env, ctx);
    assert.equal(res.status, 200);
    const decoded = Buffer.from(await res.text(), "base64").toString("utf-8");
    assert.ok(!decoded.includes("sid=undefined"));
    assert.ok(decoded.includes("mport=32194,36281&"));
    assert.ok(!decoded.includes("法国-日转"));
  }

  // 6. Frontpage HTML: pool visibility, GF_LOG[1]=0 fix, 3-hop chain link
  {
    const res = await worker.fetch(new Request("https://sub.example.com/", { headers: { Cookie: `sub_token=${USER_TOKEN}` } }), env, ctx);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!html.includes("共享流量池"));
    assert.ok(html.includes("GF_EXP[255] = 1;"));
    assert.ok(html.includes('"from":"fr_vless","to":"hop3"'));
  }

  // 7. HEAD / and HEAD /admin: stealth 404 for unauth (0 reads), cold revocation check (1 read) then 10s cache hit (0 reads)
  {
    await ctx.flush();
    kv.resetStats();
    assert.equal((await worker.fetch(new Request("https://sub.example.com/admin", { method: "HEAD" }), env, ctx)).status, 404);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/admin", { method: "POST" }), env, ctx)).status, 404, "Unauthenticated POST /admin must return stealth 404 (never leak 405)");
    assert.equal(kv.stats.getCount, 0);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/", { method: "HEAD", headers: { Cookie: `sub_token=${USER_TOKEN}` } }), env, ctx)).status, 200);
    assert.equal(kv.stats.getCount, 0);
    const expMs = Date.now() + 3600_000;
    const sig = hmacHex(ADMIN_KEY, `portal-admin-session-v3:${expMs}`);
    const headCold = await worker.fetch(new Request("https://sub.example.com/admin", { method: "HEAD", headers: { Cookie: `admin_session=${expMs}.${sig}` } }), env, ctx);
    assert.equal(headCold.status, 200);
    assert.equal(kv.stats.getCount, 1, "Cold HEAD /admin must check admin:session_meta once to prevent cross-isolate revocation bypass");
    kv.resetStats();
    const headWarm = await worker.fetch(new Request("https://sub.example.com/admin", { method: "HEAD", headers: { Cookie: `admin_session=${expMs}.${sig}` } }), env, ctx);
    assert.equal(headWarm.status, 200);
    assert.equal(kv.stats.getCount, 0, "Warm HEAD /admin within 10s TTL must hit WeakMap cache with 0 reads");
    const postAuth = await worker.fetch(new Request("https://sub.example.com/admin", { method: "POST", headers: { Cookie: `admin_session=${expMs}.${sig}` } }), env, ctx);
    assert.equal(postAuth.status, 405, "Authenticated non-GET/HEAD on /admin returns 405");
  }

  // 8. POST /api/metrics: mandatory report_id, 384 window, heartbeat isolation, per-node nic:node:<id>, NTP vs real reboot
  {
    const postMetrics = async (nodeId, bodyObj) => {
      const ts = String(Math.floor(Date.now() / 1000));
      const raw = JSON.stringify(bodyObj);
      const sig = hmacHex(REPORT_SECRET, `${nodeId}.${ts}.${raw}`);
      return worker.fetch(new Request("https://sub.example.com/api/metrics", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Node-Id": nodeId, "X-Timestamp": ts, "X-Signature": sig },
        body: raw
      }), env, ctx);
    };

    assert.equal((await postMetrics("33333333", { node_id: "33333333", users: { u1: { up: 100, down: 200 } } })).status, 400);
    assert.equal((await postMetrics("33333333", { node_id: "33333333", heartbeat: true, users: {} })).status, 400, "Heartbeat without report_id must be rejected with 400");

    const nowSec = Math.floor(Date.now() / 1000);
    assert.equal((await postMetrics("33333333", {
      node_id: "33333333",
      report_id: "rid_first_0001",
      collected_at: nowSec,
      users: { u1: { up: 50 * 1024 * 1024, down: 50 * 1024 * 1024 } },
      nic: { rx: 120 * 1024 * 1024, tx: 120 * 1024 * 1024, boot_ts: nowSec - 3600, bad_wal: 0 }
    })).status, 200);
    assert.ok(kv.store.has("nic:node:33333333"));
    assert.ok(!kv.store.has("node:nic_snapshot"));

    for (let i = 2; i <= 41; i++) {
      assert.equal((await postMetrics("33333333", { node_id: "33333333", report_id: `rid_batch_${String(i).padStart(4, "0")}`, collected_at: nowSec, users: { u1: { up: 1000, down: 1000 } } })).status, 200);
    }
    for (let h = 1; h <= 10; h++) {
      assert.equal((await postMetrics("33333333", { node_id: "33333333", report_id: `rid_hb_${String(h).padStart(4, "0")}`, heartbeat: true, users: {} })).status, 200);
    }
    assert.equal((await (await postMetrics("33333333", { node_id: "33333333", report_id: "rid_hb_0010", heartbeat: true, users: {} })).json()).duplicate, true);
    assert.equal((await (await postMetrics("33333333", { node_id: "33333333", report_id: "rid_first_0001", collected_at: nowSec, users: { u1: { up: 50 * 1024 * 1024, down: 50 * 1024 * 1024 } } })).json()).duplicate, true);

    assert.equal((await postMetrics("33333333", {
      node_id: "33333333",
      report_id: "rid_ntp_check_1",
      collected_at: nowSec,
      users: { u1: { up: 1000, down: 1000 } },
      nic: { rx: 125 * 1024 * 1024, tx: 125 * 1024 * 1024, boot_ts: nowSec - 3630, bad_wal: 1 }
    })).status, 200);
    const nicAfterNtp = JSON.parse(kv.store.get("nic:node:33333333"));
    assert.equal(nicAfterNtp.baseline.carry_in, 0);
    assert.equal(nicAfterNtp.snapshot.net_in_bytes, 125 * 1024 * 1024);

    assert.equal((await postMetrics("33333333", {
      node_id: "33333333",
      report_id: "rid_reboot_chk1",
      collected_at: nowSec,
      users: { u1: { up: 1000, down: 1000 } },
      nic: { rx: 10 * 1024 * 1024, tx: 10 * 1024 * 1024, boot_ts: nowSec - 3400, bad_wal: 1 }
    })).status, 200);
    const nicAfterReboot = JSON.parse(kv.store.get("nic:node:33333333"));
    assert.equal(nicAfterReboot.baseline.carry_in, 125 * 1024 * 1024);
    assert.equal(nicAfterReboot.snapshot.net_in_bytes, 135 * 1024 * 1024);
  }

  // 9. recordAccess prototype-pollution hardening
  {
    await kv.delete(`token:${USER_TOKEN}`);
    assert.equal((await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}`, {
      headers: { "user-agent": "toString", "cf-connecting-ip": "__proto__" }
    }), env, ctx)).status, 200);
    await ctx.flush();
    const rec1 = JSON.parse(kv.store.get(`token:${USER_TOKEN}`));
    assert.equal(rec1.uas["toString"], 1);
    assert.ok(!Object.prototype.hasOwnProperty.call(rec1.ips, "__proto__"));
    assert.ok(Object.prototype.hasOwnProperty.call(rec1.ips, "unknown"));

    assert.equal((await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}`, {
      headers: { "user-agent": "constructor", "cf-connecting-ip": "203.0.113.99" }
    }), env, ctx)).status, 200);
    await ctx.flush();
    const rec2 = JSON.parse(kv.store.get(`token:${USER_TOKEN}`));
    assert.ok(!Object.prototype.hasOwnProperty.call(rec2.uas, "constructor"));
    assert.equal(rec2.uas["unknown"], 1);
  }

  // 10. Admin dashboard: per-node nic merge, 待基准校准, orphan pool breakdown, Safari ClipboardItem, refresh badge
  {
    const nowMs = Date.now();
    const curMonth = new Date(nowMs + 8 * 3600 * 1000).toISOString().slice(0, 7);
    await kv.put("nic:node:11111111", JSON.stringify({
      month: curMonth,
      node_id: "11111111",
      updated_at: new Date(nowMs).toISOString(),
      snapshot: {
        net_in_bytes: 500 * 1024 * 1024,
        net_out_bytes: 500 * 1024 * 1024,
        net_total_bytes: 1000 * 1024 * 1024,
        singbox_total_bytes: 50 * 1024 * 1024,
        boot_ts: 1700000000,
        month_baselined: false,
        source: "metrics_proc_net_dev",
        captured_at: new Date(nowMs).toISOString()
      }
    }));
    await kv.put("traffic:node:11111111", JSON.stringify({
      node_id: "11111111",
      updated_at: new Date(nowMs).toISOString(),
      last_heartbeat_at: new Date(nowMs).toISOString(),
      months: { [curMonth]: { "u_old.hk": { up: 20 * 1024 * 1024, down: 30 * 1024 * 1024 } } },
      daily: {},
      hourly: {}
    }));
    const expMs = Date.now() + 3600_000;
    const sig = hmacHex(ADMIN_KEY, `portal-admin-session-v3:${expMs}`);
    const resAdm = await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: `admin_session=${expMs}.${sig}` } }), env, ctx);
    assert.equal(resAdm.status, 200);
    const html = await resAdm.text();
    assert.ok(html.includes("待基准校准"));
    assert.ok(html.includes("u_old") && html.includes("落地池"));
    assert.ok(html.includes("ClipboardItem"));
    assert.ok(html.includes("刷新提醒"));
  }

  // 11. update_changelog advancing date refreshes created_at
  {
    const expMs = Date.now() + 3600_000;
    const sig = hmacHex(ADMIN_KEY, `portal-admin-session-v3:${expMs}`);
    const resUpd = await worker.fetch(new Request("https://sub.example.com/admin/content", {
      method: "POST",
      headers: {
        Cookie: `admin_session=${expMs}.${sig}`,
        Origin: "https://sub.example.com",
        "X-Admin-Action": "1",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ action: "update_changelog", id: "init-20261201", date: "2026-12-20", tag: "升级", text: "Updated date entry" })
    }), env, ctx);
    assert.equal(resUpd.status, 200);
    const item = (await resUpd.json()).content.changelogs.find(x => x.id === "init-20261201");
    assert.ok(item && item.created_at !== "2026-12-01T08:00:00.000Z");
  }

  // 12. Real SQLite D1-only contract test (migrations/0001_init.sql + zero plaintext tokens + atomic dedup + NIC reboot + admin render + reset)
  {
    const d1 = makeMockD1();
    const emptyKv = makeMockKv();
    const d1Env = { ...env, PORTAL_KV: emptyKv, PORTAL_DB: d1, STORAGE_MODE: "d1_only" };
    const d1Ctx = makeCtx();

    const postD1Metrics = async (nodeId, bodyObj) => {
      const ts = String(Math.floor(Date.now() / 1000));
      const raw = JSON.stringify(bodyObj);
      const sig = hmacHex(REPORT_SECRET, `${nodeId}.${ts}.${raw}`);
      return worker.fetch(new Request("https://sub.example.com/api/metrics", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Node-Id": nodeId, "X-Timestamp": ts, "X-Signature": sig },
        body: raw
      }), d1Env, d1Ctx);
    };

    const nowSec = Math.floor(Date.now() / 1000);
    // 12a. First traffic batch + NIC snapshot
    const r1 = await postD1Metrics("33333333", {
      node_id: "33333333",
      report_id: "d1_rid_00001",
      collected_at: nowSec,
      users: { u1: { up: 40 * 1024 * 1024, down: 60 * 1024 * 1024 } },
      nic: { rx: 110 * 1024 * 1024, tx: 110 * 1024 * 1024, boot_ts: nowSec - 5000, bad_wal: 0 }
    });
    assert.equal(r1.status, 200);
    assert.equal((await r1.json()).ok, true);
    // KV must remain completely untouched in d1_only mode!
    assert.equal(emptyKv.store.size, 0, "d1_only must NOT write to PORTAL_KV");

    // 12b. Atomic PRIMARY KEY dedup on replay
    const rDup = await postD1Metrics("33333333", {
      node_id: "33333333",
      report_id: "d1_rid_00001",
      collected_at: nowSec,
      users: { u1: { up: 40 * 1024 * 1024, down: 60 * 1024 * 1024 } }
    });
    assert.equal((await rDup.json()).duplicate, true);

    // 12c. Heartbeat dedup independent of traffic_batches (zero empty rows inserted into traffic_batches)
    const rHb1 = await postD1Metrics("33333333", { node_id: "33333333", report_id: "d1_hb_00001", heartbeat: true, users: {} });
    assert.equal((await rHb1.json()).heartbeat, true);
    const hbInBatches = d1.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_batches WHERE report_id = ?").get("d1_hb_00001");
    assert.equal(hbInBatches.c, 0, "Heartbeat must NOT insert zero-byte rows into traffic_batches");
    const rHb2 = await postD1Metrics("33333333", { node_id: "33333333", report_id: "d1_hb_00001", heartbeat: true, users: {} });
    assert.equal((await rHb2.json()).duplicate, true);
    const rHbTrafficRid = await postD1Metrics("33333333", { node_id: "33333333", report_id: "d1_rid_00001", heartbeat: true, users: {} });
    assert.equal((await rHbTrafficRid.json()).duplicate, true, "Traffic report_id replayed as heartbeat must be deduplicated");

    // 12d. NTP rollback (-30s) vs real reboot in D1 NIC table
    await postD1Metrics("33333333", {
      node_id: "33333333",
      report_id: "d1_rid_00002",
      collected_at: nowSec,
      users: { u1: { up: 1024, down: 2048 } },
      nic: { rx: 120 * 1024 * 1024, tx: 120 * 1024 * 1024, boot_ts: nowSec - 5030, bad_wal: 1 }
    });
    const blNtp = d1.sqlite.prepare("SELECT carry_in, last_raw_in FROM node_nic_baselines WHERE node_id = ?").get("33333333");
    assert.equal(blNtp.carry_in, 0, "D1 NTP rollback must NOT trigger reboot carry");
    await postD1Metrics("33333333", {
      node_id: "33333333",
      report_id: "d1_rid_00003",
      collected_at: nowSec,
      users: { u1: { up: 1024, down: 2048 } },
      nic: { rx: 15 * 1024 * 1024, tx: 15 * 1024 * 1024, boot_ts: nowSec - 4800, bad_wal: 1 }
    });
    const snapReboot = d1.sqlite.prepare("SELECT net_in_bytes FROM node_nic_snapshots WHERE node_id = ?").get("33333333");
    assert.equal(snapReboot.net_in_bytes, 135 * 1024 * 1024);

    // 12e. Access logging in D1 stores ONLY HMAC token_hash (zero plaintext tokens!)
    await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}`, {
      headers: { "user-agent": "SFW 1.14.8", "cf-connecting-ip": "203.0.113.77", "cf-ipcountry": "CN" }
    }), d1Env, d1Ctx);
    await d1Ctx.flush();
    const sumRows = d1.sqlite.prepare("SELECT * FROM token_access_summary").all();
    assert.equal(sumRows.length, 1);
    assert.ok(!JSON.stringify(sumRows).includes(USER_TOKEN), "D1 MUST NOT store plaintext token!");
    assert.equal(sumRows[0].visit_count, 1);
    assert.ok(sumRows[0].last_sub_at.length > 0);

    // 12f. /admin renders cleanly from D1
    const expMs = Date.now() + 3600_000;
    const sig = hmacHex(ADMIN_KEY, `portal-admin-session-v3:${expMs}`);
    const resAdm = await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: `admin_session=${expMs}.${sig}` } }), d1Env, d1Ctx);
    assert.equal(resAdm.status, 200);
    const admHtml = await resAdm.text();
    assert.ok(admHtml.includes("203.0.113.77"));
    assert.ok(admHtml.includes("100.0 MB"));

    // 12g. /admin/reset access preserves last_sub_at while clearing visit_count/IPs
    const rRstAcc = await worker.fetch(new Request("https://sub.example.com/admin/reset", {
      method: "POST",
      headers: { Cookie: `admin_session=${expMs}.${sig}`, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "access", token: "__ALL__" })
    }), d1Env, d1Ctx);
    assert.equal(rRstAcc.status, 200);
    const afterRst = d1.sqlite.prepare("SELECT visit_count, last_sub_at FROM token_access_summary").get();
    assert.equal(afterRst.visit_count, 0);
    assert.ok(afterRst.last_sub_at.length > 0, "Access reset must preserve last_sub_at for active whitelisted tokens");

    // 12h. /admin/reset traffic clears current month
    const rRstTr = await worker.fetch(new Request("https://sub.example.com/admin/reset", {
      method: "POST",
      headers: { Cookie: `admin_session=${expMs}.${sig}`, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "traffic", uid: "__ALL__" })
    }), d1Env, d1Ctx);
    assert.equal(rRstTr.status, 200);
    const remMon = d1.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_monthly_usage").get();
    assert.equal(remMon.c, 0);
    d1.close();
  }

  // 13. Dual-write parity test (dual_write_kv_read -> exact KV vs D1 byte equality -> switch to dual_write_d1_read)
  {
    const kvDual = makeMockKv();
    const d1Dual = makeMockD1();
    const dualKvReadEnv = { ...env, PORTAL_KV: kvDual, PORTAL_DB: d1Dual, STORAGE_MODE: "dual_write_kv_read" };
    const dualD1ReadEnv = { ...env, PORTAL_KV: kvDual, PORTAL_DB: d1Dual, STORAGE_MODE: "dual_write_d1_read" };
    const dCtx = makeCtx();

    const nowSec = Math.floor(Date.now() / 1000);
    const ts = String(nowSec);
    const body1 = JSON.stringify({
      node_id: "11111111",
      report_id: "dual_rid_0001",
      collected_at: nowSec,
      users: { u_admin: { up: 1234567, down: 7654321 }, u1: { up: 5000, down: 9000 } }
    });
    const r1 = await worker.fetch(new Request("https://sub.example.com/api/metrics", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Node-Id": "11111111", "X-Timestamp": ts, "X-Signature": hmacHex(REPORT_SECRET, `11111111.${ts}.${body1}`) },
      body: body1
    }), dualKvReadEnv, dCtx);
    assert.equal(r1.status, 200);
    await dCtx.flush();

    // Verify BOTH KV and D1 have exact same bytes
    const kvRec = JSON.parse(kvDual.store.get("traffic:node:11111111"));
    const curMon = Object.keys(kvRec.months)[0];
    const d1Row = d1Dual.sqlite.prepare("SELECT up_bytes, down_bytes FROM traffic_monthly_usage WHERE node_id = ? AND month_key = ? AND uid_key = ?").get("11111111", curMon, "u_admin");
    assert.equal(d1Row.up_bytes, kvRec.months[curMon].u_admin.up);
    assert.equal(d1Row.down_bytes, kvRec.months[curMon].u_admin.down);

    // Switch to dual_write_d1_read and send a second batch -> secondary KV write runs via ctx.waitUntil without blocking response
    const body2 = JSON.stringify({
      node_id: "11111111",
      report_id: "dual_rid_0002",
      collected_at: nowSec,
      users: { u_admin: { up: 100, down: 200 } }
    });
    const r2 = await worker.fetch(new Request("https://sub.example.com/api/metrics", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Node-Id": "11111111", "X-Timestamp": ts, "X-Signature": hmacHex(REPORT_SECRET, `11111111.${ts}.${body2}`) },
      body: body2
    }), dualD1ReadEnv, dCtx);
    assert.equal(r2.status, 200);
    await dCtx.flush();
    const kvRec2 = JSON.parse(kvDual.store.get("traffic:node:11111111"));
    const d1Row2 = d1Dual.sqlite.prepare("SELECT up_bytes, down_bytes FROM traffic_monthly_usage WHERE node_id = ? AND month_key = ? AND uid_key = ?").get("11111111", curMon, "u_admin");
    assert.equal(d1Row2.up_bytes, 1234667);
    assert.equal(d1Row2.down_bytes, 7654521);
    assert.equal(kvRec2.months[curMon].u_admin.up, d1Row2.up_bytes);
    assert.equal(kvRec2.months[curMon].u_admin.down, d1Row2.down_bytes);
    d1Dual.close();
  }

  // 14. Security & isolation regressions: explicit cred_key Fail-Closed, probe UA filtering, per-node derived REPORT_SECRET, d1_only docs & logout revocation
  {
    const d1Sec = makeMockD1();
    const kvSec = makeMockKv();
    const nodesWithExplicitCredKey = [
      ...nodes,
      {
        id: "relay_explicit_missing",
        title: "🇭🇰 显式凭据测试",
        type: "hysteria2",
        server: "198.51.100.10",
        port: 32194,
        password: "adm_secret_should_not_leak",
        sni: "bing.com",
        vm_id: "11111111",
        cred_key: "11111111:unassigned_relay"
      }
    ];
    const secEnv = {
      ...env,
      PORTAL_KV: kvSec,
      PORTAL_DB: d1Sec,
      STORAGE_MODE: "d1_only",
      TOKEN_HASH_PEPPER: "dedicated-pepper-xyz",
      NODES_JSON: JSON.stringify(nodesWithExplicitCredKey)
    };
    const sCtx = makeCtx();

    // 14a. Explicit cred_key missing on Alice must NOT fall back to Alice's vm_id password (11111111)
    const sbRes = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
      headers: { "user-agent": "Narwhal-MultiModCheck/1.0" }
    }), secEnv, sCtx);
    assert.equal(sbRes.status, 200);
    await sCtx.flush();
    const sbCfg = await sbRes.json();
    assert.ok(!sbCfg.outbounds.some(o => o.tag === "🇭🇰 显式凭据测试"), "Missing explicit cred_key must fail closed, not fall back to vm_id");

    // 14b. Probe UA (Narwhal-MultiModCheck/1.0, curl/8.5.0) must NOT set last_sub_at; real client UA (sing-box 1.14.6) MUST set last_sub_at
    await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}`, {
      headers: { "user-agent": "curl/8.5.0" }
    }), secEnv, sCtx);
    await sCtx.flush();
    const rowAfterProbe = d1Sec.sqlite.prepare("SELECT last_sub_at, visit_count FROM token_access_summary").get();
    assert.equal(rowAfterProbe.visit_count, 1);
    assert.equal(rowAfterProbe.last_sub_at, "", "Probe/curl UA must NOT refresh last_sub_at");

    await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}`, {
      headers: { "user-agent": "sing-box 1.14.6" }
    }), secEnv, sCtx);
    await sCtx.flush();
    const rowAfterClient = d1Sec.sqlite.prepare("SELECT last_sub_at FROM token_access_summary").get();
    assert.ok(rowAfterClient.last_sub_at.length > 0, "Real proxy client UA must refresh last_sub_at");

    // 14c. Per-node derived REPORT_SECRET succeeds for matching node, fails (404) for wrong node
    const nowSec = Math.floor(Date.now() / 1000);
    const ts = String(nowSec);
    const derivedFr = hmacHex(REPORT_SECRET, "narwhal-node-report-v1:33333333");
    const hbBody = JSON.stringify({ node_id: "33333333", report_id: "derived_hb_1", heartbeat: true, users: {} });
    const rOkDerived = await worker.fetch(new Request("https://sub.example.com/api/metrics", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Node-Id": "33333333", "X-Timestamp": ts, "X-Signature": hmacHex(derivedFr, `33333333.${ts}.${hbBody}`) },
      body: hbBody
    }), secEnv, sCtx);
    assert.equal(rOkDerived.status, 200);

    const wrongBody = JSON.stringify({ node_id: "11111111", report_id: "derived_hb_wrong", heartbeat: true, users: {} });
    const rWrongNode = await worker.fetch(new Request("https://sub.example.com/api/metrics", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Node-Id": "11111111", "X-Timestamp": ts, "X-Signature": hmacHex(derivedFr, `11111111.${ts}.${wrongBody}`) },
      body: wrongBody
    }), secEnv, sCtx);
    assert.equal(rWrongNode.status, 404, "Compromised FR node derived secret must NOT authenticate as JP node");

    // 14d. d1_only /api/feedback & /admin/content + server-side POST /admin/logout session revocation
    const fbRes = await worker.fetch(new Request("https://sub.example.com/api/feedback", {
      method: "POST",
      headers: {
        Cookie: `sub_token=${USER_TOKEN}`,
        Origin: "https://sub.example.com",
        "X-Portal-Action": "1",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ text: "D1-only feedback works!" })
    }), secEnv, sCtx);
    assert.equal(fbRes.status, 200);
    assert.equal(kvSec.store.size, 0, "d1_only feedback must use D1 portal_kv_docs with 0 KV writes");

    const loginRes = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), secEnv, sCtx);
    assert.equal(loginRes.status, 302);
    const setCookie = loginRes.headers.get("set-cookie") || "";
    const sessionMatch = setCookie.match(/admin_session=([^;]+)/);
    assert.ok(sessionMatch && sessionMatch[1].split(".").length === 3, "Login must issue 3-part timestamped session token");
    const sessionCookie = `admin_session=${sessionMatch[1]}`;

    assert.equal((await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: sessionCookie } }), secEnv, sCtx)).status, 200);

    const logoutRes = await worker.fetch(new Request("https://sub.example.com/admin/logout", {
      method: "POST",
      headers: { Cookie: sessionCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1" }
    }), secEnv, sCtx);
    assert.equal(logoutRes.status, 200);
    assert.equal(kvSec.store.size, 0);

    // Replaying the captured sessionCookie after logout MUST be rejected (404)!
    assert.equal((await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: sessionCookie } }), secEnv, sCtx)).status, 404);
    d1Sec.close();
  }

  // 15. UA regex parity, 60s/300s dual-write access throttle parity, and stale-subscription anti-masking regression
  {
    // 15a. Unified proxy client vs probe/browser UA matrix
    for (const clientUa of [
      "v2rayNG/1.8.19",
      "v2rayA/2.2.5",
      "v2rayN/6.45",
      "V2Box 1.0",
      "HomeProxy/1.0",
      "OpenClash/0.46",
      "PassWall/4.7",
      "Streisand/1.6",
      "SFA 1.14.6 (sing-box 1.14.6)"
    ]) {
      assert.equal(isProxyClientUa(clientUa), true, `Expected proxy client UA: ${clientUa}`);
    }
    for (const nonClientUa of [
      "Narwhal-MultiModCheck/1.0",
      "Narwhal-/1.0",
      "curl",
      "curl/8.5.0",
      "wget",
      "wget/1.21",
      "okhttp/4.12.0",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    ]) {
      assert.equal(isProxyClientUa(nonClientUa), false, `Expected non-client UA: ${nonClientUa}`);
    }

    // 15b. kvRecordAccess vs d1RecordAccess 60s submeta throttle must NOT starve 300s main allowSubBypass
    const kvThrottle = makeMockKv();
    const d1Throttle = makeMockD1();
    const pepper = "throttle-pepper-test";
    const t0 = Date.parse("2026-12-11T00:00:00.000Z");
    const stepEvents = [
      { dtMs: 0, ip: "1.1.1.1", ua: "SFA/1.14.6", path: "/sing-box.json", sub: true },
      { dtMs: 120_000, ip: "1.1.1.1", ua: "SFA/1.14.6", path: "/sing-box.json", sub: true },
      { dtMs: 200_000, ip: "2.2.2.2", ua: "Mozilla/5.0", path: "/", sub: false },
      { dtMs: 310_000, ip: "1.1.1.1", ua: "SFA/1.14.6", path: "/sing-box.json", sub: true }
    ];
    for (const ev of stepEvents) {
      const nowMs = t0 + ev.dtMs;
      const nowIso = new Date(nowMs).toISOString();
      const payload = {
        ip: ev.ip,
        country: "CN",
        city: "Shanghai",
        ua: ev.ua,
        pathname: ev.path,
        isSubEndpoint: ev.sub,
        isClientSubFetch: ev.sub,
        nowMs,
        nowIso
      };
      await kvRecordAccess(kvThrottle, USER_TOKEN, payload);
      await d1RecordAccess(d1Throttle, pepper, USER_TOKEN, payload);
    }
    const kvTokAfter = JSON.parse(kvThrottle.store.get(`token:${USER_TOKEN}`));
    const kvSubAfter = JSON.parse(kvThrottle.store.get(`submeta:${USER_TOKEN}`));
    const d1TokAfter = d1Throttle.sqlite.prepare("SELECT * FROM token_access_summary").get();
    assert.equal(kvTokAfter.count, 3, "KV count must be 3 (t=0, t=200s new IP, t=310s allowSubBypass)");
    assert.equal(d1TokAfter.visit_count, kvTokAfter.count, "D1 visit_count must match KV count exactly after 60s+300s sequence");
    assert.equal(d1TokAfter.last_sub_at, kvSubAfter.last_sub_at, "D1 last_sub_at must match KV submeta last_sub_at");

    // 15c. /admin stale-subscription alert must NOT be masked when latest access was probe/browser even if historical uas had a client UA
    const curMonth = getCurrentMonthKey(Date.now());
    d1Throttle.sqlite.prepare(
      "INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES (?, ?, ?, ?, ?)"
    ).run("11111111", curMonth, "u1", 50 * 1024 * 1024, 200 * 1024 * 1024);
    await d1SavePortalDoc(d1Throttle, "site:content", {
      announcement: null,
      changelogs: [
        {
          id: "cl-fresh",
          date: "2026-12-10",
          tag: "性能优化",
          title: "BBR 升级",
          body: "请刷新订阅",
          require_sub_refresh: true,
          created_at: new Date(Date.now() - 3600_000).toISOString()
        }
      ],
      updated_at: new Date().toISOString()
    }, new Date().toISOString());

    const u1Hash = await tokenHashForD1(pepper, USER_TOKEN);
    const recentProbeIso = new Date().toISOString();
    d1Throttle.sqlite.prepare("DELETE FROM token_access_summary").run();
    d1Throttle.sqlite.prepare("DELETE FROM token_access_ips").run();
    d1Throttle.sqlite.prepare("DELETE FROM token_access_uas").run();
    d1Throttle.sqlite.prepare(
      `INSERT INTO token_access_summary (token_hash, visit_count, first_seen, last_seen, last_kv_write_ms, last_sub_at, last_sub_ua, last_sub_path, last_sub_write_ms)
       VALUES (?, 5, ?, ?, ?, ?, 'Narwhal-MultiModCheck/1.0', '/sing-box.json', ?)`
    ).run(u1Hash, recentProbeIso, recentProbeIso, Date.now(), recentProbeIso, Date.now());
    d1Throttle.sqlite.prepare(
      "INSERT INTO token_access_ips (token_hash, ip, country, city, ua, first_seen, last_seen, hit_count) VALUES (?, '1.2.3.4', 'CN', 'Shanghai', 'Narwhal-MultiModCheck/1.0', ?, ?, 5)"
    ).run(u1Hash, recentProbeIso, recentProbeIso);
    d1Throttle.sqlite.prepare("INSERT INTO token_access_uas (token_hash, ua, hit_count) VALUES (?, 'SFA/1.12.0', 2)").run(u1Hash);
    d1Throttle.sqlite.prepare("INSERT INTO token_access_uas (token_hash, ua, hit_count) VALUES (?, 'Narwhal-MultiModCheck/1.0', 3)").run(u1Hash);

    const staleEnv = {
      ...env,
      PORTAL_KV: kvThrottle,
      PORTAL_DB: d1Throttle,
      STORAGE_MODE: "d1_only",
      TOKEN_HASH_PEPPER: pepper
    };
    const staleCtx = makeCtx();
    const loginStale = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), staleEnv, staleCtx);
    const sessStale = `admin_session=${loginStale.headers.get("set-cookie").match(/admin_session=([^;]+)/)[1]}`;
    const admHtml = await (await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: sessStale } }), staleEnv, staleCtx)).text();
    assert.ok(admHtml.includes("⚠️ 待刷新订阅"), "Probe/browser last_seen must NOT mask stale subscription when historical uas had an old client");
    assert.ok(admHtml.includes("近期仅检测到网页或探测访问"), "Stale tooltip must clarify recent visit was browser/probe without valid client pull");
    d1Throttle.close();
  }

  // 16. Platform-aware Sing-box encrypted BT process blocking, D1 bounded monthly window + 12m rolling GC, historical /admin NIC ratio & 'XX' country default
  {
    // 16a. Desktop/Server Sing-box gets process_name (incl. aria2.exe/aria2), while iOS SFI / Android SFA / unknown UA get strictly ZERO process_name
    assert.equal(isDesktopSingboxRequest("SFW (sing-box 1.14.9; language zh_CN)"), true);
    assert.equal(isDesktopSingboxRequest("SFM/1.14.8 (sing-box 1.14.8)"), true);
    assert.equal(isDesktopSingboxRequest("SFL (sing-box 1.14.7; language zh_CN)"), true);
    assert.equal(isDesktopSingboxRequest("SFI/1.14.8 (iPhone; sing-box 1.14.8)"), false);
    assert.equal(isDesktopSingboxRequest("SFA (sing-box 1.14.8; language zh_CN)"), false);
    assert.equal(isDesktopSingboxRequest("sing-box/1.13.0"), false);
    assert.equal(isDesktopSingboxRequest("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"), false);
    assert.equal(isDesktopSingboxRequest("SFW (sing-box 1.14.9)", new URLSearchParams("platform=ios")), false);
    assert.equal(isDesktopSingboxRequest("sing-box/1.14.9", new URLSearchParams("platform=desktop")), true);

    const sfwRes = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
      headers: { "user-agent": "SFW (sing-box 1.14.9; language zh_CN)" }
    }), env, ctx);
    assert.equal(sfwRes.headers.get("vary"), "User-Agent");
    const sfwCfg = await sfwRes.json();
    const btProcRule = sfwCfg.route.rules.find(r => Array.isArray(r.process_name) && r.action === "reject");
    assert.ok(btProcRule && btProcRule.process_name.includes("aria2.exe") && btProcRule.process_name.includes("aria2"), "Desktop SFW must reject aria2.exe/aria2 process");
    const wxProcRule = sfwCfg.route.rules.find(r => Array.isArray(r.process_name) && r.outbound === "direct");
    assert.ok(wxProcRule && wxProcRule.process_name.includes("Weixin.exe"), "Desktop SFW /sing-box.json must direct Weixin.exe");

    const sfmGlobalRes = await worker.fetch(new Request(`https://sub.example.com/sing-box-global.json?token=${ADMIN_TOKEN}`, {
      headers: { "user-agent": "SFM (sing-box 1.14.9; language zh_CN)" }
    }), env, ctx);
    const sfmGlobalCfg = await sfmGlobalRes.json();
    assert.ok(sfmGlobalCfg.route.rules.some(r => Array.isArray(r.process_name) && r.action === "reject" && r.process_name.includes("aria2.exe")), "Desktop global mode must reject aria2.exe");
    assert.ok(!sfmGlobalCfg.route.rules.some(r => Array.isArray(r.process_name) && r.outbound === "direct"), "Global mode must NOT direct domestic Weixin/QQ processes");

    const srvRes = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}&mode=server`), env, ctx);
    const srvCfg = await srvRes.json();
    assert.ok(srvCfg.route.rules.some(r => Array.isArray(r.process_name) && r.action === "reject" && r.process_name.includes("qbittorrent-nox")), "Server mode must reject qbittorrent-nox/aria2");
    assert.ok(!srvCfg.route.rules.some(r => Array.isArray(r.process_name) && r.outbound === "direct"), "Server mode omits desktop QQ/WeChat direct processes");

    for (const mobileUa of ["SFI/1.14.9 (iPhone; sing-box 1.14.9)", "SFA (sing-box 1.14.8; language zh_CN)"]) {
      const mRes = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
        headers: { "user-agent": mobileUa }
      }), env, ctx);
      assert.ok(!JSON.stringify(await mRes.json()).includes('"process_name"'), `Mobile UA (${mobileUa}) MUST NOT contain process_name`);
    }

    // 16b. D1 bounded 6-month query window, 12-month rolling GC, historical /admin NIC ratio, and 'XX' country fallback
    const d1Arc = makeMockD1();
    const kvArc = makeMockKv();
    const nowMs = Date.now();
    const curMonth = getCurrentMonthKey(nowMs);
    const prevMonth = getRollingMinMonthKey(1, nowMs);
    const ancientMonth = getRollingMinMonthKey(15, nowMs);

    d1Arc.sqlite.prepare("INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1', 1000, 2000)").run(ancientMonth);
    d1Arc.sqlite.prepare("INSERT INTO traffic_daily_usage (node_id, day_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1', 1000, 2000)").run(`${ancientMonth}-15`);
    d1Arc.sqlite.prepare("INSERT INTO node_nic_snapshots (node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes, singbox_total_bytes, captured_at) VALUES ('11111111', ?, 5000, 5000, 10000, 3000, '2025-01-31T00:00:00Z')").run(ancientMonth);

    const prevSbBytes = 50 * 1024 * 1024;
    const prevNicHalf = 60 * 1024 * 1024; // total 120MB -> single-way ratio 120 / (2 * 50) = 1.20x
    d1Arc.sqlite.prepare("INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1', ?, ?)").run(prevMonth, 20 * 1024 * 1024, 30 * 1024 * 1024);
    d1Arc.sqlite.prepare("INSERT INTO node_nic_snapshots (node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes, singbox_total_bytes, source, month_baselined, captured_at) VALUES ('11111111', ?, ?, ?, ?, ?, 'narwhal_api', 1, '2026-11-30T15:59:00Z')").run(prevMonth, prevNicHalf, prevNicHalf, prevNicHalf * 2, prevSbBytes);

    const listedBeforeGc = await d1ListNodeTrafficRecords(d1Arc, vmsMeta, nowMs, "");
    assert.equal(listedBeforeGc.records["11111111"].months[ancientMonth], undefined, "Bounded monthly query must ignore >6m ancient rows");
    assert.ok(listedBeforeGc.records["11111111"].months[prevMonth], "Bounded monthly query must include recent historical archive month");

    // Trigger rolling GC (nowMs % 47 === 0)
    const gcNowMs = Math.floor(nowMs / 47) * 47;
    await d1RecordTrafficBatch(d1Arc, {
      nodeId: "11111111",
      reportId: "gc_batch_0001",
      collectedAtSec: Math.floor(gcNowMs / 1000),
      nowIso: new Date(gcNowMs).toISOString(),
      nowMs: gcNowMs,
      monthKey: curMonth,
      dayKey: `${curMonth}-11`,
      slotKey: `${curMonth}-11T12:00`,
      sanitized: { u1: { up: 1024, down: 2048 } },
      totalDelta: 3072,
      hasBadWalField: true,
      parsedBadWal: 0,
      needMonthTotal: false,
      sbAlive: true
    });
    assert.equal(d1Arc.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_monthly_usage WHERE month_key = ?").get(ancientMonth).c, 0, "12m GC must purge ancient monthly rows");
    assert.equal(d1Arc.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_daily_usage WHERE day_key = ?").get(`${ancientMonth}-15`).c, 0, "12m GC must purge ancient daily rows");
    assert.equal(d1Arc.sqlite.prepare("SELECT COUNT(*) AS c FROM node_nic_snapshots WHERE month_key = ?").get(ancientMonth).c, 0, "12m GC must purge ancient NIC snapshots");
    assert.equal(d1Arc.sqlite.prepare("SELECT COUNT(*) AS c FROM node_nic_snapshots WHERE month_key = ?").get(prevMonth).c, 1, "12m GC must preserve 6m historical archive NIC snapshots");

    const arcEnv = { ...env, PORTAL_KV: kvArc, PORTAL_DB: d1Arc, STORAGE_MODE: "d1_only", TOKEN_HASH_PEPPER: "arc-pepper" };
    const arcCtx = makeCtx();
    const loginArc = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), arcEnv, arcCtx);
    const sessArc = `admin_session=${loginArc.headers.get("set-cookie").match(/admin_session=([^;]+)/)[1]}`;
    const histHtml = await (await worker.fetch(new Request(`https://sub.example.com/admin?month=${prevMonth}`, { headers: { Cookie: sessArc } }), arcEnv, arcCtx)).text();
    assert.ok(histHtml.includes("1.20×"), "Historical /admin?month=YYYY-MM must render archived month NIC overhead ratio from D1");

    const uHash = await tokenHashForD1("arc-pepper", USER_TOKEN);
    d1Arc.sqlite.prepare("INSERT INTO token_access_summary (token_hash, visit_count, first_seen, last_seen) VALUES (?, 1, '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z')").run(uHash);
    d1Arc.sqlite.prepare("INSERT INTO token_access_ips (token_hash, ip, first_seen, last_seen, hit_count) VALUES (?, '9.9.9.9', '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z', 1)").run(uHash);
    const [tokMaps] = await d1LoadTokenAuditMaps(d1Arc, "arc-pepper", [USER_TOKEN]);
    assert.equal(tokMaps[0].ips["9.9.9.9"].country, "XX", "Missing country in D1 must default to 'XX', never 'CN'");
    d1Arc.close();
  }

  // 17. Node public IPv4 TUN anti-loopback direct rules, cross-platform BT process list, Dual-Write reset+sub throttle parity & HEAD /admin logout revocation
  {
    // 17a. extractNodeDirectIpv4Cidrs filters private/loopback/CGNAT/domains & deduplicates public IPv4
    assert.deepEqual(
      extractNodeDirectIpv4Cidrs([
        { server: "198.51.100.10" },
        { server: "203.0.113.10" },
        { server: "203.0.113.10" },
        { server: "127.0.0.1" },
        { server: "10.0.0.1" },
        { server: "100.64.1.2" },
        { server: "192.168.1.1" },
        { server: "sub.example.com" },
        { server: "2001:db8::1" }
      ]),
      ["198.51.100.10/32", "203.0.113.10/32"]
    );

    const sbRes = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
      headers: { "user-agent": "SFW (sing-box 1.14.9)" }
    }), env, ctx);
    const sbCfg = await sbRes.json();
    assert.ok(
      sbCfg.route.rules.some(r => Array.isArray(r.ip_cidr) && r.outbound === "direct" && r.ip_cidr.includes("198.51.100.10/32") && r.ip_cidr.includes("203.0.113.10/32")),
      "/sing-box.json must exempt active node public IPv4s to direct to prevent TUN SSH/hairpin self-lock"
    );
    const btRule17 = sbCfg.route.rules.find(r => Array.isArray(r.process_name) && r.action === "reject");
    for (const proc of ["transmission-gtk", "rtorrent", "ktorrent", "webtorrent"]) {
      assert.ok(btRule17.process_name.includes(proc), `BT process reject list must include ${proc}`);
    }

    const clRes = await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${ADMIN_TOKEN}`), env, ctx);
    const clText = await clRes.text();
    assert.ok(clText.includes("IP-CIDR,198.51.100.10/32,DIRECT,no-resolve"), "/clash.yaml must direct node IP 198.51.100.10/32");
    assert.ok(clText.includes("IP-CIDR,203.0.113.10/32,DIRECT,no-resolve"), "/clash.yaml must direct node IP 203.0.113.10/32");
    assert.ok(clText.indexOf("PROCESS-NAME,aria2c.exe,REJECT") < clText.indexOf("IP-CIDR,198.51.100.10/32,DIRECT,no-resolve"), "BT process reject must precede node public IP direct bypass in Clash");

    // 17b. Dual-Write reset access followed by portal view + client sub pull within <300s must keep KV count == D1 visit_count
    const d1Parity = makeMockD1();
    const kvParity = makeMockKv();
    const dwEnv = { ...env, PORTAL_KV: kvParity, PORTAL_DB: d1Parity, STORAGE_MODE: "dual_write_d1_read", TOKEN_HASH_PEPPER: "dw-pepper-17" };
    const dwCtx = makeCtx();

    // Initial client subscription pull
    await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
      headers: { "cf-connecting-ip": "8.8.4.4", "user-agent": "SFW (sing-box 1.14.9)" }
    }), dwEnv, dwCtx);
    await dwCtx.flush();

    // Admin login & reset access for USER_TOKEN
    const admLogin = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), dwEnv, dwCtx);
    const admCookie = `admin_session=${admLogin.headers.get("set-cookie").match(/admin_session=([^;]+)/)[1]}`;
    const resetRes = await worker.fetch(new Request("https://sub.example.com/admin/reset", {
      method: "POST",
      headers: {
        Cookie: admCookie,
        Origin: "https://sub.example.com",
        "X-Admin-Action": "1",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ scope: "access", token: USER_TOKEN })
    }), dwEnv, dwCtx);
    assert.equal(resetRes.status, 200);

    // Immediately (<300s): user opens portal webpage "/" via Cookie (count=1), then pulls "/sing-box.json" from same IP (count=2)
    await worker.fetch(new Request("https://sub.example.com/", {
      headers: { Cookie: `sub_token=${USER_TOKEN}`, "cf-connecting-ip": "8.8.4.4", "user-agent": "Mozilla/5.0" }
    }), dwEnv, dwCtx);
    await dwCtx.flush();
    await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
      headers: { "cf-connecting-ip": "8.8.4.4", "user-agent": "SFW (sing-box 1.14.9)" }
    }), dwEnv, dwCtx);
    await dwCtx.flush();

    const kvTokAfter = JSON.parse(kvParity.store.get(`token:${USER_TOKEN}`));
    const [d1TokMapsAfter] = await d1LoadTokenAuditMaps(d1Parity, "dw-pepper-17", [USER_TOKEN]);
    assert.equal(kvTokAfter.count, 2, "KV count after reset + page + sub pull must be 2");
    assert.equal(d1TokMapsAfter[0].count, 2, "D1 visit_count must match KV count (2) without stale last_sub_write_ms drift");
    assert.deepEqual(Object.keys(kvTokAfter.uas).sort(), Object.keys(d1TokMapsAfter[0].uas).sort(), "KV and D1 UA maps must remain identical");

    // 17c. HEAD /admin must reject logged-out admin_session cookie immediately with 0 storage reads
    const logoutRes = await worker.fetch(new Request("https://sub.example.com/admin/logout", {
      method: "POST",
      headers: {
        Cookie: admCookie,
        Origin: "https://sub.example.com",
        "X-Admin-Action": "1"
      }
    }), dwEnv, dwCtx);
    assert.equal(logoutRes.status, 200);
    kvParity.resetStats();
    const headAfterLogout = await worker.fetch(new Request("https://sub.example.com/admin", {
      method: "HEAD",
      headers: { Cookie: admCookie }
    }), dwEnv, dwCtx);
    assert.equal(headAfterLogout.status, 404, "Revoked admin cookie MUST return 404 on HEAD /admin");
    assert.equal(kvParity.stats.getCount, 0, "HEAD /admin after logout must still perform 0 KV reads");

    d1Parity.close();
  }

  // 18. Changelog backdated/rolled-back created_at calibration, archive strict read-only UI, /admin/reset empty-uid 400 & 10s revoke TTL cache
  {
    const d1New = makeMockD1();
    const kvNew = makeMockKv();
    const newEnv = { ...env, PORTAL_KV: kvNew, PORTAL_DB: d1New, STORAGE_MODE: "d1_only", TOKEN_HASH_PEPPER: "s18-pepper" };
    const nCtx = makeCtx();

    const loginRes = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), newEnv, nCtx);
    const admCookie = `admin_session=${loginRes.headers.get("set-cookie").match(/admin_session=([^;]+)/)[1]}`;

    // 18a. Backfilling a past changelog & rolling back a mis-dated today changelog calibrate created_at without false stale alerts
    const curMonth = getCurrentMonthKey(Date.now());
    const pastDate = "2026-12-04";
    const clientPullIso = new Date(Date.parse("2026-12-06T08:00:00.000Z")).toISOString();
    const u1Hash = await tokenHashForD1("s18-pepper", USER_TOKEN);
    d1New.sqlite.prepare("INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1', 52428800, 104857600)").run(curMonth);
    d1New.sqlite.prepare(
      "INSERT INTO token_access_summary (token_hash, visit_count, first_seen, last_seen, last_sub_at, last_sub_ua, last_sub_path) VALUES (?, 3, ?, ?, ?, 'SFW 1.14.9', '/sing-box.json')"
    ).run(u1Hash, clientPullIso, clientPullIso, clientPullIso);

    const addBackfill = await worker.fetch(new Request("https://sub.example.com/admin/content", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ action: "add_changelog", date: pastDate, tag: "优化", text: "补录历史订阅更新", require_sub_refresh: true })
    }), newEnv, nCtx);
    assert.equal(addBackfill.status, 200);
    const addedItem = (await addBackfill.json()).content.changelogs.find(x => x.text === "补录历史订阅更新");
    assert.equal(addedItem.created_at, new Date(Date.parse(`${pastDate}T00:00:00+08:00`)).toISOString(), "Backfilled past changelog must align created_at to target date");
    const admAfterBackfillHtml = await (await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: admCookie } }), newEnv, nCtx)).text();
    assert.ok(!admAfterBackfillHtml.includes('<span class="badge badge-stale"'), "Backfilled past changelog must NOT trigger stale badge for user who pulled later");

    // Add a today changelog (triggers stale badge), then roll its date back to 2026-12-05 (< clientPullIso 2026-12-06) -> stale badge must clear!
    const addToday = await worker.fetch(new Request("https://sub.example.com/admin/content", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ action: "add_changelog", tag: "升级", text: "误填今日日期后改回历史日期", require_sub_refresh: true })
    }), newEnv, nCtx);
    const todayItem = (await addToday.json()).content.changelogs.find(x => x.text === "误填今日日期后改回历史日期");
    assert.ok(Date.parse(todayItem.created_at) > Date.parse(clientPullIso));
    const admBeforeRollbackHtml = await (await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: admCookie } }), newEnv, nCtx)).text();
    assert.ok(admBeforeRollbackHtml.includes('<span class="badge badge-stale"'), "Today's changelog MUST trigger stale badge before rollback");

    const rollbackRes = await worker.fetch(new Request("https://sub.example.com/admin/content", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ action: "update_changelog", id: todayItem.id, date: "2026-12-05", tag: "升级", text: "误填今日日期后改回历史日期", require_sub_refresh: true })
    }), newEnv, nCtx);
    assert.equal(rollbackRes.status, 200);
    const rolledItem = (await rollbackRes.json()).content.changelogs.find(x => x.id === todayItem.id);
    assert.equal(rolledItem.created_at, new Date(Date.parse("2026-12-05T00:00:00+08:00")).toISOString(), "Rolling back changelog date must roll back created_at");

    const admCurHtml = await (await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: admCookie } }), newEnv, nCtx)).text();
    assert.ok(!admCurHtml.includes('<span class="badge badge-stale"'), "User who pulled on 2026-12-06 must NOT be flagged stale after changelog date rolled back to 2026-12-05");

    // 18b. Historical archive month (?month=prevMonth) strictly hides all destructive clear buttons & /admin/reset rejects empty uid / invalid scope
    const prevMonth = getRollingMinMonthKey(1, Date.now());
    d1New.sqlite.prepare("INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1', 1000, 2000)").run(prevMonth);
    const admHistHtml = await (await worker.fetch(new Request(`https://sub.example.com/admin?month=${prevMonth}`, { headers: { Cookie: admCookie } }), newEnv, nCtx)).text();
    assert.ok(admHistHtml.includes("只读模式，清空操作已锁定"));
    assert.ok(!admHistHtml.includes("清全部访问日志"), "Archive read-only view must hide 清全部访问日志");
    assert.ok(!admHistHtml.includes(">清访问<"), "Archive read-only view must hide per-row 清访问 button");
    assert.ok(!admHistHtml.includes(">清流量<"), "Archive read-only view must hide per-row 清流量 button");
    assert.ok(admHistHtml.includes("🔗 复链接"), "Archive read-only view must retain read-only 🔗 复链接 button");

    const emptyUidReset = await worker.fetch(new Request("https://sub.example.com/admin/reset", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "traffic", uid: "   " })
    }), newEnv, nCtx);
    assert.equal(emptyUidReset.status, 400, "/admin/reset with scope=traffic and empty uid must return 400");

    const badScopeReset = await worker.fetch(new Request("https://sub.example.com/admin/reset", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "bogus" })
    }), newEnv, nCtx);
    assert.equal(badScopeReset.status, 400, "/admin/reset with unknown scope must return 400");

    // 18c. 10s revoke TTL cache avoids redundant admin:session_meta reads across consecutive admin API calls, and invalidates instantly on logout
    let metaSelectCount = 0;
    const origPrepare = d1New.prepare.bind(d1New);
    d1New.prepare = (sql) => {
      const stmt = origPrepare(sql);
      const origBind = stmt.bind.bind(stmt);
      stmt.bind = (...args) => {
        if (String(sql).includes("portal_kv_docs") && args.includes("admin:session_meta") && String(sql).trim().toUpperCase().startsWith("SELECT")) {
          metaSelectCount++;
        }
        return origBind(...args);
      };
      return stmt;
    };
    const linkRes1 = await worker.fetch(new Request("https://sub.example.com/admin/token-link", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ token_hash: hmacHex(ADMIN_KEY, `portal-reset-id-v2:${USER_TOKEN}`) })
    }), newEnv, nCtx);
    assert.equal(linkRes1.status, 200);
    assert.equal(metaSelectCount, 0, "Within 10s TTL window, admin session revocation check must hit WeakMap cache with 0 D1 SELECTs");

    d1New.close();
  }

  // 19. Per-account Classic <-> FLORA // MORPH (千面之花) 6-dimension theme switching, SSR zero-flicker, D1 isolation & CSRF guards
  {
    const d1Flora = makeMockD1();
    const kvFlora = makeMockKv();
    const floraEnv = { ...env, PORTAL_KV: kvFlora, PORTAL_DB: d1Flora, STORAGE_MODE: "d1_only", TOKEN_HASH_PEPPER: "flora-pepper" };
    const fCtx = makeCtx();

    // 19a. Default SSR renders Classic theme for all accounts
    const resDefault = await worker.fetch(new Request("https://sub.example.com/", {
      headers: { Cookie: `sub_token=${USER_TOKEN}` }
    }), floraEnv, fCtx);
    assert.equal(resDefault.status, 200);
    const defaultHtml = await resDefault.text();
    assert.ok(defaultHtml.includes('data-theme="classic" data-flora-dim="prism"'), "Default account view must SSR classic theme");
    assert.ok(defaultHtml.includes("切换: 千面之花"));
    assert.ok(defaultHtml.includes("FLORA // GATEWAY") && defaultHtml.includes('id="floraHeroScreen"') && defaultHtml.includes("88 HI-RES PETALS · TRUE HDR") && defaultHtml.includes('id="floraKineticWord"'));

    // 19b. Stealth 404 for unauthenticated, 403 for missing CSRF headers, 400 for invalid theme/dimension
    assert.equal((await worker.fetch(new Request("https://sub.example.com/api/prefs", { method: "POST" }), floraEnv, fCtx)).status, 404);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/api/prefs", {
      method: "POST",
      headers: { Cookie: `sub_token=${USER_TOKEN}`, Origin: "https://evil.example.com", "X-Portal-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ theme: "flora" })
    }), floraEnv, fCtx)).status, 403);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/api/prefs", {
      method: "POST",
      headers: { Cookie: `sub_token=${USER_TOKEN}`, Origin: "https://sub.example.com", "X-Portal-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ theme: "unknown_theme" })
    }), floraEnv, fCtx)).status, 400);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/api/prefs", {
      method: "POST",
      headers: { Cookie: `sub_token=${USER_TOKEN}`, Origin: "https://sub.example.com", "X-Portal-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ theme: "flora", dim: "cyberpunk999" })
    }), floraEnv, fCtx)).status, 400);

    // 19c. Save Flora + 01 // CELADON + sound=true for Alice (u1): persisted in D1 with 0 plaintext tokens & 0 KV writes, isolated from Admin!
    const savePrefRes = await worker.fetch(new Request("https://sub.example.com/api/prefs", {
      method: "POST",
      headers: { Cookie: `sub_token=${USER_TOKEN}`, Origin: "https://sub.example.com", "X-Portal-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ theme: "flora", dim: "celadon", sound: true })
    }), floraEnv, fCtx);
    assert.equal(savePrefRes.status, 200);
    const savedJson = await savePrefRes.json();
    assert.equal(savedJson.uid, "u1");
    assert.equal(savedJson.pref.theme, "flora");
    assert.equal(savedJson.pref.dim, "celadon");
    assert.equal(savedJson.pref.sound, true);
    assert.equal(kvFlora.store.size, 0, "d1_only theme prefs must NOT write to KV");

    const rawDocRow = d1Flora.sqlite.prepare("SELECT payload_json FROM portal_kv_docs WHERE doc_key = 'site:user_prefs'").get();
    assert.ok(rawDocRow && !rawDocRow.payload_json.includes(USER_TOKEN), "D1 site:user_prefs MUST NOT store plaintext user token");

    const aliceFloraHtml = await (await worker.fetch(new Request("https://sub.example.com/", {
      headers: { Cookie: `sub_token=${USER_TOKEN}` }
    }), floraEnv, fCtx)).text();
    assert.ok(aliceFloraHtml.includes('data-theme="flora" data-flora-dim="celadon"'), "Alice must receive SSR flora+celadon theme without flicker");
    assert.ok(aliceFloraHtml.includes("01 // CELADON") && aliceFloraHtml.includes("青瓷水墨") && aliceFloraHtml.includes("声景开"));
    assert.ok(aliceFloraHtml.includes("切回: 经典原版"));

    const adminStillClassicHtml = await (await worker.fetch(new Request("https://sub.example.com/", {
      headers: { Cookie: `sub_token=${ADMIN_TOKEN}` }
    }), floraEnv, fCtx)).text();
    assert.ok(adminStillClassicHtml.includes('data-theme="classic" data-flora-dim="prism"'), "Admin account must remain on default classic theme independently");

    await fCtx.flush();
    d1Flora.close();
  }

  // 20. Non-destructive node pause (`disabled: true`): hidden across all subscriptions & dependent chains stripped
  {
    const nodesWithDisabled = [
      ...nodes,
      {
        id: "fr_disabled_direct",
        title: "🇫🇷 优选-法国(受阻隐藏)",
        type: "hysteria2",
        server: "203.0.113.10",
        port: 23609,
        password: "adm_fr_pwd",
        sni: "bing.com",
        disabled: true,
        vm_id: "33333333"
      },
      {
        id: "orphan_via_disabled",
        title: "🇺🇸 悬空-法转",
        type: "vless",
        server: "93.184.216.81",
        port: 45953,
        uuid: "shared_uuid",
        shared_cred: true,
        sni: "itunes.apple.com",
        pbk: "pub_key_2",
        detour: "🇫🇷 优选-法国(受阻隐藏)",
        vm_id: "55555555"
      }
    ];
    const disEnv = { ...env, NODES_JSON: JSON.stringify(nodesWithDisabled) };
    const sbAdm = await (await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${ADMIN_TOKEN}`), disEnv, ctx)).text();
    const clAdm = await (await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${ADMIN_TOKEN}`), disEnv, ctx)).text();
    assert.ok(!sbAdm.includes("优选-法国(受阻隐藏)") && !sbAdm.includes("悬空-法转"), "Disabled node & its dependent chain must be stripped from sing-box.json");
    assert.ok(!clAdm.includes("优选-法国(受阻隐藏)") && !clAdm.includes("悬空-法转"), "Disabled node & its dependent chain must be stripped from clash.yaml");
    assert.ok(sbAdm.includes("🇫🇷 法国-日转"), "Healthy overseas chain landing to same IP must remain active");
  }

  // 21. AnyTLS (TLS 1.3 + X25519MLKEM768) multi-client subscription rendering & per-user password isolation
  {
    const spkiFp = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    const certFp = "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211";
    const nodesWithAnytls = [
      ...nodes,
      {
        id: "11111111-anytls",
        vm_id: "11111111",
        title: "🇺🇸 备用-美西TCP",
        group: "🛡️ 备用-AnyTLS",
        type: "anytls",
        server: "166.0.1.2",
        port: 48888,
        password: "admin_default_hy2_pwd",
        sni: "bing.com",
        cert_sha256: certFp,
        spki_sha256: spkiFp,
        insecure: false
      },
      {
        id: "missing_cred_anytls",
        vm_id: "unassigned_vm",
        title: "🇺🇸 无凭据-拦截",
        type: "anytls",
        server: "166.0.1.3",
        port: 48889,
        password: "admin_default_hy2_pwd",
        sni: "bing.com"
      }
    ];
    const anyEnv = { ...env, NODES_JSON: JSON.stringify(nodesWithAnytls) };
    const sbUser = JSON.parse(await (await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`), anyEnv, ctx)).text());
    assert.ok(!sbUser.outbounds.some(o => o.tag === "🇺🇸 无凭据-拦截"), "Fail-Closed: AnyTLS without per-user hy2_pwds entry must never leak admin password");
    const anyOb = sbUser.outbounds.find(o => o.tag === "🇺🇸 备用-美西TCP");
    assert.ok(anyOb, "sing-box.json must include AnyTLS outbound");
    assert.equal(anyOb.type, "anytls");
    assert.equal(anyOb.server_port, 48888);
    assert.equal(anyOb.password, "u1_jp_pwd", "AnyTLS outbound must resolve per-user isolated password");
    assert.equal(anyOb.tls.utls.fingerprint, "chrome");
    assert.equal(anyOb.tls.insecure, false);
    assert.deepEqual(anyOb.tls.certificate_public_key_sha256, [spkiFp]);
    const anyGrp = sbUser.outbounds.find(o => o.tag === "🛡️ 备用-AnyTLS");
    assert.ok(anyGrp && anyGrp.outbounds.includes("🇺🇸 备用-美西TCP"), "AnyTLS subgroup selector must contain AnyTLS node");

    const clUser = await (await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${USER_TOKEN}`), anyEnv, ctx)).text();
    assert.ok(clUser.includes("type: anytls") && clUser.includes('password: "u1_jp_pwd"') && clUser.includes(`fingerprint: "${certFp}"`) && clUser.includes("client-fingerprint: chrome"), "clash.yaml must emit valid Mihomo AnyTLS block with per-user password & cert fingerprint");

    const uriB64 = await (await worker.fetch(new Request(`https://sub.example.com/sub.txt?token=${USER_TOKEN}&format=base64`), anyEnv, ctx)).text();
    const uriDecoded = Buffer.from(uriB64.trim(), "base64").toString("utf-8");
    assert.ok(uriDecoded.includes(`anytls://u1_jp_pwd@166.0.1.2:48888?sni=bing.com&fp=chrome&insecure=0&pinSHA256=${certFp}#`), "sub.txt base64 must emit pinned anytls:// URI");
  }

  // 22. /admin zero-singbox_total_bytes NIC snapshot guard (never divide stale 48MB NIC snapshot by live 3.73GB traffic -> fake 0.01x)
  {
    const d1Zero = makeMockD1();
    const kvZero = makeMockKv();
    const zeroEnv = { ...env, PORTAL_KV: kvZero, PORTAL_DB: d1Zero, STORAGE_MODE: "d1_only" };
    const zCtx = makeCtx();
    const curMonth = getCurrentMonthKey(Date.now());
    const nowIso = new Date().toISOString();
    d1Zero.sqlite.prepare("INSERT INTO node_heartbeats (node_id, last_traffic_at, last_heartbeat_at, bad_wal_count, updated_at) VALUES ('11111111', ?, ?, 0, ?)").run(nowIso, nowIso, nowIso);
    d1Zero.sqlite.prepare("INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1', 471232512, 3543348019)").run(curMonth);
    d1Zero.sqlite.prepare(
      `INSERT INTO node_nic_snapshots (
         node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes,
         raw_net_in_bytes, raw_net_out_bytes, singbox_total_bytes,
         ram_used_mb, ram_total_mb, boot_ts, bad_wal_count, month_baselined,
         source, expires_at, captured_at
       ) VALUES ('11111111', ?, 49570131, 1299273, 50869404, 49570131, 1299273, 0, 8, 128, 0, 0, 1, 'narwhal_api', '2027-01-13', ?)`
    ).run(curMonth, nowIso);
    const loginRes = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), zeroEnv, zCtx);
    const admCookie = `admin_session=${loginRes.headers.get("set-cookie").match(/admin_session=([^;]+)/)[1]}`;
    const admHtml = await (await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: admCookie } }), zeroEnv, zCtx)).text();
    assert.ok(admHtml.includes("48.51 MB"), "Admin card must display the 48.51 MB NIC snapshot");
    assert.ok(!admHtml.includes("0.01×"), "Admin card MUST NOT divide singbox_total_bytes=0 snapshot by live 3.73GB traffic into bogus 0.01x!");
    d1Zero.close();
  }

  // 23. Admin maintenance-node DIRECT IP bypass vs non-admin hidden-IP isolation
  {
    const nodesWithMaintOnly = [
      ...nodes,
      {
        id: "maint-hidden-vm",
        vm_id: "99887766",
        title: "🇩🇪 维护中-德国(暂停)",
        type: "hysteria2",
        server: "203.0.113.88",
        port: 43891,
        password: "adm_pw",
        sni: "bing.com",
        disabled: true
      }
    ];
    const maintEnv = { ...env, NODES_JSON: JSON.stringify(nodesWithMaintOnly) };
    const sbAdmMaint = await (await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${ADMIN_TOKEN}`), maintEnv, ctx)).text();
    const sbGlobAdmMaint = await (await worker.fetch(new Request(`https://sub.example.com/sing-box-global.json?token=${ADMIN_TOKEN}`), maintEnv, ctx)).text();
    const clAdmMaint = await (await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${ADMIN_TOKEN}`), maintEnv, ctx)).text();
    assert.ok(!sbAdmMaint.includes("🇩🇪 维护中-德国(暂停)"), "Disabled maintenance node must still be hidden from outbounds");
    assert.ok(sbAdmMaint.includes("203.0.113.88/32"), "Admin sing-box.json must exempt disabled maintenance node IPv4 /32 for SSH ops");
    assert.ok(sbGlobAdmMaint.includes("203.0.113.88/32"), "Admin sing-box-global.json must exempt disabled maintenance node IPv4 /32 for SSH ops");
    assert.ok(clAdmMaint.includes("IP-CIDR,203.0.113.88/32,DIRECT,no-resolve"), "Admin clash.yaml must exempt disabled maintenance node IPv4 /32 for SSH ops");

    const sbUserMaint = await (await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`), maintEnv, ctx)).text();
    const clUserMaint = await (await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${USER_TOKEN}`), maintEnv, ctx)).text();
    assert.ok(!sbUserMaint.includes("203.0.113.88"), "Non-admin sing-box.json MUST NOT leak disabled maintenance node IP");
    assert.ok(!clUserMaint.includes("203.0.113.88"), "Non-admin clash.yaml MUST NOT leak disabled maintenance node IP");
  }

  // 24. P0 Security: Revocation Fail-Closed, Cross-Isolate HEAD /admin Revocation, Storage-Error Write Guard & D1 CAS
  {
    const d1Sec = makeMockD1();
    const kvSec = makeMockKv();
    const secEnv = { ...env, PORTAL_KV: kvSec, PORTAL_DB: d1Sec, STORAGE_MODE: "d1_only", TOKEN_HASH_PEPPER: "s24-pepper" };
    const sCtx = makeCtx();

    const loginRes = await worker.fetch(new Request(`https://sub.example.com/admin?key=${ADMIN_KEY}`), secEnv, sCtx);
    const admCookie = `admin_session=${loginRes.headers.get("set-cookie").match(/admin_session=([^;]+)/)[1]}`;

    // Save custom announcement first
    const saveAnn = await worker.fetch(new Request("https://sub.example.com/admin/content", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ action: "save_announcement", title: "重要公告", level: "warn", content: "永不被故障清空的公告内容" })
    }), secEnv, sCtx);
    assert.equal(saveAnn.status, 200);

    // 24a. Simulate D1 read failure: write path MUST fail closed with 503 and NEVER overwrite existing site:content with defaults!
    const origPrep = d1Sec.prepare.bind(d1Sec);
    d1Sec.prepare = (sql) => {
      if (String(sql).includes("SELECT payload_json, updated_at FROM portal_kv_docs")) {
        return {
          bind: () => ({
            first: async () => { throw new Error("D1 transient I/O error"); },
            all: async () => { throw new Error("D1 transient I/O error"); },
            run: async () => { throw new Error("D1 transient I/O error"); }
          })
        };
      }
      return origPrep(sql);
    };
    const origConsoleErr = console.error;
    console.error = () => {};
    let failWrite, failAuth;
    try {
      failWrite = await worker.fetch(new Request("https://sub.example.com/admin/content", {
        method: "POST",
        headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1", "Content-Type": "application/json" },
        body: JSON.stringify({ action: "save_changelog_limit", changelog_limit: 5 })
      }), secEnv, sCtx);
      assert.equal(failWrite.status, 503, "Storage read error on write path MUST fail-closed with 503");

      // 24b. Clear revoke cache & simulate D1 read failure on admin:session_meta -> Fail-Closed 503 (never fallback to revoked_before_ms=0!)
      clearCachedAdminRevokedBeforeMs(secEnv);
      failAuth = await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: admCookie } }), secEnv, sCtx);
      assert.equal(failAuth.status, 503, "Admin revocation lookup failure MUST fail-closed with 503");
    } finally {
      console.error = origConsoleErr;
    }

    // Restore D1 and verify original announcement is 100% intact
    d1Sec.prepare = origPrep;
    const intactRow = d1Sec.sqlite.prepare("SELECT payload_json FROM portal_kv_docs WHERE doc_key = 'site:content'").get();
    assert.ok(intactRow && intactRow.payload_json.includes("永不被故障清空的公告内容"), "Stored site:content must remain completely intact after transient D1 error");

    // 24c. Cross-isolate HEAD /admin revocation: logout, clear local WeakMap cache, HEAD /admin MUST still return 404!
    const logoutRes = await worker.fetch(new Request("https://sub.example.com/admin/logout", {
      method: "POST",
      headers: { Cookie: admCookie, Origin: "https://sub.example.com", "X-Admin-Action": "1" }
    }), secEnv, sCtx);
    assert.equal(logoutRes.status, 200);
    clearCachedAdminRevokedBeforeMs(secEnv);
    const headCrossIsolate = await worker.fetch(new Request("https://sub.example.com/admin", {
      method: "HEAD",
      headers: { Cookie: admCookie }
    }), secEnv, sCtx);
    assert.equal(headCrossIsolate.status, 404, "Cross-isolate HEAD /admin with revoked cookie MUST return 404 after cache clear");

    // 24d. D1 CAS optimistic locking rejects stale expectedPrevUpdatedAt with DOC_CONFLICT
    const curRowMeta = d1Sec.sqlite.prepare("SELECT updated_at FROM portal_kv_docs WHERE doc_key = 'site:content'").get();
    let conflictThrown = false;
    try {
      await d1SavePortalDoc(d1Sec, "site:content", { stale: true }, new Date().toISOString(), "1999-01-01T00:00:00.000Z");
    } catch (e) {
      conflictThrown = e?.code === "DOC_CONFLICT";
    }
    assert.ok(conflictThrown, "d1SavePortalDoc must throw DOC_CONFLICT on mismatched expectedPrevUpdatedAt");
    assert.ok(curRowMeta && curRowMeta.updated_at);

    d1Sec.close();
  }

  // 25. D1 Heartbeat 16-slot A->B->A Dedup, Chunked >120 Token Audit, Cross-Month NIC Rollover/Expires/Throttle, Metrics >128 Guard
  {
    const d1Scale = makeMockD1();
    const scaleEnv = { ...env, PORTAL_DB: d1Scale, STORAGE_MODE: "d1_only", TOKEN_HASH_PEPPER: "s25-pepper" };
    const scCtx = makeCtx();
    const postM = async (nodeId, bodyObj) => {
      const ts = String(Math.floor(Date.now() / 1000));
      const raw = JSON.stringify(bodyObj);
      const sig = hmacHex(REPORT_SECRET, `${nodeId}.${ts}.${raw}`);
      return worker.fetch(new Request("https://sub.example.com/api/metrics", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Node-Id": nodeId, "X-Timestamp": ts, "X-Signature": sig },
        body: raw
      }), scaleEnv, scCtx);
    };

    // 25a. Heartbeat A -> B -> A replay dedup with ZERO rows in traffic_batches
    assert.equal((await (await postM("33333333", { node_id: "33333333", report_id: "hb_seq_A001", heartbeat: true, users: {} })).json()).duplicate, undefined);
    assert.equal((await (await postM("33333333", { node_id: "33333333", report_id: "hb_seq_B002", heartbeat: true, users: {} })).json()).duplicate, undefined);
    assert.equal((await (await postM("33333333", { node_id: "33333333", report_id: "hb_seq_A001", heartbeat: true, users: {} })).json()).duplicate, true, "A->B->A heartbeat replay must be deduplicated in D1");
    assert.equal(d1Scale.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_batches").get().c, 0, "Heartbeats must still insert 0 rows into traffic_batches");

    // 25b. Metrics batch >128 users rejected with 400
    const manyUsers = {};
    for (let i = 0; i < 130; i++) manyUsers[`u_${i}`] = { up: 100, down: 100 };
    const manyRes = await postM("33333333", { node_id: "33333333", report_id: "rid_too_many_01", users: manyUsers });
    assert.equal(manyRes.status, 400, "Metrics batch with >128 users must return 400");

    // 25c. Chunked d1LoadTokenAuditMaps handles 125 tokens cleanly without SQLite 100-var limit crash
    const manyTokens = Array.from({ length: 125 }, (_, i) => `tk_bulk_${String(i).padStart(4, "0")}`);
    await d1RecordAccess(d1Scale, "s25-pepper", manyTokens[124], {
      ip: "203.0.113.5", country: "JP", city: "Tokyo", ua: "SFW 1.14.9", pathname: "/sing-box.json",
      isSubEndpoint: true, isClientSubFetch: true, nowMs: Date.now(), nowIso: new Date().toISOString()
    });
    const [bulkStats, bulkSubs] = await d1LoadTokenAuditMaps(d1Scale, "s25-pepper", manyTokens);
    assert.equal(bulkStats.length, 125);
    assert.equal(bulkStats[124]?.count, 1);
    assert.ok(bulkSubs[124]?.last_sub_at);

    // 25d. Cross-month rollover (00:00~00:04 CST) anchors new-month NIC baseline at 0 and inherits expires_at; 20m throttle updates last_raw_in
    const decMs = Date.parse("2026-12-31T15:50:00.000Z"); // 2026-12-31 23:50 CST
    d1Scale.sqlite.prepare(
      `INSERT INTO node_nic_snapshots (node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes, raw_net_in_bytes, raw_net_out_bytes, singbox_total_bytes, boot_ts, bad_wal_count, month_baselined, source, expires_at, captured_at)
       VALUES ('33333333', '2026-12', 1000, 1000, 2000, 10000, 10000, 500, 1700000000, 0, 1, 'metrics_proc_net_dev', '2027-06-01', ?)`
    ).run(new Date(decMs).toISOString());
    d1Scale.sqlite.prepare(
      `INSERT INTO node_nic_baselines (node_id, month_key, base_in, base_out, carry_in, carry_out, last_raw_in, last_raw_out, boot_ts, updated_at)
       VALUES ('33333333', '2026-12', 9000, 9000, 0, 0, 10000, 10000, 1700000000, ?)`
    ).run(new Date(decMs).toISOString());

    const janRollMs = Date.parse("2026-12-31T16:02:00.000Z"); // 2027-01-01 00:02 CST (monthKey rolled back to 2026-12, curNowMonth=2027-01)
    await d1MergeExternalNicSnapshotFromReport(
      d1Scale, "33333333", { rx: 12000, tx: 13000, boot_ts: 1700000000 }, 500, "2026-12", new Date(janRollMs).toISOString(), janRollMs, true
    );
    const janSnap = d1Scale.sqlite.prepare("SELECT * FROM node_nic_snapshots WHERE node_id = '33333333' AND month_key = '2027-01'").get();
    assert.equal(janSnap.net_in_bytes, 0, "Midnight rollover must anchor new-month baseline at 0 instead of charging Dec final window");
    assert.equal(janSnap.expires_at, "2027-06-01", "New month NIC snapshot must inherit expires_at from prior month");

    // 5 minutes later (within 20m throttle): raw increases to 15000 -> last_raw_in must still advance to protect against mid-window reboot
    const jan5mMs = janRollMs + 5 * 60 * 1000;
    await d1MergeExternalNicSnapshotFromReport(
      d1Scale, "33333333", { rx: 15000, tx: 16000, boot_ts: 1700000000 }, 500, "2027-01", new Date(jan5mMs).toISOString(), jan5mMs, true
    );
    const blMid = d1Scale.sqlite.prepare("SELECT last_raw_in, last_raw_out FROM node_nic_baselines WHERE node_id = '33333333'").get();
    assert.equal(blMid.last_raw_in, 15000, "20m throttle hit must still advance last_raw_in in node_nic_baselines");

    d1Scale.close();
  }

  // 26. Cross-month Relay Pool (reset_day > 1): empty dailyMap must NOT fallback to monthly, pool clear preserves prior cycle days
  {
    const d1Pool = makeMockD1();
    const nowMs = Date.now();
    const curMonth = getCurrentMonthKey(nowMs);
    const todayCstDay = Number(new Date(nowMs + 8 * 3600 * 1000).getUTCDate());
    const resetDay = todayCstDay >= 2 ? todayCstDay : 15;
    const cycleStart = getBillingCycleStartDateKey(resetDay, nowMs);
    const poolsMeta = {
      pool_cycle: {
        label: "测试周期池",
        group: "🌐 周期池",
        entry_short_id: "11111111",
        quota_gb: 100,
        reset_day: resetDay,
        offset_bytes: 0,
        offset_month: "",
        exits: { hk: { title: "香港", region: "HK" } }
      }
    };
    const poolNodes = [
      ...nodes,
      { id: "hk_cyc", title: "🇭🇰 香港-周期池", type: "hysteria2", server: "198.51.100.10", port: 32194, password: "p", sni: "bing.com", group: "🌐 周期池", pool: "pool_cycle", vm_id: "11111111", cred_key: "11111111" }
    ];
    const poolEnv = {
      ...env,
      PORTAL_DB: d1Pool,
      STORAGE_MODE: "d1_only",
      NODES_JSON: JSON.stringify(poolNodes),
      RELAY_POOLS_META_JSON: JSON.stringify(poolsMeta)
    };
    // Insert monthly traffic from earlier in the month + daily traffic inside current cycle, then clear pool
    d1Pool.sqlite.prepare("INSERT INTO traffic_monthly_usage (node_id, month_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1.hk', 10000000000, 10000000000)").run(curMonth);
    d1Pool.sqlite.prepare("INSERT INTO traffic_daily_usage (node_id, day_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1.hk', 1000000000, 1000000000)").run(cycleStart);
    if (resetDay > 1 && todayCstDay >= 2) {
      const earlierDay = `${curMonth}-01`;
      if (earlierDay < cycleStart) {
        d1Pool.sqlite.prepare("INSERT INTO traffic_daily_usage (node_id, day_key, uid_key, up_bytes, down_bytes) VALUES ('11111111', ?, 'u1.hk', 500000000, 500000000)").run(earlierDay);
      }
    }
    await d1ResetTraffic(d1Pool, { targetUid: "__POOL_pool_cycle__", monthKey: curMonth, relayPoolsMeta: poolsMeta });
    const afterDailyCycle = d1Pool.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_daily_usage WHERE day_key >= ?").get(cycleStart).c;
    assert.equal(afterDailyCycle, 0, "Pool reset must delete current billing cycle daily rows");
    if (resetDay > 1 && todayCstDay >= 2 && `${curMonth}-01` < cycleStart) {
      const earlierKept = d1Pool.sqlite.prepare("SELECT COUNT(*) AS c FROM traffic_daily_usage WHERE day_key = ?").get(`${curMonth}-01`).c;
      assert.equal(earlierKept, 1, "Pool reset must NOT delete prior billing cycle days within the same calendar month");
    }
    const poolCtx = makeCtx();
    const clPoolYaml = await (await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${USER_TOKEN}`), poolEnv, poolCtx)).text();
    assert.ok(clPoolYaml.includes("100.0/100G"), "Cleared billing-cycle pool with empty daily rows must show 100.0/100G and NOT resurrect monthly bucket!");
    await poolCtx.flush();
    d1Pool.close();
  }

  // 27. Static Flora Assets Lazy-Loading, Subscription Hardening & Desktop UA Matrix
  {
    // 27a. /assets/flora.css & /assets/flora.js stealth 404 for unauth, 200 + immutable for auth, 0 KV writes
    assert.equal((await worker.fetch(new Request("https://sub.example.com/assets/flora.js"), env, ctx)).status, 404);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/assets/flora.css"), env, ctx)).status, 404);
    const fJsRes = await worker.fetch(new Request("https://sub.example.com/assets/flora.js", { headers: { Cookie: `sub_token=${USER_TOKEN}` } }), env, ctx);
    assert.equal(fJsRes.status, 200);
    assert.ok((fJsRes.headers.get("cache-control") || "").includes("immutable"));
    const fJsText = await fJsRes.text();
    assert.ok(fJsText.includes("initFloraMorphSystem") && fJsText.includes("webglcontextlost") && fJsText.includes("disposeRenderBackend"));
    const fCssRes = await worker.fetch(new Request("https://sub.example.com/assets/flora.css", { headers: { Cookie: `sub_token=${USER_TOKEN}` } }), env, ctx);
    assert.equal(fCssRes.status, 200);
    assert.ok((fCssRes.headers.get("cache-control") || "").includes("immutable"));

    // 27b. Classic frontpage payload is lean (<92KB incl. client download strip) and does not inline heavy WebGL runtime (~142KB); Flora SSR includes direct <link> + <script defer>
    const classicHtml = await (await worker.fetch(new Request("https://sub.example.com/", { headers: { Cookie: `sub_token=${USER_TOKEN}` } }), env, ctx)).text();
    assert.ok(Buffer.byteLength(classicHtml, "utf8") < 92000, `Classic HTML must stay lean (<92KB), got ${Buffer.byteLength(classicHtml, "utf8")}`);
    assert.ok(!classicHtml.includes('id="floraThemeCssLink"'), "Classic SSR must not eagerly load flora.css");
    assert.ok(classicHtml.includes("setupFloraLazyProxy"), "Classic SSR must include lightweight lazy loader stub");

    // 27c. Subscription hardening: unknown node type skipped, ports fallback, normalizeSingboxDuration >= 5s, Clash resolved IP rule, 198.18 excluded, desktop UA
    assert.equal(normalizeSingboxDuration("1ms", "60s"), "60s");
    assert.equal(normalizeSingboxDuration("3s", "60s"), "60s");
    assert.equal(normalizeSingboxDuration("30s", "60s"), "30s");
    assert.deepEqual(extractNodeDirectIpv4Cidrs([{ server: "198.18.0.1" }, { server: "198.19.1.2" }, { server: "198.51.100.10" }]), ["198.51.100.10/32"]);
    assert.equal(isDesktopSingboxRequest("sing-box/1.13.0"), false, "Generic sing-box/1.13.0 must remain false");
    assert.equal(isDesktopSingboxRequest("v2rayN/7.10"), true);
    assert.equal(isDesktopSingboxRequest("NekoBox/4.0 (Windows)"), true);
    assert.equal(isDesktopSingboxRequest("NekoBoxForAndroid/1.3"), false);
    assert.equal(getMonthDateBounds("2026-13"), null);
    assert.equal(getMonthDateBounds("2026-00"), null);

    const trickyNodes = [
      ...nodes,
      { id: "bad_type", title: "❓ 未知协议", type: "trojan", server: "203.0.113.77", port: 443, shared_cred: true },
      { id: "hy2_ports_only", title: "🇯🇵 仅跳跃端口", type: "hysteria2", server: "203.0.113.78", ports: "32194,36281", password: "pw", sni: "bing.com", shared_cred: true }
    ];
    const trickyEnv = { ...env, NODES_JSON: JSON.stringify(trickyNodes) };
    const sbTricky = JSON.parse(await (await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`), trickyEnv, ctx)).text());
    assert.ok(!sbTricky.outbounds.some(o => o.tag === "❓ 未知协议"), "Unknown protocol type must never be misrendered as VLESS");
    assert.ok(sbTricky.outbounds.some(o => o.tag === "🇯🇵 仅跳跃端口" && o.server_port === 32194), "Missing n.port must fallback to first port in n.ports");
    const clTricky = await (await worker.fetch(new Request(`https://sub.example.com/clash.yaml?token=${USER_TOKEN}`), trickyEnv, ctx)).text();
    assert.ok(!clTricky.includes("❓ 未知协议"), "Clash must skip unknown protocol type");
    assert.ok(clTricky.includes("port: 32194"), "Clash must fallback missing port to first port in ports");
    assert.ok(clTricky.includes("  - IP-CIDR,198.51.100.10/32,DIRECT\n"), "Clash must include resolved (non-no-resolve) node IP direct rule");
  }

  // 28. Client Download Streaming Proxy (Auth Stealth 404, Minor-Line Guard, Range Passthrough, Zero Storage Writes)
  {
    // 28a. Unauth / invalid target / wrong method guards
    assert.equal((await worker.fetch(new Request("https://sub.example.com/download/sing-box/win-x64"), env, ctx)).status, 404);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/download/sing-box/evil", {
      headers: { Cookie: `sub_token=${USER_TOKEN}` }
    }), env, ctx)).status, 404);
    assert.equal((await worker.fetch(new Request("https://sub.example.com/download/sing-box/win-x64", {
      method: "POST",
      headers: { Cookie: `sub_token=${USER_TOKEN}` }
    }), env, ctx)).status, 405);

    // 28b. Minor-line guard: 1.14.12 accepted, 1.15.0 guarded, beta rejected, network error fallback
    clearSingboxVersionCache();
    const vPatch = await resolveSingboxClientVersion({
      nowMs: 1000,
      bypassCache: true,
      fetchImpl: async () => new Response(null, {
        status: 302,
        headers: { Location: "https://github.com/SagerNet/sing-box/releases/tag/v1.14.12" }
      })
    });
    assert.equal(vPatch.version, "1.14.12");
    assert.equal(vPatch.source, "github_latest");
    assert.equal(vPatch.guarded, false);

    // Cached hit returns 1.14.12 without refetching
    let called = 0;
    const vCached = await resolveSingboxClientVersion({
      nowMs: 2000,
      fetchImpl: async () => { called++; throw new Error("should not fetch"); }
    });
    assert.equal(vCached.version, "1.14.12");
    assert.equal(called, 0);

    const vMinorBump = await resolveSingboxClientVersion({
      nowMs: 3000,
      bypassCache: true,
      fetchImpl: async () => new Response(null, {
        status: 302,
        headers: { Location: "https://github.com/SagerNet/sing-box/releases/tag/v1.15.0" }
      })
    });
    assert.equal(vMinorBump.version, "1.14.12");
    assert.equal(vMinorBump.source, "minor_guard_fallback");
    assert.equal(vMinorBump.guarded, true);
    assert.equal(vMinorBump.upstreamVersion, "1.15.0");

    const vBeta = await resolveSingboxClientVersion({
      nowMs: 4000,
      bypassCache: true,
      fetchImpl: async () => new Response(null, {
        status: 302,
        headers: { Location: "https://github.com/SagerNet/sing-box/releases/tag/v1.14.13-beta.1" }
      })
    });
    assert.equal(vBeta.version, "1.14.12");
    assert.equal(vBeta.source, "fallback");

    // 28c. Streaming download with Range header, HEAD, upstream 500 -> 502
    clearSingboxVersionCache();
    let seenRange = "";
    let seenUrl = "";
    const mockDlFetch = async (u, init) => {
      if (String(u).endsWith("/releases/latest")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://github.com/SagerNet/sing-box/releases/tag/v1.14.12" }
        });
      }
      seenUrl = String(u);
      seenRange = init?.headers?.Range || "";
      if (init?.method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: { "Content-Length": "123456", "Accept-Ranges": "bytes" }
        });
      }
      return new Response("0123456789abcdef", {
        status: 206,
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Range": "bytes 0-15/123456",
          "Accept-Ranges": "bytes"
        }
      });
    };
    const dlGet = await handleClientDownload(
      new Request("https://sub.example.com/download/sing-box/win-x64", { headers: { Range: "bytes=0-15" } }),
      new URL("https://sub.example.com/download/sing-box/win-x64"),
      { "X-Content-Type-Options": "nosniff" },
      { fetchImpl: mockDlFetch, nowMs: 10000 }
    );
    assert.equal(dlGet.status, 206);
    assert.equal(seenUrl, "https://github.com/SagerNet/sing-box/releases/download/v1.14.12/SFW-1.14.12-x64.exe");
    assert.equal(seenRange, "bytes=0-15");
    assert.equal(dlGet.headers.get("Content-Disposition"), 'attachment; filename="SFW-1.14.12-x64.exe"');
    assert.equal(dlGet.headers.get("Cache-Control"), "private, no-store");
    assert.equal(dlGet.headers.get("X-Singbox-Version"), "1.14.12");
    assert.equal(await dlGet.text(), "0123456789abcdef");

    const dlHead = await handleClientDownload(
      new Request("https://sub.example.com/download/sing-box/android-arm64", { method: "HEAD" }),
      new URL("https://sub.example.com/download/sing-box/android-arm64"),
      {},
      { fetchImpl: mockDlFetch, nowMs: 10001 }
    );
    assert.equal(dlHead.status, 200);
    assert.equal(await dlHead.text(), "");
    assert.equal(dlHead.headers.get("Content-Disposition"), 'attachment; filename="SFA-1.14.12-arm64-v8a.apk"');

    const dl502 = await handleClientDownload(
      new Request("https://sub.example.com/download/sing-box/win-x64"),
      new URL("https://sub.example.com/download/sing-box/win-x64"),
      {},
      { fetchImpl: async () => new Response("boom", { status: 500 }), nowMs: 10002 }
    );
    assert.equal(dl502.status, 502);
    assert.ok((await dl502.text()).includes("github.com/SagerNet/sing-box/releases/download/"));

    // 28d. Portal HTML renders download strip cleanly and stays compact
    clearSingboxVersionCache();
    const portalHtml = await (await worker.fetch(new Request("https://sub.example.com/", {
      headers: { Cookie: `sub_token=${USER_TOKEN}` }
    }), env, ctx)).text();
    assert.ok(portalHtml.includes("SFW-1.14.12-x64.exe") && portalHtml.includes("SFA-1.14.12-arm64-v8a.apk"));
    assert.ok(portalHtml.includes("/download/sing-box/win-x64") && portalHtml.includes("/download/sing-box/android-arm64"));
    assert.ok(portalHtml.includes("加速下载") && portalHtml.includes("GitHub 原链"));
    assert.ok(Buffer.byteLength(portalHtml, "utf8") < 92000, `Classic HTML must stay <92KB, got ${Buffer.byteLength(portalHtml, "utf8")}`);
  }

  // 29. Recent rolling NIC loss ratio (site:nic_delta_ref) + /admin rendering parity
  {
    const MB = 1024 * 1024;
    const mkNow = getCurrentMonthKey();
    const t0 = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
    const t1 = new Date().toISOString();
    const t2 = new Date(Date.now() + 24 * 3600 * 1000).toISOString();

    const r0 = updateNicDeltaRefEntry(null, mkNow, 1000 * MB, 400 * MB, t0);
    assert.equal(computeRecentLossRatio(r0, mkNow, 1000 * MB, 400 * MB, t0), null);
    const r1 = updateNicDeltaRefEntry(r0, mkNow, 1240 * MB, 500 * MB, t1);
    const calc1 = computeRecentLossRatio(r1, mkNow, 1240 * MB, 500 * MB, t1);
    assert.ok(calc1 && Math.abs(calc1.ratio - 1.2) < 0.01 && calc1.windowLabel === "2h");
    const r2 = updateNicDeltaRefEntry(r1, mkNow, 1480 * MB, 600 * MB, t2);
    assert.equal(r2.prev_at, t1);
    // Month rollover resets anchor
    const r3 = updateNicDeltaRefEntry(r2, "2099-01", 10 * MB, 4 * MB, t2);
    assert.equal(r3.prev_net, 10 * MB);

    const d1Delta = makeMockD1();
    const deltaEnv = {
      ...env,
      PORTAL_KV: null,
      PORTAL_DB: d1Delta,
      STORAGE_MODE: "d1_only"
    };
    const deltaCtx = makeCtx();
    await d1Delta.prepare(
      `INSERT INTO node_nic_snapshots (
        node_id, month_key, net_in_bytes, net_out_bytes, net_total_bytes,
        raw_net_in_bytes, raw_net_out_bytes, singbox_total_bytes,
        ram_used_mb, ram_total_mb, boot_ts, bad_wal_count, month_baselined,
        source, expires_at, captured_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 40, 128, 1, 0, 1, 'narwhal_api', '2027-01-10', ?)`
    ).bind("11111111", mkNow, 400 * MB, 1100 * MB, 1500 * MB, 400 * MB, 1100 * MB, 500 * MB, t1).run();
    await d1SavePortalDoc(d1Delta, NIC_DELTA_REF_DOC_KEY, {
      nodes: { "11111111": { month: mkNow, prev_net: 1260 * MB, prev_sb: 400 * MB, prev_at: t0, cur_net: 1500 * MB, cur_sb: 500 * MB, cur_at: t1 } },
      updated_at: t1
    }, t1);
    const admLogin = await worker.fetch(new Request(`https://sub.example.com/admin?key=${encodeURIComponent(ADMIN_KEY)}`), deltaEnv, deltaCtx);
    const admCk = (admLogin.headers.get("Set-Cookie") || "").split(";")[0];
    const admHtml = await (await worker.fetch(new Request("https://sub.example.com/admin", { headers: { Cookie: admCk } }), deltaEnv, deltaCtx)).text();
    assert.ok(admHtml.includes("月累计") && admHtml.includes("1.50×"), "Admin card must display monthly cumulative ratio");
    assert.ok(admHtml.includes("近2h") && admHtml.includes("1.20×"), "Admin card must display recent rolling delta ratio");
  }

  // 30. Client version update tip selector in /sing-box.json (SFW/SFA/SFM strict semver, harmless fallback, excluded platforms/global/server)
  {
    assert.equal(isSemverOlder("1.14.4", "1.14.11"), true);
    assert.equal(isSemverOlder("1.14.10", "1.14.11"), true);
    assert.equal(isSemverOlder("1.14.11", "1.14.11"), false);
    assert.equal(isSemverOlder("1.14.12", "1.14.11"), false);
    assert.equal(isSemverOlder("1.15.0", "1.14.11"), false);
    assert.equal(parseClientUpdateVersion("SFI/1.14.4"), null);
    assert.equal(parseClientUpdateVersion("SFL/1.14.4"), null);
    assert.equal(parseClientUpdateVersion("sing-box/1.14.4"), null);
    assert.equal(parseClientUpdateVersion("curl/8.0"), null);
    assert.deepEqual(buildClientUpdateTip("SFW/1.14.4 (sing-box 1.14.4)", "1.14.11")?.tag, "⬆️ 有可用更新 v1.14.11");
    assert.deepEqual(buildClientUpdateTip("SFA 1.14.9", "1.14.11")?.tag, "⬆️ 有可用更新 v1.14.11");
    assert.deepEqual(buildClientUpdateTip("SFM/1.14.8", "1.14.11")?.tag, "⬆️ 有可用更新 v1.14.11");
    assert.equal(buildClientUpdateTip("SFW/1.14.11", "1.14.11"), null);

    clearSingboxVersionCache();
    const oldRes = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
      headers: { "User-Agent": "SFW/1.14.4" }
    }), env, ctx);
    const oldJson = JSON.parse(await oldRes.text());
    const oldMain = oldJson.outbounds.find(o => o.tag === "🚀 节点选择");
    const tipTag = "⬆️ 有可用更新 v1.14.12";
    assert.equal(oldMain.outbounds[oldMain.outbounds.length - 1], tipTag, "Update tip selector must sit after direct");
    assert.equal(oldMain.outbounds[oldMain.outbounds.length - 2], "direct");
    const tipObj = oldJson.outbounds.find(o => o.tag === tipTag);
    assert.equal(tipObj.type, "selector");
    assert.ok(tipObj.outbounds.length > 0 && tipObj.outbounds.every(t => t !== "direct" && t !== "block"), "Tip selector must route to healthy nodes");
    assert.equal(oldMain.default, undefined, "Default selection logic must remain unchanged");

    for (const ua of ["SFW/1.14.12", "SFW/1.14.13", "SFI/1.14.4", "SFL/1.14.4", "sing-box/1.14.4", ""]) {
      const res = await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}`, {
        headers: ua ? { "User-Agent": ua } : {}
      }), env, ctx);
      const j = JSON.parse(await res.text());
      assert.ok(!j.outbounds.some(o => String(o.tag || "").includes("有可用更新")), `UA=${ua || "(empty)"} must NOT get update tip`);
    }

    const srvJson = JSON.parse(await (await worker.fetch(new Request(`https://sub.example.com/sing-box.json?token=${USER_TOKEN}&mode=server`, {
      headers: { "User-Agent": "SFW/1.14.4" }
    }), env, ctx)).text());
    assert.ok(!srvJson.outbounds.some(o => String(o.tag || "").includes("有可用更新")), "mode=server must NOT get update tip");

    const glbJson = JSON.parse(await (await worker.fetch(new Request(`https://sub.example.com/sing-box-global.json?token=${ADMIN_TOKEN}`, {
      headers: { "User-Agent": "SFW/1.14.4" }
    }), env, ctx)).text());
    assert.ok(!glbJson.outbounds.some(o => String(o.tag || "").includes("有可用更新")), "/sing-box-global.json must NOT get update tip");
  }

  // 31. Homepage GET / batches portal_kv_docs into 1 IN(...) query + 5s Isolate cache + write-through invalidation
  {
    const d1Batch = makeMockD1();
    await d1SavePortalDoc(d1Batch, "site:content", {
      announcement: { title: "初始公告", level: "info", content: "BATCH_CACHE_V1", updated_at: "2026-12-29T00:00:00.000Z" },
      changelog_limit: 4,
      changelogs: [],
      updated_at: "2026-12-29T00:00:00.000Z"
    });
    let docSelectCount = 0;
    const origPrepare = d1Batch.prepare.bind(d1Batch);
    d1Batch.prepare = (sql) => {
      if (/FROM\s+portal_kv_docs\b/i.test(String(sql || ""))) docSelectCount++;
      return origPrepare(sql);
    };
    const bEnv = { ...env, PORTAL_DB: d1Batch, STORAGE_MODE: "d1_only" };
    const bCtx = makeCtx();
    const homeReq = () => new Request("https://sub.example.com/", {
      headers: { Cookie: `sub_token=${USER_TOKEN}` }
    });

    const html1 = await (await worker.fetch(homeReq(), bEnv, bCtx)).text();
    assert.ok(html1.includes("BATCH_CACHE_V1"), "First GET / must render initial announcement");
    assert.equal(docSelectCount, 1, "First GET / must issue exactly 1 batched portal_kv_docs SELECT");

    const html2 = await (await worker.fetch(homeReq(), bEnv, bCtx)).text();
    assert.ok(html2.includes("BATCH_CACHE_V1"), "Cached GET / must preserve announcement");
    assert.equal(docSelectCount, 1, "Second GET / within 5s TTL must hit Isolate cache (0 extra SELECT)");

    await d1SavePortalDoc(d1Batch, "site:content", {
      announcement: { title: "更新公告", level: "success", content: "BATCH_CACHE_V2", updated_at: "2026-12-29T00:01:00.000Z" },
      changelog_limit: 4,
      changelogs: [],
      updated_at: "2026-12-29T00:01:00.000Z"
    });
    const html3 = await (await worker.fetch(homeReq(), bEnv, bCtx)).text();
    assert.ok(html3.includes("BATCH_CACHE_V2"), "Write must immediately invalidate cached portal doc");
    assert.equal(docSelectCount, 2, "GET / after write must re-fetch only the invalidated key in 1 SELECT");
  }

  console.log("[PASS] Worker runtime regression suite (31/31 incl. Fail-Closed revocation, D1 CAS, chunked IN, cross-month NIC/pool, Flora lazy assets, subscription hardening, client downloads, recent delta loss ratio, client update tip, batched portal doc cache) passed!");
}

try {
  await main();
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
