import json
import os
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.dirname(TESTS_DIR)
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import update_worker_portal as uwp


class TestPortalDeployAndValidation(unittest.TestCase):
    def test_topology_validation_matrix(self):
        good_node = {
            "title": "JP",
            "type": "hysteria2",
            "server": "198.51.100.10",
            "port": 32194,
            "singbox_ports": ["32194:32194"],
            "hop_interval": "60s",
        }
        uwp._validate_portal_topology(
            [good_node], "example.com", "sub.example.com",
            kv_id="0123456789abcdef0123456789abcdef",
            portal_direct_ips=["172.67.218.10"],
            ipv6_direct_hosts=["gpu-wan.example.com"],
            ipv6_direct_cidrs=["2408:8000::/20"],
        )
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([{**good_node, "type": "trojan"}], "example.com", "sub.example.com")
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([{**good_node, "port": True}], "example.com", "sub.example.com")
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([{**good_node, "port": 70000}], "example.com", "sub.example.com")
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([{**good_node, "title": "JP "}], "example.com", "sub.example.com")
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([good_node, {**good_node, "title": "US", "group": "JP"}], "example.com", "sub.example.com")
        with self.assertRaises(ValueError) as cm:
            uwp._validate_portal_topology([
                {**good_node, "title": "A", "detour": "B"},
                {**good_node, "title": "B", "detour": "C"},
                {**good_node, "title": "C", "detour": "A"},
            ], "example.com", "sub.example.com")
        self.assertIn("A -> B -> C -> A", str(cm.exception))
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([good_node], "example.com", "sub.example.com", kv_id="not-hex")
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([good_node], "example.com", "sub.example.com", ipv6_direct_cidrs=["192.168.1.0/24"])
        # D1 storage_mode requires valid UUID d1_db_id
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology(
                [good_node], "example.com", "sub.example.com",
                storage_mode="dual_write_d1_read", d1_db_id="",
            )
        uwp._validate_portal_topology(
            [good_node], "example.com", "sub.example.com",
            storage_mode="dual_write_d1_read", d1_db_id="00000000-0000-4000-8000-000000000001",
        )
        # Unbalanced single-sided Brutal limit must fail closed
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([{**good_node, "up_mbps": 20, "down_mbps": 0}], "example.com", "sub.example.com")
        # Whitelist token missing in accounts_map must fail closed
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology(
                [{**good_node, "password": "pw1"}], "example.com", "sub.example.com",
                whitelist_map={"tk_admin": "Admin", "tk_missing": "Bob"},
                accounts_map={"tk_admin": {"uid": "u_admin"}},
            )

    def test_build_vms_meta_short_id_collision(self):
        with self.assertRaises(ValueError):
            uwp._build_vms_meta_from_registry({
                "vms": {
                    "12345678-aaaa-0001": {"label": "A"},
                    "12345678-bbbb-0002": {"label": "B"},
                }
            })

    def test_build_worker_modules_defaults_fail_safe_and_multipart_format(self):
        modules = uwp.build_worker_modules(
            nodes=[{"title": "JP", "type": "hysteria2", "server": "1.2.3.4", "port": 443, "password": "SHOULD_NOT_LEAK"}],
            whitelist_map={"SUPER_SECRET_TOKEN": "Admin"},
            admin_key="SUPER_SECRET_ADMIN",
            report_secret="SUPER_SECRET_REPORT",
        )
        self.assertIn("index.js", modules)
        self.assertIn("build_env.js", modules)
        self.assertIn("subs/singbox.js", modules)
        joined = "\n".join(modules.values())
        for secret in ("SHOULD_NOT_LEAK", "SUPER_SECRET_TOKEN", "SUPER_SECRET_ADMIN", "SUPER_SECRET_REPORT"):
            self.assertNotIn(secret, joined)

        payload = uwp._build_multipart_payload({"main_module": "index.js"}, modules, "B123")
        text = payload.decode("utf-8")
        self.assertIn('name="index.js"; filename="index.js"', text)
        self.assertIn('name="subs/singbox.js"; filename="subs/singbox.js"', text)
        self.assertIn("Content-Type: application/javascript+module", text)

    def test_update_portal_admin_key_mismatch_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            reg_path = os.path.join(td, "reg.json")
            with open(reg_path, "w", encoding="utf-8") as f:
                json.dump({
                    "admin_key": "old-key",
                    "nodes": [{"title": "JP", "type": "hysteria2", "server": "1.2.3.4", "port": 443}],
                    "whitelist": {"tk1": "Admin"},
                    "accounts": {"tk1": {"uid": "u_admin"}},
                    "vms": {},
                }, f)
            with mock.patch.object(uwp, "DEFAULT_ADMIN_KEY", "new-env-key"), \
                 mock.patch.object(uwp, "DEFAULT_REPORT_SECRET", "rep-secret"):
                with self.assertRaises(RuntimeError) as cm:
                    uwp.update_portal(registry_path=reg_path, dry_run=True, skip_tests=True)
                self.assertIn("Fail-Closed", str(cm.exception))

    def test_merge_nic_snapshot_preserves_bad_wal_without_check_health(self):
        from narwhal_core.audit import _merge_nic_snapshot, _resolve_effective_bad_wal

        prev_snap = {
            "month": "2026-12",
            "nodes": {
                "11111111": {
                    "net_in_bytes": 100,
                    "net_out_bytes": 200,
                    "net_total_bytes": 300,
                    "bad_wal_count": 2,
                    "captured_at": "2026-12-11T08:00:00Z",
                }
            },
        }
        # 1) 节点心跳上报 bad_wal_count=3 (09:00 > 08:00)，默认 audit 未加 --check-health (vm_nic_map 无 bad_wal_count)
        merged1 = _merge_nic_snapshot(
            prev_snap=prev_snap,
            current_vm_nic_map={"11111111": {"net_in_bytes": 150, "net_out_bytes": 250, "net_total_bytes": 400, "source": "narwhal_api"}},
            node_sb_totals={"11111111": 350},
            month_key="2026-12",
            now_iso="2026-12-11T09:30:00Z",
            node_records={"11111111": {"bad_wal_count": 3, "last_heartbeat_at": "2026-12-11T09:00:00Z"}},
        )
        self.assertEqual(merged1["nodes"]["11111111"]["bad_wal_count"], 3)
        self.assertEqual(merged1["nodes"]["11111111"]["source"], "narwhal_api")

        # 2) 节点修复坏账后新心跳上报 bad_wal_count=0 (10:00 > 09:30)，默认 audit 随之自动消警归零
        merged2 = _merge_nic_snapshot(
            prev_snap=merged1,
            current_vm_nic_map={"11111111": {"net_in_bytes": 180, "net_out_bytes": 280, "net_total_bytes": 460, "source": "narwhal_api"}},
            node_sb_totals={"11111111": 400},
            month_key="2026-12",
            now_iso="2026-12-11T10:05:00Z",
            node_records={"11111111": {"bad_wal_count": 0, "last_heartbeat_at": "2026-12-11T10:00:00Z"}},
        )
        self.assertEqual(merged2["nodes"]["11111111"]["bad_wal_count"], 0)
        self.assertEqual(_resolve_effective_bad_wal({"bad_wal_count": 4, "last_heartbeat_at": "2026-12-11T11:00:00Z"}, merged2["nodes"]["11111111"]), 4)

    def test_audit_ssh_nic_cgroup_ram_clamping(self):
        from narwhal_core import audit as audit_mod

        fake_out = "\n".join([
            "1000 2000",
            "MEM 65536000 32768000",
            "BOOT 1700000000",
            "WAL 0 0",
            "CG 26214400 134217728 0 25165824",
            "SB 1 999 30720 18432",
            "LOG 10240",
        ])
        fake_client = mock.MagicMock()
        with mock.patch.object(audit_mod, "connect_ssh", return_value=fake_client), \
             mock.patch.object(audit_mod, "_ssh_exec", return_value=(0, fake_out, "")):
            snap = audit_mod._collect_ssh_nic_snapshot("203.0.113.10", 23608)
        self.assertEqual(snap["ram_total_mb"], 128)
        self.assertEqual(snap["ram_used_mb"], 24)

    def test_deploy_triad_node_blocks_external_provider_before_api_call(self):
        from narwhal_core import provision_openrc as porc

        fake_reg = {
            "vms": {
                "33333333-0000-4000-8000-000000000001": {
                    "label": "🇫🇷 法国",
                    "provider": "generic-systemd",
                    "init_system": "systemd",
                    "host": "203.0.113.10",
                }
            },
            "nodes": [],
        }
        with mock.patch.object(porc, "load_registry", return_value=fake_reg), \
             mock.patch.object(porc, "fetch_vm_info") as mock_fetch:
            with self.assertRaises(RuntimeError) as cm:
                porc.deploy_triad_node("33333333", api_key="dummy")
            self.assertIn("sync-users", str(cm.exception))
            mock_fetch.assert_not_called()

    def test_disabled_node_topology_guard_and_migrate_d1_only_guard(self):
        import migrate_kv_to_d1 as mig

        base_jp = {"title": "JP", "type": "hysteria2", "server": "198.51.100.10", "port": 43891}
        dis_fr = {"title": "FR-Direct", "type": "hysteria2", "server": "203.0.113.10", "port": 23609, "disabled": True}
        chain_ok = {"title": "FR-via-JP", "type": "vless", "server": "203.0.113.10", "port": 23618, "detour": "JP"}
        # Valid when chain detours via active JP while FR-Direct is disabled
        uwp._validate_portal_topology([base_jp, dis_fr, chain_ok], "example.com", "sub.example.com")

        # Must fail closed if an active chain node detours via a disabled parent node
        chain_bad = {**chain_ok, "detour": "FR-Direct"}
        with self.assertRaises(ValueError) as cm:
            uwp._validate_portal_topology([base_jp, dis_fr, chain_bad], "example.com", "sub.example.com")
        self.assertIn("disabled", str(cm.exception))

        # Must fail closed if ALL nodes are disabled
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology([dis_fr], "example.com", "sub.example.com")

        # migrate_kv_to_d1 must fail closed in d1_only mode unless dry_run=True or allow_d1_only=True
        with mock.patch.object(uwp, "D1_DB_ID", "00000000-0000-4000-8000-000000000001"), \
             mock.patch.object(uwp, "STORAGE_MODE", "d1_only"):
            with self.assertRaises(RuntimeError) as cm_mig:
                mig.migrate(dry_run=False, allow_d1_only=False)
            self.assertIn("d1_only", str(cm_mig.exception))

        # Admin token missing from accounts_map must NOT be silently exempted
        with self.assertRaises(ValueError):
            uwp._validate_portal_topology(
                [base_jp],
                "example.com",
                "sub.example.com",
                whitelist_map={"tk_admin_missing": "管理员"},
                accounts_map={},
            )


    def test_portal_ips_selection_diversity_and_fail_closed(self):
        from narwhal_core import portal_ips

        fake_map = {
            "162.159.137.42": {"ip": "162.159.137.42", "ok": True, "avg_ms": 1100, "max_ms": 1200, "codes": [404, 404], "colo": "LHR", "icon": "🟢"},
            "162.159.136.42": {"ip": "162.159.136.42", "ok": True, "avg_ms": 1150, "max_ms": 1250, "codes": [404, 404], "colo": "LHR", "icon": "🟢"},
            "172.66.43.10": {"ip": "172.66.43.10", "ok": True, "avg_ms": 1200, "max_ms": 1300, "codes": [404, 404], "colo": "SEA", "icon": "🟢"},
            "172.64.155.1": {"ip": "172.64.155.1", "ok": True, "avg_ms": 1300, "max_ms": 1400, "codes": [404, 404], "colo": "HKG", "icon": "🟢"},
            "104.16.132.229": {"ip": "104.16.132.229", "ok": False, "avg_ms": 900, "max_ms": 950, "codes": [403, 403], "colo": "LAX", "icon": "🔴"},
        }
        selected, _ = portal_ips.select_best_portal_ips(
            candidates=list(fake_map.keys()),
            count=3,
            rounds=2,
            hostname="sub.example.com",
            probe_fn=lambda ip: fake_map[ip],
        )
        # Must exclude 403 and pick distinct /16 & colo (skip 162.159.136.42 despite being faster than SEA/HKG)
        self.assertEqual([r["ip"] for r in selected], ["162.159.137.42", "172.66.43.10", "172.64.155.1"])

        # Fail-Closed when fewer than 3 healthy IPs exist
        with self.assertRaises(RuntimeError):
            portal_ips.select_best_portal_ips(
                candidates=["162.159.137.42", "104.16.132.229"],
                count=3,
                rounds=2,
                hostname="sub.example.com",
                probe_fn=lambda ip: fake_map[ip],
            )

    def test_portal_ips_proxied_egress_guard(self):
        import io
        from contextlib import redirect_stdout
        from narwhal_core import portal_ips

        self.assertTrue(portal_ips.is_proxied_egress("US"))
        self.assertTrue(portal_ips.is_proxied_egress("hk"))
        self.assertFalse(portal_ips.is_proxied_egress("CN"))
        self.assertFalse(portal_ips.is_proxied_egress(""))

        # --apply under non-CN egress without --allow-proxied must Fail-Closed (rc=2)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = portal_ips.refresh_portal_direct_ips(
                apply=True,
                count=3,
                rounds=1,
                allow_proxied=False,
                egress_probe_fn=lambda: ("198.51.100.20", "US"),
            )
        self.assertEqual(rc, 2)
        self.assertIn("Fail-Closed", buf.getvalue())
        self.assertIn("US", buf.getvalue())

    def test_nic_delta_ref_rolling_and_recent_ratio(self):
        from narwhal_core import audit

        mb = 1024 * 1024
        # Initial anchor -> ratio is None (zero delta)
        e0 = audit._update_nic_delta_ref_entry(None, "2026-12", 1000 * mb, 400 * mb, "2026-12-23T06:00:00Z")
        self.assertIsNone(audit._compute_recent_loss_ratio(e0, "2026-12", 1000 * mb, 400 * mb, "2026-12-23T06:00:00Z"))

        # +2h, Δsb=100MB, Δnic=240MB -> 1.20x
        e1 = audit._update_nic_delta_ref_entry(e0, "2026-12", 1240 * mb, 500 * mb, "2026-12-23T08:00:00Z")
        self.assertEqual(e1["prev_at"], "2026-12-23T06:00:00Z")
        res1 = audit._compute_recent_loss_ratio(e1, "2026-12", 1240 * mb, 500 * mb, "2026-12-23T08:00:00Z")
        self.assertIsNotNone(res1)
        self.assertAlmostEqual(res1[0], 1.20, places=2)
        self.assertEqual(res1[1], "2h")

        # +26h -> prev rolls to e1.cur (08:00)
        e2 = audit._update_nic_delta_ref_entry(e1, "2026-12", 1480 * mb, 600 * mb, "2026-12-24T08:00:00Z")
        self.assertEqual(e2["prev_at"], "2026-12-23T08:00:00Z")
        res2 = audit._compute_recent_loss_ratio(e2, "2026-12", 1480 * mb, 600 * mb, "2026-12-24T08:00:00Z")
        self.assertIsNotNone(res2)
        self.assertAlmostEqual(res2[0], 1.20, places=2)
        self.assertEqual(res2[1], "24h")

        # Month rollover resets anchor cleanly
        e3 = audit._update_nic_delta_ref_entry(e2, "2027-01", 20 * mb, 8 * mb, "2027-01-01T00:30:00Z")
        self.assertEqual(e3["prev_net"], 20 * mb)
        self.assertEqual(e3["month"], "2027-01")

    def test_audit_ssh_health_parses_snmp_lognoise_and_zombie(self):
        from narwhal_core import audit

        fake_out = "\n".join([
            "NET 1000 2000",
            "MEM 131072 102400",
            "BOOT 1700000000",
            "WAL 0 0",
            "CG 69419008 max 0 16465920",
            "SB 1 12267 31056 13716",
            "LOG 506827",
            "LOGERR 516",
            "LOGNOISE 412",
            "SNMP 239636 739048 248 0",
            "ZOMBIE 2 16002,16004",
        ])
        mock_ssh = mock.MagicMock()
        with (
            mock.patch.object(audit, "connect_ssh", return_value=mock_ssh),
            mock.patch.object(audit, "_ssh_exec", return_value=(0, fake_out, "")),
        ):
            snap = audit._collect_ssh_nic_snapshot("198.51.100.10", 55791, ram_total_fallback=128)
        h = snap["_health"]
        self.assertEqual(h["log_real_err_count"], 516)
        self.assertEqual(h["log_noise_count"], 412)
        self.assertEqual(h["snmp_reasm_fails"], 239636)
        self.assertEqual(h["snmp_reasm_reqds"], 739048)
        self.assertEqual(h["snmp_udp_rcv_err"], 248)
        self.assertEqual(h["snmp_udp_snd_err"], 0)
        self.assertEqual(h["zombie_nc_count"], 2)
        self.assertEqual(h["zombie_nc_pids"], "16002,16004")


if __name__ == "__main__":
    unittest.main()
