import io
import json
import os
import socket
import ssl
import sys
import unittest
import urllib.request
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.dirname(TESTS_DIR)
SKILLS_ROOT = os.path.dirname(os.path.dirname(SCRIPTS_DIR))
for _p in (SKILLS_ROOT, SCRIPTS_DIR, os.path.join(SKILLS_ROOT, "free-vps-ops", "scripts")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import common_env
import narwhal_cli


class TestCommonEnv(unittest.TestCase):
    def test_format_env_value_quotes_and_errors(self):
        self.assertEqual(common_env._format_env_value("plain123"), "plain123")
        self.assertEqual(common_env._format_env_value(" leading"), '" leading"')
        self.assertEqual(common_env._format_env_value("has'single "), '"has\'single "')
        self.assertEqual(common_env._format_env_value('has"double '), "'has\"double '")
        with self.assertRaises(ValueError):
            common_env._format_env_value(" both ' and \" ")
        with self.assertRaises(ValueError):
            common_env._format_env_value("line1\nline2")

    def test_is_non_retryable_write_exc_fail_closed_whitelist(self):
        # Pre-connect failures are safe to retry on fallback proxy channel
        self.assertFalse(common_env.is_non_retryable_write_exc(ConnectionRefusedError("refused")))
        self.assertFalse(common_env.is_non_retryable_write_exc(socket.gaierror("dns fail")))
        # Mid-flight / ambiguous failures must fail closed (never replay POST/DELETE)
        self.assertTrue(common_env.is_non_retryable_write_exc(ssl.SSLEOFError("eof after send")))
        self.assertTrue(common_env.is_non_retryable_write_exc(ConnectionAbortedError("aborted")))
        self.assertTrue(common_env.is_non_retryable_write_exc(TimeoutError("read timed out")))
        self.assertTrue(common_env.is_non_retryable_write_exc(RuntimeError("unexpected transport drop")))

    def test_http_request_with_fallback_preserves_long_poll_timeout(self):
        captured_timeouts = []

        class _FakeResp:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self):
                return b'{"ok":true}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeOpener:
            def open(self, req, timeout=None):
                captured_timeouts.append(timeout)
                return _FakeResp()

        with mock.patch.dict(sys.modules, {"requests": None}), \
             mock.patch.object(common_env, "iter_proxy_channels", return_value=[("direct", None, {}, True, False)]), \
             mock.patch.object(urllib.request, "build_opener", return_value=_FakeOpener()):
            status, _, _, _ = common_env.http_request_with_fallback(
                "https://app.liveterminal.ai/mcp",
                method="POST",
                data=b"{}",
                timeout=120,
                direct_timeout=120,
            )
        self.assertEqual(status, 200)
        self.assertEqual(captured_timeouts, [120])


class TestNarwhalCli(unittest.TestCase):
    def test_sanitize_vm_detail_masks_secrets(self):
        raw = {
            "id": "vm-1",
            "credentials": {"username": "root", "password": "super-secret-password"},
            "nested": [{"api_key": "k1234567890", "safe": "ok"}],
        }
        masked = narwhal_cli._sanitize_vm_detail(raw)
        self.assertNotIn("super-secret-password", json.dumps(masked))
        self.assertNotIn("k1234567890", json.dumps(masked))
        self.assertEqual(masked["nested"][0]["safe"], "ok")
        self.assertEqual(masked["credentials"]["username"], "root")

    def test_api_request_lowercase_content_type_bad_json(self):
        fake_resp = (200, "", {"content-type": "application/json; charset=utf-8"}, b'{"broken":')
        with mock.patch.object(narwhal_cli, "get_secret", return_value="fake-test-api-key"), \
             mock.patch.object(narwhal_cli, "http_request_with_fallback", return_value=fake_resp):
            res = narwhal_cli.api_request("/vms", "GET")
        self.assertTrue(res.get("error"))
        self.assertIn("非法 JSON", res.get("msg", ""))

    def test_format_timestamp_explicit_cst_timezone(self):
        # 2026-12-01 00:00:00 UTC == 2026-12-01 08:00:00 CST (UTC+8)
        self.assertEqual(narwhal_cli.format_timestamp(1796083200), "2026-12-01 08:00:00")
        self.assertEqual(narwhal_cli.format_timestamp(None), "N/A")

    def test_cli_resolves_short_vm_id_and_blocks_external_provider(self):
        from narwhal_core import registry

        fake_reg = {
            "vms": {
                "11111111-81af-49e8-89de-9623a1e4fbd7": {"label": "🇯🇵 日本", "provider": "narwhal"},
                "33333333-a4b6-4db5-a315-1e1638a8e7c5": {"label": "🇫🇷 法国", "provider": "generic-systemd"},
                "7fe06158-c647-40f6-a763-f343b6fe5478": {"label": "🇨🇳 华为", "provider": "huaweicloud"},
            }
        }
        with mock.patch.object(registry, "load_registry", return_value=fake_reg), \
             mock.patch.object(narwhal_cli, "api_request") as m_api:
            resolved = narwhal_cli._resolve_narwhal_cli_vm_id("11111111")
            self.assertEqual(resolved, "11111111-81af-49e8-89de-9623a1e4fbd7")
            m_api.assert_not_called()

            with self.assertRaises(RuntimeError) as cm:
                narwhal_cli._resolve_narwhal_cli_vm_id("33333333")
            self.assertIn("外部联管节点", str(cm.exception))
            self.assertNotIn("vps_cli.py generic-systemd", str(cm.exception))
            self.assertIn("对应厂商控制台", str(cm.exception))

            with mock.patch("os.path.isfile", return_value=True):
                with self.assertRaises(RuntimeError) as cm2:
                    narwhal_cli._resolve_narwhal_cli_vm_id("7fe06158")
            self.assertIn("外部联管节点", str(cm2.exception))
            self.assertIn("vps_cli.py huaweicloud", str(cm2.exception))
            m_api.assert_not_called()


class TestUaCakeAndFacadeCli(unittest.TestCase):
    def test_is_proxy_client_ua_parity_matrix(self):
        from narwhal_core.constants import is_proxy_client_ua

        for ua in (
            "v2rayNG/1.8.19",
            "v2rayA/2.2.5",
            "v2rayN/6.45",
            "V2Box 1.0",
            "HomeProxy/1.0",
            "OpenClash/0.46",
            "PassWall/4.7",
            "Streisand/1.6",
            "SFA 1.14.6 (sing-box 1.14.6)",
        ):
            self.assertTrue(is_proxy_client_ua(ua), f"Expected True for {ua}")
        for ua in (
            "Narwhal-MultiModCheck/1.0",
            "Narwhal-/1.0",
            "curl",
            "curl/8.5.0",
            "wget",
            "wget/1.21",
            "okhttp/4.12.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "unknown",
            "",
        ):
            self.assertFalse(is_proxy_client_ua(ua), f"Expected False for {ua}")

    def test_format_cake_health_tag_no_false_positive_on_historical_drops(self):
        from narwhal_core.audit import _format_cake_health_tag

        calm = _format_cake_health_tag({
            "cake_sent_pkts": 111_000_000,
            "cake_dropped": 9_879_854,
            "cake_mem_kb": 2080,
            "cake_drop_delta": 0,
            "cake_backlog_pkts": 0,
        })
        self.assertTrue(calm.startswith("CAKE 实时0丢包"))
        self.assertNotIn("⚠️", calm)

        dropping = _format_cake_health_tag({
            "cake_sent_pkts": 111_000_000,
            "cake_dropped": 9_879_860,
            "cake_mem_kb": 2080,
            "cake_drop_delta": 6,
            "cake_backlog_pkts": 12,
        })
        self.assertTrue(dropping.startswith("⚠️ CAKE 实时丢包+6/s"))

    def test_deploy_node_cli_forwards_hot_deploy_flags(self):
        import deploy_node

        with mock.patch.object(sys, "argv", ["deploy_node.py", "--sync-users", "--portal-only"]), \
             mock.patch.object(deploy_node, "sync_all_nodes_users", return_value=True) as m_sync:
            with self.assertRaises(SystemExit) as cm:
                deploy_node.main()
            self.assertEqual(cm.exception.code, 0)
            m_sync.assert_called_once_with(
                skip_active=False,
                skip_chain_entries=False,
                allow_self_restart=False,
                allow_chain_entries=False,
                hot_only=False,
                portal_only=True,
                force_restart=False,
                skip_binary_upgrade=False,
            )

        with mock.patch.object(sys, "argv", ["deploy_node.py", "--sync-users", "--skip-binary-upgrade"]), \
             mock.patch.object(deploy_node, "sync_all_nodes_users", return_value=True) as m_sync_skip:
            with self.assertRaises(SystemExit) as cm_skip:
                deploy_node.main()
            self.assertEqual(cm_skip.exception.code, 0)
            self.assertTrue(m_sync_skip.call_args.kwargs["skip_binary_upgrade"])

        with mock.patch.object(sys, "argv", ["deploy_node.py", "--sync-users", "--no-restart"]), \
             mock.patch.object(deploy_node, "sync_all_nodes_users", return_value=True) as m_sync2:
            with self.assertRaises(SystemExit) as cm2:
                deploy_node.main()
            self.assertEqual(cm2.exception.code, 0)
            self.assertTrue(m_sync2.call_args.kwargs["hot_only"])

        with mock.patch.object(sys, "argv", ["deploy_node.py", "11111111", "--force-restart", "--enable-anytls"]), \
             mock.patch.object(deploy_node, "deploy_triad_node", return_value=True) as m_dep:
            with self.assertRaises(SystemExit) as cm3:
                deploy_node.main()
            self.assertEqual(cm3.exception.code, 0)
            self.assertTrue(m_dep.call_args.kwargs["force_restart"])
            self.assertTrue(m_dep.call_args.kwargs["enable_anytls"])

    def test_anytls_server_config_and_unsubscribe_guard(self):
        import deploy_node
        import narwhal_cli

        cfg = deploy_node._build_vm_singbox_config(
            hy2_users=[{"name": "u_admin", "password": "p1"}, {"name": "u_1", "password": "p2"}],
            vless_users=[],
            stat_users=["u_admin", "u_1"],
            srv_mbps=100,
            hy2_sni="bing.com",
            cert_path="/etc/sing-box/hy2_server.crt",
            key_path="/etc/sing-box/hy2_server.key",
            need_anytls=True,
            anytls_listen_port=8444,
        )
        inb_by_tag = {i["tag"]: i for i in cfg["inbounds"]}
        self.assertIn("anytls-in", inb_by_tag)
        self.assertIn("anytls-in", cfg["experimental"]["v2ray_api"]["stats"]["inbounds"])
        self.assertEqual(inb_by_tag["anytls-in"]["type"], "anytls")
        self.assertEqual(inb_by_tag["anytls-in"]["listen_port"], 8444)
        self.assertEqual(len(inb_by_tag["anytls-in"]["users"]), 2)
        self.assertEqual(deploy_node._format_anytls_backup_title("🇺🇸 美西"), "🇺🇸 备用-美西TCP")

        any_link = deploy_node.format_node_link({
            "title": "🇺🇸 备用-美西TCP",
            "type": "anytls",
            "server": "166.0.1.2",
            "port": 45678,
            "password": "secret_password_123",
            "sni": "bing.com",
            "cert_sha256": "deadbeef" * 8,
        }, mask_secrets=False)
        self.assertTrue(any_link.startswith("anytls://secret_password_123@166.0.1.2:45678?sni=bing.com&fp=chrome&insecure=0&pinSHA256="))

        # unsubscribe without --yes must fail closed immediately
        import io
        from contextlib import redirect_stderr
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_no_yes = narwhal_cli.cmd_unsubscribe(SimpleNamespace(vm_id="55555555", yes=False, api_key="k"))
        self.assertEqual(rc_no_yes, 1)
        self.assertIn("--yes", err_buf.getvalue())

    def test_market_filters_udp_sni_traps_and_unsubscribe_five_step_loop(self):
        import deploy_node
        import diff_kv_d1

        fake_plans = {
            "code": 0,
            "data": {
                "plans": [
                    {"id": "p-udp-ban", "name": "Trap1", "machine_region": "US", "price_monthly": 0.3, "ram_mb": 256, "monthly_traffic_gb": 5000, "remaining": 5, "sold_out": False, "machine_description": "便宜大碗，禁止UDP"},
                    {"id": "p-sni-lock", "name": "Trap2", "machine_region": "US", "price_monthly": 0.3, "ram_mb": 256, "monthly_traffic_gb": 5000, "remaining": 5, "sold_out": False, "description": "仅限白名单SNI"},
                    {"id": "p-small-ram", "name": "Tiny", "machine_region": "US", "price_monthly": 0.3, "ram_mb": 96, "monthly_traffic_gb": 5000, "remaining": 5, "sold_out": False, "machine_description": "正常直连"},
                    {"id": "p-good", "name": "Good128", "machine_region": "US", "price_monthly": 0.5, "ram_mb": 128, "monthly_traffic_gb": 10000, "remaining": 3, "sold_out": False, "allow_full_refund": True, "machine_description": "三网优化直连"},
                ]
            },
        }
        buf = io.StringIO()
        with mock.patch.object(narwhal_cli, "api_request", return_value=fake_plans), redirect_stdout(buf):
            rc_m = narwhal_cli.cmd_market(SimpleNamespace(
                api_key="k", in_stock=True, max_price=0.5, region="US",
                min_ram=128, min_traffic=2000, safe_only=True, limit=15,
            ))
        out_m = buf.getvalue()
        self.assertEqual(rc_m, 0)
        self.assertIn("p-good", out_m)
        self.assertIn("支持早期全额退", out_m)
        self.assertNotIn("p-udp-ban", out_m)
        self.assertNotIn("p-sni-lock", out_m)
        self.assertNotIn("p-small-ram", out_m)

        # unsubscribe 5-step loop: if DELETE fails, local registry MUST NOT be purged!
        full_vid = "55555555-b316-4ecd-928a-847d99946837"
        with mock.patch.object(narwhal_cli, "_resolve_narwhal_cli_vm_id", return_value=full_vid), \
             mock.patch.object(deploy_node, "load_registry", return_value={"vms": {full_vid: {"host": "93.184.216.81", "ssh_port": 31244}}}), \
             mock.patch.object(deploy_node, "guard_against_self_disconnect"), \
             mock.patch.object(deploy_node, "purge_retired_vm_from_registry") as m_purge_reg, \
             mock.patch.object(narwhal_cli, "api_request", side_effect=[
                 {"code": 0, "data": {"machine_entry_host": "93.184.216.81", "machine_name": "OldUSW"}},
                 {"code": 0, "data": {"refund_amount": 0.25}},
                 {"error": True, "http_code": 500, "msg": "backend error"},
             ]):
            rc_fail = narwhal_cli.cmd_unsubscribe(SimpleNamespace(
                vm_id="55555555", yes=True, api_key="k", skip_flush=True,
            ))
        self.assertEqual(rc_fail, 1)
        m_purge_reg.assert_not_called()

        # When DELETE succeeds, all 5 steps execute cleanly
        fake_ssh = mock.MagicMock()
        with mock.patch.object(narwhal_cli, "_resolve_narwhal_cli_vm_id", return_value=full_vid), \
             mock.patch.object(deploy_node, "load_registry", return_value={"vms": {full_vid: {"host": "93.184.216.81", "ssh_port": 31244}}}), \
             mock.patch.object(deploy_node, "guard_against_self_disconnect"), \
             mock.patch.object(deploy_node, "connect_ssh", return_value=fake_ssh) as m_ssh, \
             mock.patch.object(deploy_node, "_ssh_exec", return_value=(0, "", "")), \
             mock.patch.object(deploy_node, "purge_retired_vm_from_registry", return_value={
                 "removed_vms": ["OldUSW"], "removed_nodes": ["🇺🇸 优选-美西"], "removed_pools": [],
                 "host_ip": "93.184.216.81", "ssh_port": 31244, "shared_host_ip_in_use": False,
                 "active_nodes_remaining": 2, "reg": {"nodes": [{"title": "JP"}]},
             }) as m_purge_ok, \
             mock.patch.object(deploy_node, "remove_known_host_entries", return_value=1) as m_kh, \
             mock.patch.object(deploy_node, "purge_retired_node_storage", return_value={
                 "short_id": "55555555", "d1_tables": ["node_heartbeats"], "kv_keys": ["nic:node:55555555"], "kv_warnings": [],
             }) as m_st, \
             mock.patch.object(deploy_node, "sync_to_portal", return_value=True) as m_portal, \
             mock.patch.object(narwhal_cli, "api_request", side_effect=[
                 {"code": 0, "data": {"machine_entry_host": "93.184.216.81", "machine_name": "OldUSW"}},
                 {"code": 0, "data": {"refund_amount": 0.25}},
                 {"code": 0, "data": {"deleted": True}},
             ]):
            rc_ok = narwhal_cli.cmd_unsubscribe(SimpleNamespace(vm_id="55555555", yes=True, api_key="k"))
        self.assertEqual(rc_ok, 0)
        m_ssh.assert_called_once()
        m_purge_ok.assert_called_once_with(full_vid)
        m_kh.assert_called_once()
        m_st.assert_called_once()
        m_portal.assert_called_once()

        # diff_kv_d1 fast-path in d1_only skips load_kv_snapshot_state unless strict=True
        with mock.patch.object(diff_kv_d1.uwp, "D1_DB_ID", "00000000-0000-4000-8000-000000000001"), \
             mock.patch.object(diff_kv_d1.uwp, "STORAGE_MODE", "d1_only"), \
             mock.patch.object(diff_kv_d1.uwp, "load_registry", return_value={"whitelist": {"secret_tok_123": "Admin"}}), \
             mock.patch.object(diff_kv_d1, "resolve_token_hash_secret", return_value="pep"), \
             mock.patch.object(diff_kv_d1, "load_kv_snapshot_state") as m_kv_scan, \
             mock.patch.object(diff_kv_d1, "d1_exec", return_value=[]):
            rc_fast = diff_kv_d1.reconcile(strict=False)
        self.assertEqual(rc_fast, 0)
        m_kv_scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
