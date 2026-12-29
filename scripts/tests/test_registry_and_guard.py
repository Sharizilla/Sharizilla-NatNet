import inspect
import os
import sys
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.dirname(TESTS_DIR)
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import deploy_node
from narwhal_core import audit, cf_storage, provision_openrc, provision_systemd, registry, singbox_config, ssh_guard, sync_orchestrator


class TestFacadeAndRegistry(unittest.TestCase):
    def test_facade_reexports_all_narwhal_cli_symbols(self):
        for sym in (
            "guard_against_self_disconnect",
            "list_portal_nodes",
            "register_chain_node",
            "delete_portal_node",
            "deploy_triad_node",
            "audit_portal_and_vms",
            "sync_all_nodes_users",
            "sync_relay_pool",
            "purge_retired_node_storage",
            "purge_retired_vm_from_registry",
            "remove_known_host_entries",
        ):
            self.assertTrue(hasattr(deploy_node, sym), f"deploy_node facade missing {sym}")

    def test_ensure_account_credentials_monotonic_uid_and_admin_stability(self):
        reg = {
            "whitelist": {"tok_admin": "Admin", "tok_u1": "User1"},
            "vms": {"vm111111-xxxx": {"host": "1.2.3.4", "label": "JP"}},
            "accounts": {},
        }
        registry.ensure_account_credentials(reg)
        self.assertEqual(reg["accounts"]["tok_admin"]["uid"], "u_admin")
        self.assertEqual(reg["accounts"]["tok_u1"]["uid"], "u_1")
        self.assertGreaterEqual(reg["next_uid_seq"], 2)

        del reg["whitelist"]["tok_u1"]
        reg["whitelist"]["tok_u2"] = "User2"
        registry.ensure_account_credentials(reg)
        self.assertEqual(reg["accounts"]["tok_u2"]["uid"], "u_2")
        self.assertEqual(reg["accounts"]["tok_admin"]["uid"], "u_admin")

    def test_resolve_client_brutal_limits_clamps_existing(self):
        up, dn, notes = singbox_config._resolve_client_brutal_limits(
            srv_up_mbps=24, srv_down_mbps=30,
            client_up_limit=None, client_down_limit=None,
            existing_client_up=50, existing_client_down=80,
        )
        self.assertEqual((up, dn), (30, 24))
        self.assertEqual(len(notes), 2)

    def test_calc_gomemlimit_and_gogc_tiers(self):
        self.assertEqual(singbox_config._calc_gomemlimit_and_gogc(96), (52, 50))
        self.assertEqual(singbox_config._calc_gomemlimit_and_gogc(128), (76, 75))
        self.assertEqual(
            singbox_config._calc_gomemlimit_and_gogc(128, strict_cgroup_mb=128, max_sock_buf_bytes=67_108_864),
            (60, 60),
        )
        self.assertEqual(
            singbox_config._calc_gomemlimit_and_gogc(128, strict_cgroup_mb=0, max_sock_buf_bytes=67_108_864),
            (76, 75),
        )
        self.assertEqual(singbox_config._calc_gomemlimit_and_gogc(2048)[1], 100)

    def test_openrc_self_immune_pkill_and_single_key_rotation(self):
        for mod in (provision_openrc, sync_orchestrator):
            src = inspect.getsource(mod)
            self.assertIn("[s]upervise-daemon sing-box", src)
            self.assertNotIn('pkill -f "supervise-daemon sing-box"', src)
            self.assertNotIn("pkill -f 'supervise-daemon sing-box'", src)
        prov_src = inspect.getsource(provision_openrc.deploy_triad_node)
        self.assertEqual(prov_src.count("rotate_all_vm="), 1)
        self.assertIn("ensure_account_credentials(latest_reg)", prov_src)
        self.assertIn("startswith(relay_cred_prefix)", prov_src)

    def test_hot_deploy_zero_restart_config_diff_and_flag_guards(self):
        cfg_a = {"inbounds": [{"port": 8443, "users": [{"name": "u1", "password": "p1"}]}], "log": {"level": "warn"}}
        # Different indentation and reversed key ordering -> semantically identical -> unchanged (True -> 0 restart!)
        raw_same = '{\n  "log": { "level": "warn" },\n  "inbounds": [ { "users": [ { "password": "p1", "name": "u1" } ], "port": 8443 } ]\n}'
        with mock.patch.object(ssh_guard, "_read_remote_text_or_none", return_value=raw_same):
            self.assertTrue(ssh_guard._is_remote_singbox_config_unchanged(mock.MagicMock(), cfg_a))
        # Password changed -> must return False (restart required)
        raw_diff = raw_same.replace('"p1"', '"p2"')
        with mock.patch.object(ssh_guard, "_read_remote_text_or_none", return_value=raw_diff):
            self.assertFalse(ssh_guard._is_remote_singbox_config_unchanged(mock.MagicMock(), cfg_a))

        # Mutually exclusive flags fail closed
        with self.assertRaises(RuntimeError):
            sync_orchestrator.sync_all_nodes_users(portal_only=True, hot_only=True)
        with self.assertRaises(RuntimeError):
            sync_orchestrator.sync_all_nodes_users(hot_only=True, force_restart=True)

        # --portal-only must NEVER connect SSH or restart any VM, only sync_to_portal
        fake_reg = {"whitelist": {"tk_adm": "Admin"}, "vms": {"11111111-xxxx": {"host": "198.51.100.10"}}, "accounts": {}}
        with mock.patch.object(sync_orchestrator, "_mutate_registry_locked", return_value=fake_reg), \
             mock.patch.object(sync_orchestrator, "sync_to_portal", return_value=True) as m_portal, \
             mock.patch.object(sync_orchestrator, "connect_ssh") as m_ssh:
            ok = sync_orchestrator.sync_all_nodes_users(portal_only=True)
        self.assertTrue(ok)
        m_portal.assert_called_once()
        m_ssh.assert_not_called()

    def test_resolve_vm_id_short_prefix_ambiguity_and_remote_fallback(self):
        reg = {
            "vms": {
                "11111111-81af-49e8-89de-9623a1e4fbd7": {"label": "JP", "provider": "narwhal"},
                "1111abcd-0000-4000-8000-000000000000": {"label": "JP2", "provider": "narwhal"},
                "33333333-a4b6-4db5-a315-1e1638a8e7c5": {"label": "FR", "provider": "generic-systemd"},
            }
        }
        vid, meta = registry.resolve_vm_id("11111111", reg=reg)
        self.assertEqual(vid, "11111111-81af-49e8-89de-9623a1e4fbd7")
        self.assertEqual(meta["label"], "JP")

        # Ambiguous prefix in local registry must fail closed
        with self.assertRaises(RuntimeError) as cm:
            registry.resolve_vm_id("1111", reg=reg)
        self.assertIn("歧义", str(cm.exception))

        # Unregistered short prefix falls back to remote_vms_fetcher unambiguously
        vid_remote, meta_remote = registry.resolve_vm_id(
            "9a8b7c6d",
            reg=reg,
            remote_vms_fetcher=lambda: ["9a8b7c6d-1111-2222-3333-444444444444", "55555555-b316-4ecd-928a-847d99946837"],
        )
        self.assertEqual(vid_remote, "9a8b7c6d-1111-2222-3333-444444444444")
        self.assertEqual(meta_remote, {})

        # Ambiguous remote prefix must also fail closed
        with self.assertRaises(RuntimeError):
            registry.resolve_vm_id(
                "9a8b",
                reg=reg,
                remote_vms_fetcher=lambda: ["9a8b1111-1111-2222-3333-444444444444", "9a8b2222-1111-2222-3333-444444444444"],
            )

    def test_cf_d1_reset_batch_sql_no_per_row_loop(self):
        calls = []
        with mock.patch.object(cf_storage, "_cf_d1_exec_rows", side_effect=lambda sql, params=None, timeout=20: calls.append((sql, params)) or []):
            cf_storage._cf_d1_reset_token_access("all", {"tk_a": "Admin", "tk_b": "UserB"}, "pepper-secret")
        self.assertEqual(len(calls), 4)
        self.assertTrue(any("WHERE token_hash NOT IN (?, ?)" in sql for sql, _ in calls))
        self.assertFalse(any(sql.strip().upper().startswith("SELECT") for sql, _ in calls))

        pool_calls = []
        pools = {
            "p1": {
                "entry_vm_id": "11111111-81af-49e8-89de-9623a1e4fbd7",
                "reset_day": 1,
                "exits": [{"key": "hk"}, {"key": "sg"}, {"key": "us"}],
            }
        }
        with mock.patch.object(cf_storage, "_cf_d1_exec_rows", side_effect=lambda sql, params=None, timeout=20: pool_calls.append((sql, params)) or []):
            cf_storage._cf_d1_reset_traffic("pool:p1", "2026-12", pools)
        self.assertEqual(len(pool_calls), 3)
        self.assertTrue(all("IN (?, ?, ?)" in sql for sql, _ in pool_calls))

    def test_systemd_differential_write_skips_unchanged_and_daemon_reload(self):
        remote_files = {}

        def _fake_write(ssh, path, content, mode=0o644):
            remote_files[path] = content.replace("\r\n", "\n")

        def _fake_read(ssh, path):
            return remote_files.get(path)

        exec_cmds = []

        def _fake_exec(ssh, cmd, timeout=30):
            exec_cmds.append(cmd)
            if "CapEff" in cmd:
                return 0, "000001ffffffffff", ""
            if "sha256sum /usr/local/bin/sing-box" in cmd:
                return 0, "deadbeef" * 8, ""
            if "sshd -T" in cmd:
                return 0, "passwordauthentication no\npermitrootlogin prohibit-password\n", ""
            return 0, "", ""

        with mock.patch.object(provision_systemd, "get_secret", side_effect=lambda k, d="": "sec-123" if k == "PORTAL_REPORT_SECRET" else d), \
             mock.patch.object(provision_systemd, "inject_ssh_pubkey", return_value=True), \
             mock.patch.object(provision_systemd, "_verify_remote_sshd_hardened"), \
             mock.patch.object(provision_systemd, "_read_cached_singbox_expected_sha", return_value="deadbeef" * 8), \
             mock.patch.object(provision_systemd, "_read_remote_text_or_none", side_effect=_fake_read), \
             mock.patch.object(provision_systemd, "_sftp_write_atomic", side_effect=_fake_write) as m_write, \
             mock.patch.object(provision_systemd, "_ssh_exec", side_effect=_fake_exec):
            # 1st run populates missing remote files -> hop_changed & sb_unit_changed are True
            info1 = provision_systemd._install_systemd_singbox_and_reporter(
                mock.MagicMock(),
                vm_id="33333333-a4b6-4db5-a315-1e1638a8e7c5",
                node_label="FR",
                ram_mb=2048,
                hy2_listen_port=23609,
                hy2_ports=[23609, 23610, 23611],
                report_nic=True,
            )
            self.assertTrue(info1["hop_changed"])
            self.assertTrue(info1["sb_unit_changed"])
            self.assertGreater(m_write.call_count, 0)

            # Seed SSH hardening file as already applied, then run a 2nd time -> 0 SFTP writes, NEED_DAEMON_RELOAD=0!
            remote_files["/etc/ssh/sshd_config.d/00-00-hardening.conf"] = provision_systemd.SSH_HARDENING_CONF.rstrip() + "\n"
            m_write.reset_mock()
            exec_cmds.clear()
            info2 = provision_systemd._install_systemd_singbox_and_reporter(
                mock.MagicMock(),
                vm_id="33333333-a4b6-4db5-a315-1e1638a8e7c5",
                node_label="FR",
                ram_mb=2048,
                hy2_listen_port=23609,
                hy2_ports=[23609, 23610, 23611],
                report_nic=True,
            )
            self.assertFalse(info2["hop_changed"])
            self.assertFalse(info2["sb_unit_changed"])
            self.assertEqual(m_write.call_count, 0)
            self.assertTrue(any("NEED_DAEMON_RELOAD=0" in c for c in exec_cmds))

            # Drift ONLY apply-hy2-hop.sh -> writes ONLY apply-hy2-hop.sh (1 write), hop_changed=True, sb_unit_changed=False
            remote_files["/usr/local/sbin/apply-hy2-hop.sh"] = "#!/bin/sh\n# legacy single-stack\n"
            m_write.reset_mock()
            info3 = provision_systemd._install_systemd_singbox_and_reporter(
                mock.MagicMock(),
                vm_id="33333333-a4b6-4db5-a315-1e1638a8e7c5",
                node_label="FR",
                ram_mb=2048,
                hy2_listen_port=23609,
                hy2_ports=[23609, 23610, 23611],
                report_nic=True,
            )
            self.assertTrue(info3["hop_changed"])
            self.assertFalse(info3["sb_unit_changed"])
            self.assertEqual(m_write.call_count, 1)
            self.assertEqual(m_write.call_args.args[1], "/usr/local/sbin/apply-hy2-hop.sh")

    def test_openrc_custom_sni_boundary_and_differential_write(self):
        remote_files = {}

        def _fake_write(ssh, path, content, mode=0o644):
            remote_files[path] = content.replace("\r\n", "\n")

        def _fake_read(ssh, path):
            return remote_files.get(path)

        exec_cmds = []

        def _fake_exec(ssh, cmd, timeout=30):
            exec_cmds.append(cmd)
            if "sha256sum /usr/local/bin/sing-box" in cmd:
                return 0, "deadbeef" * 8, ""
            if "openssl x509" in cmd and "-fingerprint" in cmd:
                return 0, "sha256 Fingerprint=AA:BB:CC", ""
            if "openssl pkey -pubin" in cmd:
                return 0, "spkiBase64==", ""
            if "pidof crond" in cmd:
                return 0, "CROND_OK:123", ""
            return 0, "", ""

        with mock.patch.object(provision_openrc, "get_secret", side_effect=lambda k, d="": "sec-123" if k == "PORTAL_REPORT_SECRET" else d), \
             mock.patch.object(provision_openrc, "_read_cached_singbox_expected_sha", return_value="deadbeef" * 8), \
             mock.patch.object(provision_openrc, "_read_remote_text_or_none", side_effect=_fake_read), \
             mock.patch.object(provision_openrc, "_sftp_write_atomic", side_effect=_fake_write) as m_write, \
             mock.patch.object(provision_openrc, "_ssh_exec", side_effect=_fake_exec):
            info1 = provision_openrc._install_singbox_lite_and_reporter(
                mock.MagicMock(),
                vm_id="11111111-81af-49e8-89de-9623a1e4fbd7",
                node_label="JP",
                ram_mb=128,
                hy2_sni="apple.com",
            )
            self.assertTrue(info1["init_changed"])
            self.assertTrue(info1["env_changed"])
            self.assertEqual(info1["cert_sha256"], "aabbcc")
            self.assertEqual(info1["spki_sha256"], "spkiBase64==")
            # Verify anchored regex DNS:apple\.com and -checkend 2592000
            self.assertTrue(any(r"DNS:apple\.com" in c and "-checkend 2592000" in c for c in exec_cmds))

            # 2nd run with identical config -> 0 SFTP writes and no cron.update!
            m_write.reset_mock()
            exec_cmds.clear()
            info2 = provision_openrc._install_singbox_lite_and_reporter(
                mock.MagicMock(),
                vm_id="11111111-81af-49e8-89de-9623a1e4fbd7",
                node_label="JP",
                ram_mb=128,
                hy2_sni="apple.com",
            )
            self.assertFalse(info2["init_changed"])
            self.assertFalse(info2["env_changed"])
            self.assertEqual(m_write.call_count, 0)
            self.assertFalse(any("cron.update" in c for c in exec_cmds))

    def test_sync_relay_pool_deploy_defines_entry_vm(self):
        from narwhal_core import relay_chain

        fake_reg = {
            "vms": {
                "11111111-81af-49e8-89de-9623a1e4fbd7": {
                    "label": "🇯🇵 日本",
                    "region": "JP",
                    "host": "198.51.100.10",
                    "hy2_main_port": 43891,
                    "hy2_ports": [43891],
                    "hy2_pwd": "adm_pw",
                }
            },
            "nodes": [],
            "whitelist": {"tk1": "Admin"},
            "accounts": {},
            "relay_pools": {
                "landing": {
                    "entry_vm_id": "11111111-81af-49e8-89de-9623a1e4fbd7",
                    "exits": [{"key": "hk", "title": "🇭🇰 香港-落地", "outbound_tag": "exit-hk", "type": "hysteria2", "server": "203.0.113.10", "port": 443, "password": "pw"}],
                }
            },
        }
        # 1) When current egress IS the entry VM, deploy=True must cleanly raise anti-self-disconnect RuntimeError (not NameError!)
        with mock.patch.object(relay_chain, "load_registry", return_value=fake_reg), \
             mock.patch.object(relay_chain, "_detect_egress_detailed", return_value=(["198.51.100.10"], [], [], True)):
            with self.assertRaises(RuntimeError) as cm:
                relay_chain.sync_relay_pool(pool_id="landing", from_cache=True, deploy=True)
            self.assertIn("防 AGY 自断联硬熔断", str(cm.exception))

        # 2) When current egress is another IP, deploy=True mutates registry and invokes sync_all_nodes_users
        with mock.patch.object(relay_chain, "load_registry", return_value=fake_reg), \
             mock.patch.object(relay_chain, "_detect_egress_detailed", return_value=(["198.51.100.99"], [], [], True)), \
             mock.patch.object(relay_chain, "_mutate_registry_locked", side_effect=lambda fn: (fn(fake_reg) or fake_reg)), \
             mock.patch.object(sync_orchestrator, "sync_all_nodes_users", return_value=True) as m_sync_all:
            ok = relay_chain.sync_relay_pool(pool_id="landing", from_cache=True, deploy=True)
        self.assertTrue(ok)
        m_sync_all.assert_called_once()

    def test_ssh_jump_plan_and_managed_client_close(self):
        fake_reg = {
            "vms": {
                "11111111-81af-49e8-89de-9623a1e4fbd7": {"label": "🇯🇵 日本", "provider": "narwhal", "host": "93.184.216.10", "ssh_port": 55791},
                "55555555-b316-4ecd-928a-847d99946837": {"label": "🇺🇸 美西", "provider": "narwhal", "host": "93.184.216.81", "ssh_port": 31244},
                "33333333-a4b6-4db5-a315-1e1638a8e7c5": {
                    "label": "🇫🇷 法国",
                    "provider": "generic-systemd",
                    "host": "93.184.216.34",
                    "ssh_port": 23608,
                    "cn_direct_blocked": True,
                    "ssh_jump_vm_id": "55555555",
                },
            }
        }
        cands, prefer_jump = ssh_guard._resolve_ssh_jump_plan("93.184.216.34", reg=fake_reg)
        self.assertTrue(prefer_jump)
        self.assertEqual([c[0] for c in cands], ["93.184.216.81", "93.184.216.10"])

        # Verify _JumpManagedSSHClient.close() closes underlying jump channel and jump ssh client without leaks
        client = ssh_guard._JumpManagedSSHClient()
        fake_chan = mock.MagicMock()
        fake_jssh = mock.MagicMock()
        client._jump_chan = fake_chan
        client._jump_ssh = fake_jssh
        client.close()
        fake_chan.close.assert_called_once()
        fake_jssh.close.assert_called_once()
        self.assertIsNone(client._jump_chan)
        self.assertIsNone(client._jump_ssh)


class TestAntiSelfDisconnectGuard(unittest.TestCase):
    def test_normalize_ip(self):
        self.assertEqual(ssh_guard._normalize_ip("::ffff:93.184.216.34", require_global=True), "93.184.216.34")
        self.assertEqual(ssh_guard._normalize_ip("10.0.0.1", require_global=False), "10.0.0.1")
        with self.assertRaises(ValueError):
            ssh_guard._normalize_ip("10.0.0.1", require_global=True)
        with self.assertRaises(ValueError):
            ssh_guard._normalize_ip("fr4.provider.example.com")

    def test_guard_fail_closed_matrix(self):
        # 1) env_failed_proxy_ports must block unconditionally
        with mock.patch.object(ssh_guard, "_detect_egress_detailed", return_value=(["198.51.100.10"], ["7897"], ["7897"], True)):
            with self.assertRaises(RuntimeError) as cm:
                ssh_guard.guard_against_self_disconnect("93.184.216.81", label="USW")
            self.assertIn("7897", str(cm.exception))

        # 2) IPv4 target with IPv6-only egress probe (has_v4=False) must fail closed
        with mock.patch.object(ssh_guard, "_detect_egress_detailed", return_value=(["2408:8000::1"], [], [], False)):
            with self.assertRaises(RuntimeError) as cm:
                ssh_guard.guard_against_self_disconnect("93.184.216.81", label="USW")
            self.assertIn("IPv4", str(cm.exception))

        # 3) IPv4-mapped IPv6 target matching active IPv4 egress must block
        with mock.patch.object(ssh_guard, "_detect_egress_detailed", return_value=(["198.51.100.10"], [], [], True)):
            with self.assertRaises(RuntimeError):
                ssh_guard.guard_against_self_disconnect("::ffff:198.51.100.10", label="JP")

        # 4) Non-IP hostname target must fail closed
        with self.assertRaises(RuntimeError):
            ssh_guard.guard_against_self_disconnect("fr4.provider.example.com", label="FR")

        # 5) relay_pools domain exit reverse-lookup maps to entry VM IP
        reg_pool = {
            "vms": {"11111111-aaaa": {"host": "198.51.100.10", "label": "JP"}},
            "nodes": [],
            "relay_pools": {
                "p1": {
                    "entry_vm_id": "11111111-aaaa",
                    "exits": [{"key": "hk", "server": "hk-exit.example.com"}],
                }
            },
        }
        with mock.patch.object(ssh_guard, "_resolve_server_ips_cached", return_value={"203.0.113.55"}):
            entries = ssh_guard._find_chain_entry_ips_for_exit(reg_pool, "203.0.113.55")
        self.assertTrue(any(eip == "198.51.100.10" for eip, _ in entries))

        # 6) Global IPv6 target with IPv4-only egress probe (has_v6=False) must fail closed
        with mock.patch.object(ssh_guard, "_detect_egress_detailed", return_value=(["198.51.100.10"], [], [], True)):
            with self.assertRaises(RuntimeError) as cm:
                ssh_guard.guard_against_self_disconnect("2606:4700:4700::1111", label="V6Node")
            self.assertIn("IPv6", str(cm.exception))

        # 7) failed_proxy_ports must block unconditionally even when cur_ips is in managed_ips
        with mock.patch.object(ssh_guard, "_detect_egress_detailed", return_value=(["198.51.100.10"], ["10808"], [], True)), \
             mock.patch.object(ssh_guard, "_get_managed_vm_ips", return_value={"198.51.100.10", "93.184.216.81"}):
            with self.assertRaises(RuntimeError) as cm:
                ssh_guard.guard_against_self_disconnect("93.184.216.81", label="USW")
            self.assertIn("10808", str(cm.exception))

        # 8) relay_pools domain exit DNS failure fails closed to protect entry VM when egress is unknown external IP
        with mock.patch.object(ssh_guard, "_resolve_server_ips_cached", return_value=set()):
            entries_dns_fail = ssh_guard._find_chain_entry_ips_for_exit(reg_pool, "198.51.100.77")
        self.assertTrue(any(eip == "198.51.100.10" for eip, _ in entries_dns_fail))


class TestNicSnapshotMerge(unittest.TestCase):
    def test_ntp_rollback_vs_real_reboot(self):
        prev = {
            "month": "2026-12",
            "nodes": {},
            "external_month_baselines": {
                "33333333": {
                    "month": "2026-12",
                    "base_in": 1000,
                    "base_out": 2000,
                    "carry_in": 0,
                    "carry_out": 0,
                    "last_raw_in": 5000,
                    "last_raw_out": 8000,
                    "boot_ts": 1796715422,
                }
            },
        }
        cur_ntp = {
            "33333333": {
                "source": "ssh_proc_net_dev",
                "net_in_bytes": 6000,
                "net_out_bytes": 9500,
                "boot_ts": 1796715392,
            }
        }
        merged1 = audit._merge_nic_snapshot(prev, cur_ntp, {"33333333": 1000}, "2026-12", "2026-12-11T00:00:00Z")
        n1 = merged1["nodes"]["33333333"]
        bl1 = merged1["external_month_baselines"]["33333333"]
        self.assertEqual(n1["net_in_bytes"], 5000)
        self.assertEqual(n1["net_out_bytes"], 7500)
        self.assertEqual(bl1["carry_in"], 0)
        self.assertTrue(n1["month_baselined"])

        cur_reboot = {
            "33333333": {
                "source": "ssh_proc_net_dev",
                "net_in_bytes": 500,
                "net_out_bytes": 700,
                "boot_ts": 1796715600,
            }
        }
        merged2 = audit._merge_nic_snapshot(merged1, cur_reboot, {"33333333": 1200}, "2026-12", "2026-12-11T01:00:00Z")
        n2 = merged2["nodes"]["33333333"]
        bl2 = merged2["external_month_baselines"]["33333333"]
        self.assertEqual(n2["net_in_bytes"], 5500)
        self.assertEqual(n2["net_out_bytes"], 8200)
        self.assertEqual(bl2["carry_in"], 5000)
        self.assertTrue(n2["month_baselined"])

    def test_cross_month_nic_snapshot_does_not_leak_stale_nodes(self):
        prev_nov = {
            "month": "2026-11",
            "nodes": {
                "11111111": {"net_in_bytes": 999999, "net_out_bytes": 888888, "net_total_bytes": 1888887}
            },
            "external_month_baselines": {},
        }
        merged_dec = audit._merge_nic_snapshot(prev_nov, {}, {}, "2026-12", "2026-12-01T00:05:00Z")
        self.assertNotIn("11111111", merged_dec["nodes"])

    def test_narwhal_api_calibrates_baseline_for_auto_report_nic(self):
        # Simulate Runman JP container whose mid-month eth0 counter reset to 100GB/180GB while Narwhal API monthly is 320GB/550GB
        cur_api_with_ssh = {
            "11111111": {
                "source": "narwhal_api",
                "net_in_bytes": 320_000_000_000,
                "net_out_bytes": 550_000_000_000,
                "net_total_bytes": 870_000_000_000,
                "_cum_in_bytes": 500_000_000_000,
                "_cum_out_bytes": 850_000_000_000,
                "_proc_raw_in": 100_000_000_000,
                "_proc_raw_out": 180_000_000_000,
                "_proc_boot_ts": 1796900000,
            },
            "44444444": {
                "source": "narwhal_api",
                "net_in_bytes": 4_000_000_000,
                "net_out_bytes": 5_000_000_000,
                "net_total_bytes": 9_000_000_000,
                "_cum_in_bytes": 4_000_000_000,
                "_cum_out_bytes": 5_000_000_000,
            },
        }
        merged1 = audit._merge_nic_snapshot({}, cur_api_with_ssh, {"11111111": 290_000_000_000, "44444444": 3_700_000_000}, "2026-12", "2026-12-13T07:50:00Z")
        bl_jp = merged1["external_month_baselines"]["11111111"]
        self.assertEqual(bl_jp["base_in"], 100_000_000_000)
        self.assertEqual(bl_jp["carry_in"], 320_000_000_000)
        bl_us = merged1["external_month_baselines"]["44444444"]
        self.assertEqual(bl_us["base_in"], 0)
        self.assertEqual(bl_us["carry_in"], 0)
        self.assertEqual(bl_us["last_raw_in"], 0)
        self.assertTrue(merged1["nodes"]["44444444"]["month_baselined"])

        # Next 30m REPORT_NIC=1 auto-report:
        # - JP (+2GB RX / +3GB TX on eth0) seamlessly yields 322GB / 553GB
        # - USW container /proc/net/dev (3.995GB / 4.990GB) slightly smaller than outer host API (4GB / 5GB) MUST NOT trigger false reboot carry!
        next_auto_both = {
            "11111111": {
                "source": "metrics_proc_net_dev",
                "net_in_bytes": 102_000_000_000,
                "net_out_bytes": 183_000_000_000,
                "boot_ts": 1796900000,
            },
            "44444444": {
                "source": "metrics_proc_net_dev",
                "net_in_bytes": 3_995_000_000,
                "net_out_bytes": 4_990_000_000,
                "boot_ts": 1797128832,
            },
        }
        merged2 = audit._merge_nic_snapshot(
            merged1,
            next_auto_both,
            {"11111111": 291_500_000_000, "44444444": 3_750_000_000},
            "2026-12",
            "2026-12-13T08:00:00Z",
        )
        self.assertEqual(merged2["nodes"]["11111111"]["net_in_bytes"], 322_000_000_000)
        self.assertEqual(merged2["nodes"]["11111111"]["net_out_bytes"], 553_000_000_000)
        self.assertTrue(merged2["nodes"]["11111111"]["month_baselined"])
        self.assertEqual(merged2["nodes"]["44444444"]["net_in_bytes"], 3_995_000_000)
        self.assertEqual(merged2["nodes"]["44444444"]["net_out_bytes"], 4_990_000_000)
        self.assertEqual(merged2["external_month_baselines"]["44444444"]["carry_in"], 0)
        self.assertTrue(merged2["nodes"]["44444444"]["month_baselined"])

    def test_retire_vm_registry_known_hosts_storage_and_skip_binary_upgrade(self):
        import tempfile
        from narwhal_core import relay_chain

        fake_reg = {
            "whitelist": {"tk_adm": "Admin", "tk_u1": "User1"},
            "vms": {
                "11111111-81af-49e8-89de-9623a1e4fbd7": {"label": "🇯🇵 日本", "host": "198.51.100.10", "ssh_port": 55791, "hy2_pwd": "jp_pw"},
                "55555555-b316-4ecd-928a-847d99946837": {"label": "🇺🇸 旧美西", "host": "198.51.100.10", "ssh_port": 31244, "hy2_pwd": "old_pw", "vless_uuid": "old-u"},
                "33333333-a4b6-4db5-a315-1e1638a8e7c5": {"label": "🇫🇷 法国", "host": "203.0.113.10", "ssh_port": 23608, "ssh_jump_vm_id": "55555555"},
            },
            "nodes": [
                {"id": "11111111-hy2", "vm_id": "11111111-81af-49e8-89de-9623a1e4fbd7", "title": "🇯🇵 优选-日本", "type": "hysteria2", "server": "198.51.100.10", "port": 43891},
                {"id": "55555555-hy2", "vm_id": "55555555-b316-4ecd-928a-847d99946837", "title": "🇺🇸 优选-旧美西", "type": "hysteria2", "server": "198.51.100.10", "port": 32194},
                {"id": "chain-55555555-via-11111111", "vm_id": "55555555-b316-4ecd-928a-847d99946837", "title": "🇺🇸 旧美西-日转", "type": "vless", "detour": "🇯🇵 优选-日本"},
                {"id": "chain-33333333-via-55555555", "vm_id": "33333333-a4b6-4db5-a315-1e1638a8e7c5", "title": "🇫🇷 法国-旧美转", "type": "vless", "detour": "🇺🇸 优选-旧美西"},
            ],
            "accounts": {},
            "relay_pools": {"old_pool": {"entry_vm_id": "55555555-b316-4ecd-928a-847d99946837", "exits": [{"key": "hk", "outbound_tag": "exit-hk"}]}},
        }
        registry.ensure_account_credentials(fake_reg)
        with mock.patch.object(relay_chain, "_mutate_registry_locked", side_effect=lambda fn: (fn(fake_reg) or fake_reg)):
            res = relay_chain.purge_retired_vm_from_registry("55555555-b316-4ecd-928a-847d99946837")
        self.assertEqual(res["removed_vms"], ["🇺🇸 旧美西"])
        self.assertEqual(res["removed_pools"], ["old_pool"])
        self.assertEqual(set(res["removed_nodes"]), {"🇺🇸 优选-旧美西", "🇺🇸 旧美西-日转", "🇫🇷 法国-旧美转"})
        self.assertTrue(res["shared_host_ip_in_use"])
        self.assertNotIn("ssh_jump_vm_id", fake_reg["vms"]["33333333-a4b6-4db5-a315-1e1638a8e7c5"])
        self.assertNotIn("55555555-b316-4ecd-928a-847d99946837", fake_reg["accounts"]["tk_u1"]["hy2_pwds"])

        # Shared mother-host IP safe known_hosts removal
        with tempfile.TemporaryDirectory() as td:
            kh_p = os.path.join(td, "known_hosts")
            with open(kh_p, "w", encoding="utf-8") as wf:
                wf.write("# comment\n[198.51.100.10]:31244 ssh-ed25519 AAAAOLD\n[198.51.100.10]:55791 ssh-ed25519 AAAAJP\n198.51.100.10 ssh-ed25519 AAAABARE\n")
            removed = ssh_guard.remove_known_host_entries("198.51.100.10", ssh_port=31244, remove_bare_ip=False, kh_path=kh_p)
            self.assertEqual(removed, 1)
            with open(kh_p, "r", encoding="utf-8") as rf:
                rem_txt = rf.read()
            self.assertNotIn("31244", rem_txt)
            self.assertIn("55791", rem_txt)
            self.assertIn("AAAABARE", rem_txt)

        # D1 + cold-backup KV storage purge
        import update_worker_portal as uwp

        d1_sqls = []
        kv_paths = []
        with mock.patch.object(uwp, "ACCOUNT_ID", "fedcba9876543210fedcba9876543210"), \
             mock.patch.object(uwp, "KV_ID", "0123456789abcdef0123456789abcdef"), \
             mock.patch.object(cf_storage, "_cf_d1_storage_flags", return_value=("d1_only", True, True)), \
             mock.patch.object(cf_storage, "_cf_d1_exec_rows", side_effect=lambda s, p=None: d1_sqls.append((s, p)) or []), \
             mock.patch.object(cf_storage, "_cf_kv_request", side_effect=lambda p, method="GET": (kv_paths.append((method, p)) or (200, "{}"))):
            st_full = cf_storage.purge_retired_node_storage("55555555", preserve_traffic_history=False)
            self.assertEqual(len(st_full["d1_tables"]), 7)
            self.assertEqual(len(kv_paths), 2)
            d1_sqls.clear()
            kv_paths.clear()
            st_keep = cf_storage.purge_retired_node_storage("55555555", preserve_traffic_history=True)
            self.assertEqual(len(st_keep["d1_tables"]), 4)
            self.assertEqual(len(kv_paths), 1)

        # --skip-binary-upgrade skips _ensure_local_singbox_lite_binary even when remote_sha differs from cached_expected_sha
        with mock.patch.object(provision_openrc, "get_secret", side_effect=lambda k, d="": "sec-123" if k == "PORTAL_REPORT_SECRET" else d), \
             mock.patch.object(provision_openrc, "_read_cached_singbox_expected_sha", return_value="bbbb" * 16), \
             mock.patch.object(provision_openrc, "_ensure_local_singbox_lite_binary") as m_bin, \
             mock.patch.object(provision_openrc, "_read_remote_text_or_none", return_value=None), \
             mock.patch.object(provision_openrc, "_sftp_write_atomic"), \
             mock.patch.object(provision_openrc, "_ssh_exec", side_effect=lambda s, c, timeout=30: (0, "aaaa" * 16 if "sha256sum" in c else "", "")):
            info_skip = provision_openrc._install_singbox_lite_and_reporter(
                mock.MagicMock(),
                vm_id="11111111-81af-49e8-89de-9623a1e4fbd7",
                node_label="JP",
                ram_mb=128,
                skip_binary_upgrade=True,
            )
        self.assertFalse(info_skip["bin_changed"])
        m_bin.assert_not_called()

    def test_gomem_applied_fail_closed_and_anytls_keepalive(self):
        # Running sing-box missing GOMEMLIMIT/GOGC must return False (Fail-Closed)
        with mock.patch.object(ssh_guard, "_ssh_exec", return_value=(0, "SB_ENV_ALIVE=1\n", "")):
            self.assertFalse(ssh_guard._is_remote_singbox_gomem_applied(mock.MagicMock(), 60, 60))
        with mock.patch.object(ssh_guard, "_ssh_exec", return_value=(0, "SB_ENV_ALIVE=1\nGOMEMLIMIT=76MiB\nGOGC=75\n", "")):
            self.assertFalse(ssh_guard._is_remote_singbox_gomem_applied(mock.MagicMock(), 60, 60))
        with mock.patch.object(ssh_guard, "_ssh_exec", return_value=(0, "SB_ENV_ALIVE=1\nGOMEMLIMIT=60MiB\nGOGC=60\n", "")):
            self.assertTrue(ssh_guard._is_remote_singbox_gomem_applied(mock.MagicMock(), 60, 60))
        with mock.patch.object(ssh_guard, "_ssh_exec", return_value=(0, "SB_ENV_ALIVE=0\n", "")):
            self.assertTrue(ssh_guard._is_remote_singbox_gomem_applied(mock.MagicMock(), 60, 60))

        # anytls-in must include tcp_keep_alive_interval: 15s
        cfg = singbox_config._build_vm_singbox_config(
            hy2_users=[{"name": "u_admin", "password": "pw"}],
            vless_users=[],
            stat_users=["u_admin"],
            srv_mbps=100,
            hy2_sni="bing.com",
            cert_path="/etc/sing-box/hy2_server.crt",
            key_path="/etc/sing-box/hy2_server.key",
            need_anytls=True,
        )
        any_in = next(i for i in cfg["inbounds"] if i.get("tag") == "anytls-in")
        self.assertEqual(any_in.get("tcp_keep_alive_interval"), "15s")


if __name__ == "__main__":
    unittest.main()
