#!/usr/bin/env python3
"""
Automated Node Deployer & Portal Sync for Narwhal Cloud (Compatibility Facade)
All core implementation lives in `narwhal_core/` (Layer 0..5 acyclic sub-package)
and standalone POSIX shell templates in `narwhal_core/templates/`.
"""
import argparse
import os
import sys

_SCRIPT_DIR_INIT = os.path.dirname(os.path.abspath(__file__))
_SKILLS_ROOT = os.path.dirname(os.path.dirname(_SCRIPT_DIR_INIT))
for _p in (_SKILLS_ROOT, _SCRIPT_DIR_INIT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from narwhal_core.constants import (  # noqa: F401
    BOOT_HARDENING_SCRIPT,
    DEFAULT_ANYTLS_CONTAINER_PORT,
    DEFAULT_ANYTLS_GROUP,
    DEFAULT_API_BASE,
    DEFAULT_CONTAINER_PORT,
    DEFAULT_HY2_PORT,
    DEFAULT_HY2_SNI,
    DEFAULT_KNOWN_HOSTS,
    DEFAULT_SNI,
    DEFAULT_SSH_KEY,
    DEFAULT_SSH_PUBKEY,
    HY2_PORT_BANDS,
    LOGTRIM_SCRIPT,
    OPENRC_SINGBOX_INIT,
    PRIVATE_IP_REJECT_CIDRS,
    REGISTRY_PATH,
    RELAY_REGION_META,
    REPORT_TRAFFIC_SCRIPT,
    SCRIPT_DIR,
    SINGBOX_CACHE_ROOT,
    SINGBOX_LITE_REPO,
    SINGBOX_LITE_VERSION,
    SSH_HARDENING_CONF,
    V2RAY_API_LISTEN,
    WARP_GOOGLE_DOMAINS,
    _current_cst_month,
    _format_traffic_bytes,
    _format_uri_host,
    _mask_kv_token_key,
    _mask_secret,
    _private_ip_reject_rules,
    _subnet_prefix,
    ensure_utf8_stdio,
    file_lock,
    get_secret,
    http_request_with_fallback,
)
from narwhal_core.api_client import (  # noqa: F401
    _PROXY_STATE,
    _http_request,
    add_port_forward,
    api_call,
    fetch_port_forwards,
    fetch_vm_info,
    get_api_headers,
)
from narwhal_core.cf_storage import (  # noqa: F401
    _cf_d1_query,
    _cf_kv_put_json,
    _cf_kv_request,
    _list_portal_kv_keys,
    _list_portal_kv_token_keys,
    purge_retired_node_storage,
)
from narwhal_core.registry import (  # noqa: F401
    _build_vm_users_lists,
    _find_vm_or_node,
    _harden_local_file_acl,
    _is_admin_label,
    _iter_relay_exits_for_vm,
    _load_registry_unlocked,
    _mutate_registry_locked,
    _save_registry_unlocked,
    ensure_account_credentials,
    format_node_link,
    list_portal_nodes,
    load_registry,
    resolve_vm_id,
    save_registry,
    sync_to_portal,
)
from narwhal_core.singbox_config import (  # noqa: F401
    _build_relay_outbound,
    _build_vm_singbox_config,
    _calc_gomemlimit_and_gogc,
    _ensure_local_singbox_lite_binary,
    _format_anytls_backup_title,
    _format_primary_hy2_title,
    _parse_sha256_sums,
    _read_cached_singbox_expected_sha,
    _resolve_client_brutal_limits,
)
from narwhal_core.ssh_guard import (  # noqa: F401
    _JumpManagedSSHClient,
    _KNOWN_HOSTS_LOCK,
    _RELAY_HOST_DNS_CACHE,
    _TofuHostKeyPolicy,
    _append_known_host_safe,
    _detect_egress_detailed,
    _detect_egress_with_status,
    _find_chain_entry_ips_for_exit,
    _get_managed_vm_ips,
    _is_local_port_open,
    _new_ssh_client,
    _normalize_ip,
    _parse_env_local_proxy_ports,
    _parse_env_local_proxy_specs,
    _read_remote_reality_privkey,
    _read_remote_singbox_pid,
    _read_remote_warp_config,
    _resolve_server_ips_cached,
    _resolve_ssh_jump_plan,
    _sftp_write_atomic,
    _ssh_exec,
    _verify_remote_singbox_alive,
    _verify_remote_sshd_hardened,
    connect_ssh,
    detect_active_proxy_egress_ips,
    guard_against_self_disconnect,
    harden_ssh_access,
    remove_known_host_entries,
)
from narwhal_core.provision_openrc import (  # noqa: F401
    _configure_singbox_gomemlimit,
    _configure_tc_cake_fair_queue,
    _detect_small_udp_buffer,
    _ensure_alpine_crond,
    _ensure_hy2_udp_ports,
    _install_singbox_lite_and_reporter,
    _remove_tc_cake_fair_queue,
    _write_remote_if_changed,
    deploy_triad_node,
)
from narwhal_core.provision_systemd import _install_systemd_singbox_and_reporter  # noqa: F401
from narwhal_core.sync_orchestrator import sync_all_nodes_users  # noqa: F401
from narwhal_core.relay_chain import (  # noqa: F401
    _normalize_relay_region,
    _parse_upstream_clash_exits,
    _refresh_relay_portal_nodes,
    _select_exit_protocol,
    delete_portal_node,
    purge_retired_vm_from_registry,
    register_chain_node,
    sync_relay_pool,
)
from narwhal_core.audit import (  # noqa: F401
    _collect_ssh_nic_snapshot,
    _format_cake_health_tag,
    _format_cli_ua_hint,
    _latest_sub_refresh_changelog_ts,
    _merge_nic_snapshot,
    _strip_nic_snap_for_kv,
    audit_portal_and_vms,
)


def main():
    parser = argparse.ArgumentParser(description="独角鲸云节点部署与 Cloudflare 门户同步工具")
    parser.add_argument("vm_id", nargs="?", default=None, help="实例 UUID")
    parser.add_argument("--sync-portal", action="store_true", help="直接将本地 nodes_registry.json 同步至 Cloudflare 门户")
    parser.add_argument("--sync-users", action="store_true", help="一键将一人一密多用户配置与 30m WAL 流量上报同步到全部小鸡并更新门户")
    parser.add_argument("--portal-only", action="store_true", help="配合 --sync-users 纯 Cloudflare 边缘热部署：仅更新 sub-portal Worker（0 SSH、0 重启）")
    parser.add_argument("--hot-only", "--no-restart", dest="hot_only", action="store_true", help="配合 --sync-users 纯外围无损热部署：仅更新上报脚本/密钥与门户，绝不改动或重启 sing-box")
    parser.add_argument("--force-restart", action="store_true", help="即使远端 sing-box 配置未变也强制重启进程（默认未变更走零重启热部署）")
    parser.add_argument("--skip-binary-upgrade", action="store_true", help="配合 --sync-users 保持远端现有 sing-box 内核版本不升级，仅同步账号配置并免除内核替换重启")
    parser.add_argument("--skip-active", action="store_true", help="配合 --sync-users 自动跳过当前 AGY 活跃代理出口节点")
    parser.add_argument("--skip-chain-entries", action="store_true", help="配合 --sync-users --skip-active 同时跳过指向当前出口的链式前置入口节点")
    parser.add_argument("--allow-chain-entries", action="store_true", help="已确认当前为直连出口（非跨洲中转）时放行链式前置入口节点同步")
    parser.add_argument("--allow-self-restart", action="store_true", help="显式确认覆盖防 AGY 自断联硬熔断（谨慎使用）")
    parser.add_argument("--api-key", default=None, help="Narwhal API Key")
    parser.add_argument("--password", default=None, help="实例 root 回退密码")
    parser.add_argument("--sni", default=DEFAULT_SNI, help="海外落地 REALITY 伪装域名")
    parser.add_argument("--label", default=None, help="自定义节点名称")
    parser.add_argument("--container-port", type=int, default=DEFAULT_CONTAINER_PORT, help="容器内监听端口 (默认 443)")
    parser.add_argument("--hy2-rate-limit", type=int, default=None, help="Hysteria 2 服务端对称限制速率 Mbps (同时覆盖 up/down)")
    parser.add_argument("--srv-up-mbps", type=int, default=None, help="Hysteria 2 服务端出站限速 (客户下行护栏) Mbps")
    parser.add_argument("--srv-down-mbps", type=int, default=None, help="Hysteria 2 服务端入站限速 (客户上行护栏) Mbps")
    parser.add_argument("--client-up-limit", type=int, default=None, help="客户端声明上行速率上限 Mbps (0=原生 BBR)")
    parser.add_argument("--client-down-limit", type=int, default=None, help="客户端声明下行速率上限 Mbps (0=原生 BBR)")
    parser.add_argument("--enable-vless-exit", action="store_true", help="按需启用海外链式中转落地 VLESS-Reality 引擎（默认不启用大陆直连 TCP）")
    parser.add_argument("--enable-anytls", action="store_true", help="按需启用同机 AnyTLS (TLS 1.3 + X25519MLKEM768) TCP 备用直连口")
    parser.add_argument("--rotate-keys", action="store_true", help="强制轮换已有节点的密码与密钥对")
    parser.add_argument("--include-tcp", action="store_true", help="[已弃用] NAT 小鸡大陆裸 TCP 已封禁，保留参数仅作兼容")
    args = parser.parse_args()

    if args.sync_users:
        ok = sync_all_nodes_users(
            skip_active=args.skip_active,
            skip_chain_entries=args.skip_chain_entries,
            allow_self_restart=args.allow_self_restart,
            allow_chain_entries=args.allow_chain_entries,
            hot_only=args.hot_only,
            portal_only=args.portal_only,
            force_restart=args.force_restart,
            skip_binary_upgrade=args.skip_binary_upgrade,
        )
        sys.exit(0 if ok else 1)

    if args.sync_portal:
        ok = sync_to_portal()
        sys.exit(0 if ok else 1)

    if not args.vm_id:
        parser.error("请提供实例 UUID，或使用 --sync-users / --sync-portal")

    ok = deploy_triad_node(
        vm_id=args.vm_id,
        api_key=args.api_key,
        password=args.password,
        sni=args.sni,
        label=args.label,
        container_port=args.container_port,
        hy2_rate_limit=args.hy2_rate_limit,
        srv_up_mbps=args.srv_up_mbps,
        srv_down_mbps_arg=args.srv_down_mbps,
        client_up_limit=args.client_up_limit,
        client_down_limit=args.client_down_limit,
        include_tcp_direct=args.include_tcp,
        enable_vless_exit=args.enable_vless_exit,
        enable_anytls=args.enable_anytls,
        rotate_keys=args.rotate_keys,
        allow_self_restart=args.allow_self_restart,
        allow_chain_entries=args.allow_chain_entries,
        force_restart=args.force_restart,
    )
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
