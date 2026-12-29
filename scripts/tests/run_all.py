#!/usr/bin/env python3
"""Unified offline regression test runner for Sharizilla-NatNet (zero network requests)."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.dirname(TESTS_DIR)
PROJECT_ROOT = os.path.dirname(SCRIPTS_DIR)
for _p in (SCRIPTS_DIR, PROJECT_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common_env import ensure_utf8_stdio, get_registry_path

ensure_utf8_stdio()


def _build_synthetic_registry(path: str) -> None:
    """Create a minimal desensitized registry JSON for offline dry-run verification."""
    reg = {
        "admin_key": "dry_run_admin_key_0000000000",
        "whitelist": {
            "DryRunToken00001": "管理员 (Admin)",
        },
        "vms": {
            "11111111-0000-4000-8000-000000000001": {
                "label": "示例-日本",
                "host": "198.51.100.10",
                "ssh_port": 22,
                "hy2_ports": [40101, 40102],
                "ram_mb": 128,
            }
        },
        "nodes": [
            {
                "id": "demo-jp-hy2",
                "title": "🇯🇵 优选-日本",
                "vm_id": "11111111-0000-4000-8000-000000000001",
                "type": "hysteria2",
                "server": "198.51.100.10",
                "port": 40101,
                "mport": "40101,40102",
                "sni": "bing.com",
                "password": "dry_run_hy2_password_000",
                "up_mbps": 0,
                "down_mbps": 0,
            }
        ],
        "accounts": {
            "DryRunToken00001": {
                "uid": "u_admin",
                "label": "管理员 (Admin)",
                "is_admin": True,
                "hy2_pwds": {
                    "11111111-0000-4000-8000-000000000001": "dry_run_hy2_password_000",
                },
                "vless_uuids": {
                    "11111111-0000-4000-8000-000000000001": "11111111-2222-4333-8444-555555555555",
                },
            }
        },
        "relay_pools": {},
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(reg, f, ensure_ascii=False, indent=2)


def run_all(verbose: bool = True) -> int:
    t0 = time.monotonic()
    print("=" * 68)
    print(" 🧪 Sharizilla-NatNet 离线全栈回归测试套件 (Python + Shell/Protobuf + Worker JS)")
    print("=" * 68)

    # 1. Python unittest discovery
    loader = unittest.TestLoader()
    suite = loader.discover(TESTS_DIR, pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2 if verbose else 1)
    py_res = runner.run(suite)
    if not py_res.wasSuccessful():
        return 1

    # 2. Node.js Worker ES Module runtime contract suite
    worker_suites_label = "Worker/D1 suites"
    node_bin = shutil.which("node")
    worker_test = os.path.join(TESTS_DIR, "test_worker_runtime.mjs")
    if node_bin and os.path.isfile(worker_test):
        print("\n[Node.js] Running Worker ES Module runtime regression tests...")
        p_node = subprocess.run([node_bin, worker_test], capture_output=True, text=True)
        if p_node.stdout:
            print(p_node.stdout, end="" if p_node.stdout.endswith("\n") else "\n")
        if p_node.stderr:
            print(p_node.stderr, file=sys.stderr, end="" if p_node.stderr.endswith("\n") else "\n")
        if p_node.returncode != 0:
            return p_node.returncode
        m_suite = re.search(r"\((\d+)/\1\b", p_node.stdout or "")
        if m_suite:
            worker_suites_label = f"{m_suite.group(1)} Worker/D1 suites"
    else:
        print("\n[Warning] node 未安装，跳过 Worker JS 运行时回归测试")
        worker_suites_label = "0 Worker/D1 suites (skipped)"

    # 3. Portal topology + multi-module dry-run (uses live registry if present, else synthetic fixture)
    print("\n[Portal] Running update_worker_portal.py --dry-run --skip-tests...")
    reg_path = get_registry_path()
    tmp_dir = None
    env = os.environ.copy()
    try:
        if not os.path.exists(reg_path):
            tmp_dir = tempfile.mkdtemp(prefix="natnet_dryrun_")
            reg_path = os.path.join(tmp_dir, "nodes_registry.json")
            _build_synthetic_registry(reg_path)
            env.setdefault("PORTAL_REPORT_SECRET", "dry_run_report_secret_000000")
            env.setdefault("CF_PORTAL_ROOT_DOMAIN", "example.com")
            env.setdefault("CF_PORTAL_KV_ID", "0123456789abcdef0123456789abcdef")
            env.setdefault("CF_PORTAL_STORAGE_MODE", "kv_only")
        p_dry = subprocess.run(
            [
                sys.executable,
                os.path.join(SCRIPTS_DIR, "update_worker_portal.py"),
                "--registry",
                reg_path,
                "--dry-run",
                "--skip-tests",
            ],
            env=env,
            text=True,
        )
        if p_dry.returncode != 0:
            return p_dry.returncode
    finally:
        if tmp_dir and os.path.isdir(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)

    elapsed = time.monotonic() - t0
    print("=" * 68)
    print(f" ✅ ALL OFFLINE REGRESSION SUITES PASSED ({py_res.testsRun} Python tests + {worker_suites_label} + dry-run, {elapsed:.2f}s)")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    sys.exit(run_all(verbose="--quiet" not in sys.argv))
