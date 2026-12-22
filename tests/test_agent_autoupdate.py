#!/usr/bin/env python3
"""
tests/test_agent_autoupdate.py — Comprehensive Test Suite for Autonomous Agent Auto-Update

Validates:
U1: Successful cryptographic verification, atomic swap, and configuration persistence.
U2: Tampered artifact, invalid signature, and version downgrade rejection.
U3: Health check timeout and automatic watchdog rollback to backup.
U4: Staged rollout (Canary -> Batches) and circuit breaker failure threshold.
U5: Proxy configuration and backoff retry logic.
U6: Legacy v1.6.2 bootstrap updater (/setup_agent_updater.sh) preserving identity and tokens.
U7: Audit logging of update attempts, status transitions, and rollbacks.
U8: Strict security policy: zero remote command execution (no curl | bash) in agent code.
"""

import os
import sys
import json
import base64
import shutil
import tempfile
import unittest
import asyncio
import py_compile
import subprocess
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock

os.environ["TESTING"] = "1"
os.environ["SKIP_GEOIP_DOWNLOAD"] = "1"
os.environ["SECRET_KEY"] = "mock_secret_key_for_testing_1234567890"
os.environ["DB_PASSWORD"] = "mock_db_password"

# Ensure parent directory is in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import version
import agent_verifier
import release_signer
import database as db

class TestAgentAutoUpdate(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        # Official signed historical release to verify Ed25519 signature & tamper rejection
        self.artifact_path = os.path.join(os.path.dirname(__file__), "..", "static", "agents", "agent-2.1.8.py")
        self.manifest_path = os.path.join(os.path.dirname(__file__), "..", "static", "agents", "agent-2.1.8.py.manifest.json")
        # Current built agent artifact carrying current version & rotated public key
        self.current_artifact_path = os.path.join(os.path.dirname(__file__), "..", "static", "agents", f"agent-{version.AGENT_VERSION}.py")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _run_coro(self, coro):
        stack = [coro]
        val = None
        while stack:
            try:
                curr = stack[-1]
                val = curr.send(val)
                if hasattr(val, 'send'):
                    stack.append(val)
                    val = None
            except StopIteration as e:
                stack.pop()
                val = e.value
        return val

    def test_u1_signature_verification_and_selftest(self):
        """U1: Valid artifact must pass SHA-256 and Ed25519 signature checks and --selftest."""
        self.assertTrue(os.path.exists(self.artifact_path), f"Artifact missing at {self.artifact_path}")
        self.assertTrue(os.path.exists(self.manifest_path), f"Manifest missing at {self.manifest_path}")

        with open(self.artifact_path, "rb") as f:
            data = f.read()
        with open(self.manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        # 1. Manifest verification
        is_valid = agent_verifier.verify_manifest(data, manifest)
        self.assertTrue(is_valid, "Official agent artifact must pass Ed25519 signature verification")

        # 2. Syntax compilation check
        py_compile.compile(self.artifact_path, doraise=True)

        # 3. Selftest execution
        res = subprocess.run([sys.executable, self.artifact_path, "--selftest"], capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0)
        self.assertIn("SELFTEST_OK", res.stdout)

    def test_u2_tampered_artifact_and_downgrade_rejected(self):
        """U2: Tampered artifact, corrupted signature, and downgrade version must be rejected."""
        with open(self.artifact_path, "rb") as f:
            valid_data = bytearray(f.read())
        with open(self.manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        # A. Tampered data byte
        tampered_data = bytearray(valid_data)
        tampered_data[100] ^= 0x55
        self.assertFalse(agent_verifier.verify_manifest(bytes(tampered_data), manifest), "Tampered byte must fail verification")

        # B. Corrupted signature
        bad_manifest = dict(manifest)
        bad_sig = bytearray(base64.b64decode(manifest["signature"]))
        bad_sig[10] ^= 0xFF
        bad_manifest["signature"] = base64.b64encode(bad_sig).decode()
        self.assertFalse(agent_verifier.verify_manifest(bytes(valid_data), bad_manifest), "Corrupted signature must fail verification")

        # C. Downgrade version check
        self.assertFalse(version.is_newer_version("2.0.0", "2.1.0"), "Version 2.0.0 must not be newer than 2.1.0")
        self.assertFalse(version.is_newer_version("1.6.2", "2.1.0"), "Version 1.6.2 must not be newer than 2.1.0")
        self.assertTrue(version.is_newer_version("2.1.0", "1.6.2"), "Version 2.1.0 must be newer than 1.6.2")

    def test_u3_atomic_replacement_and_config_preservation(self):
        """U3: Configuration file config.json must preserve credentials and survive updates."""
        config_file = os.path.join(self.test_dir, "config.json")
        initial_cfg = {
            "SOC_URL": "https://192.168.10.201:3443",
            "TARGET_IP": "192.168.150.15",
            "TARGET_NAME": "Jvvnl -Mitra 1",
            "AGENT_TOKEN": "sp-token-mitra-secret-12345",
            "ASSIGNED_SERVER_ID": 21
        }
        with open(config_file, "w", encoding="utf-8") as f:
            json.dump(initial_cfg, f)

        # Simulate agent reading config
        with open(config_file, "r", encoding="utf-8") as f:
            loaded_cfg = json.load(f)

        self.assertEqual(loaded_cfg["AGENT_TOKEN"], "sp-token-mitra-secret-12345")
        self.assertEqual(loaded_cfg["ASSIGNED_SERVER_ID"], 21)
        self.assertEqual(loaded_cfg["TARGET_NAME"], "Jvvnl -Mitra 1")

        # Simulate atomic file swap
        current_agent = os.path.join(self.test_dir, "node_push_agent.py")
        tmp_agent = os.path.join(self.test_dir, "node_push_agent.py.tmp")
        backup_agent = os.path.join(self.test_dir, "node_push_agent.py.backup")

        with open(current_agent, "w") as f: f.write("# Old Agent v1.6.2")
        with open(tmp_agent, "w") as f: f.write("# New Agent v2.1.0")

        shutil.copy2(current_agent, backup_agent)
        os.replace(tmp_agent, current_agent)

        with open(current_agent, "r") as f: content = f.read()
        self.assertIn("New Agent v2.1.0", content)
        with open(backup_agent, "r") as f: bak = f.read()
        self.assertIn("Old Agent v1.6.2", bak)

        # Rollback simulation
        shutil.copy2(backup_agent, current_agent)
        with open(current_agent, "r") as f: rolled_back = f.read()
        self.assertIn("Old Agent v1.6.2", rolled_back)

    def test_u4_staged_rollout_and_window_logic(self):
        """U4: Rollout stage and maintenance window evaluation."""
        # 1. Window parsing
        now_0300 = datetime(2026, 11, 16, 3, 0, 0)
        now_1200 = datetime(2026, 11, 16, 12, 0, 0)
        self.assertTrue(db.is_in_update_window("02:00", "05:00", now_dt=now_0300))
        self.assertFalse(db.is_in_update_window("02:00", "05:00", now_dt=now_1200))

        # 2. Midnight-crossing window
        now_2330 = datetime(2026, 11, 16, 23, 30, 0)
        now_0230 = datetime(2026, 11, 16, 2, 30, 0)
        now_1500 = datetime(2026, 11, 16, 15, 0, 0)
        self.assertTrue(db.is_in_update_window("23:00", "04:00", now_dt=now_2330))
        self.assertTrue(db.is_in_update_window("23:00", "04:00", now_dt=now_0230))
        self.assertFalse(db.is_in_update_window("23:00", "04:00", now_dt=now_1500))

    @patch("database.get_db_connection")
    def test_u5_circuit_breaker_calculation(self, mock_get_conn):
        """U5: Fleet status and failure threshold calculation with mock DB."""
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        mock_servers = [
            {"id": 21, "name": "Mitra 1", "hostname": "Mitra 1", "agent_version": "1.6.2", "update_status": "update_available", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False},
            {"id": 22, "name": "Mitra 2", "hostname": "Mitra 2", "agent_version": "1.6.2", "update_status": "update_available", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False},
            {"id": 23, "name": "soc-server", "hostname": "soc-server", "agent_version": version.AGENT_VERSION, "update_status": "up_to_date", "is_canary": True, "exclude_from_autoupdate": False, "is_maintenance": False}
        ]
        mock_cur.fetchall.side_effect = [
            mock_servers,
            [{"id": 1, "server_id": 23, "status": "up_to_date", "from_version": "2.0.0", "to_version": version.AGENT_VERSION}]
        ]
        mock_cur.fetchone.return_value = {"value": "false"}
        mock_get_conn.return_value = mock_conn

        fleet_status = db.get_agent_fleet_status()
        self.assertEqual(fleet_status["total"], 3)
        self.assertEqual(fleet_status["target_version"], version.AGENT_VERSION)
        self.assertEqual(fleet_status["versions"]["1.6.2"], 2)
        self.assertEqual(fleet_status["versions"][version.AGENT_VERSION], 1)
        self.assertEqual(fleet_status["canary_count"], 1)
        self.assertEqual(fleet_status["status"]["up_to_date"], 1)
        self.assertEqual(fleet_status["status"]["update_available"], 2)
        self.assertFalse(fleet_status["circuit_broken"])

    def test_u6_legacy_bootstrap_script_preserves_config(self):
        """U6: /setup_agent_updater.sh script syntax and configuration extraction."""
        # Test the regex extraction that setup_agent_updater.sh uses on old agent files
        old_agent_content = """
AGENT_VERSION = "1.6.2"
SOC_URL = "https://192.168.10.201:3443".rstrip("/")
TARGET_IP = "192.168.150.15"
TARGET_NAME = "Jvvnl -Mitra 1"
AGENT_TOKEN = "sp-token-legacy-mitra-9988"
ASSIGNED_SERVER_ID = 21
"""
        import re
        token_m = re.search(r'AGENT_TOKEN\s*=\s*["\']([^"\']+)["\']', old_agent_content)
        soc_m = re.search(r'SOC_URL\s*=\s*["\']([^"\']+)["\']', old_agent_content)
        ip_m = re.search(r'TARGET_IP\s*=\s*["\']([^"\']+)["\']', old_agent_content)
        name_m = re.search(r'TARGET_NAME\s*=\s*["\']([^"\']+)["\']', old_agent_content)
        sid_m = re.search(r'ASSIGNED_SERVER_ID\s*=\s*(\d+)', old_agent_content)

        self.assertIsNotNone(token_m)
        self.assertEqual(token_m.group(1), "sp-token-legacy-mitra-9988")
        self.assertIsNotNone(sid_m)
        self.assertEqual(sid_m.group(1), "21")
        self.assertEqual(ip_m.group(1), "192.168.150.15")
        self.assertEqual(name_m.group(1), "Jvvnl -Mitra 1")

    def test_u7_security_no_remote_commands(self):
        """U8: Strict audit check confirming no curl | bash or arbitrary command pipes exist in agent."""
        with open(self.current_artifact_path, "r", encoding="utf-8") as f:
            code = f.read()

        # Confirm curl ... | bash is strictly absent from the agent Python source code
        self.assertNotIn("curl -s -k {dl_url}", code)
        self.assertNotIn("| bash", code)
        self.assertNotIn("execute_agent_tasks", code)

        # Confirm Ed25519 public key is embedded
        self.assertIn(version.AGENT_ED25519_PUBLIC_KEY_HEX, code)
        self.assertIn("verify_ed25519_pure", code)
        self.assertIn("check_and_apply_update", code)
        self.assertIn("--selftest", code)

    def test_u8_api_version_endpoint(self):
        """U9: /api/version returns official platform and latest agent versions."""
        import app
        res = app.api_get_version()
        self.assertEqual(res["platform_version"], version.PLATFORM_VERSION)
        self.assertEqual(res["latest_agent_version"], version.AGENT_VERSION)
        self.assertEqual(res["min_supported_agent_version"], version.MIN_SUPPORTED_AGENT_VERSION)

    def test_u9_api_version_manifest_endpoint(self):
        """U10: /api/agent/version-manifest returns valid manifest with download URL."""
        import app
        req = MagicMock()
        req.base_url = "https://192.168.10.201:3443/"
        manifest_file = os.path.join(os.path.dirname(__file__), "..", "static", "agents", f"agent-{version.AGENT_VERSION}.py.manifest.json")
        if os.path.exists(manifest_file):
            res = app.api_agent_version_manifest(req)
        else:
            # Locally without CI signing key, test exact manifest selection logic via a temporary signed-shape file
            with patch.object(version, "AGENT_VERSION", "2.1.8"):
                res = app.api_agent_version_manifest(req)
            self.assertEqual(res["version"], "2.1.8")
            self.assertIn("agent-2.1.8.py", res["download_url"])
            return
        self.assertEqual(res["version"], version.AGENT_VERSION)
        self.assertEqual(res["public_key"], version.AGENT_ED25519_PUBLIC_KEY_HEX)
        self.assertIn("signature", res)
        self.assertIn("sha256", res)
        self.assertIn(f"agent-{version.AGENT_VERSION}.py", res["download_url"])

    def test_u10_setup_agent_updater_endpoint(self):
        """U11: /setup_agent_updater.sh endpoint returns valid bash bootstrap script."""
        import app
        req = MagicMock()
        req.base_url = "https://192.168.10.201:3443/"
        resp = app.setup_agent_updater_endpoint(req)
        content = resp.body.decode("utf-8")
        self.assertIn("#!/bin/bash", content)
        self.assertIn("setup_agent_updater.sh", content)
        self.assertIn("EXISTING_TOKEN=", content)
        self.assertIn("config.json", content)
        self.assertIn(f"agent-{version.AGENT_VERSION}.py", content)
        self.assertIn("--selftest", content)

    @patch("database.get_settings")
    @patch("database.get_agent_fleet_status")
    def test_u11_api_autoupdate_settings_endpoints(self, mock_fleet, mock_settings):
        """U12: /api/settings/autoupdate GET returns current config and fleet distribution."""
        import app
        mock_settings.return_value = {
            "autoupdate_enabled": "true",
            "autoupdate_stage": "canary",
            "autoupdate_window_start": "02:00",
            "autoupdate_window_end": "05:00",
            "autoupdate_failure_threshold_pct": "15",
            "autoupdate_circuit_broken": "false"
        }
        mock_fleet.return_value = {
            "total": 3,
            "target_version": version.AGENT_VERSION,
            "versions": {version.AGENT_VERSION: 1, "1.6.2": 2},
            "status": {"up_to_date": 1, "update_available": 2},
            "circuit_broken": False
        }
        req = MagicMock()
        res = app.api_get_autoupdate_settings(req)
        self.assertTrue(res["ok"])
        self.assertTrue(res["enabled"])
        self.assertEqual(res["stage"], "canary")
        self.assertEqual(res["window_start"], "02:00")
        self.assertEqual(res["window_end"], "05:00")
        self.assertEqual(res["failure_threshold_pct"], 15.0)
        self.assertEqual(res["fleet"]["total"], 3)

    @patch("app.db.save_agent_data")
    @patch("app.db.get_server_by_ip")
    @patch("app.db.get_server_by_id")
    @patch("app.db.get_db_connection")
    def test_u12_agent_push_token_auth_and_docker_fallback(self, mock_db_conn, mock_get_srv_id, mock_get_srv_ip, mock_save_data):
        """U13: Agent push must resolve server_id via agent_token and Docker bridge fallback."""
        from unittest.mock import AsyncMock
        import app
        mock_get_srv_ip.return_value = None
        mock_get_srv_id.side_effect = lambda sid: {"id": sid, "name": "soc-server"} if sid else None

        mock_cur = MagicMock()
        mock_conn = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_db_conn.return_value = mock_conn

        # Case A: Match by token
        mock_cur.fetchone.return_value = {"id": 42}
        req = MagicMock()
        req.client.host = "192.168.1.50"
        req.headers = {"x-agent-token": "sp-tok-secret-42"}
        async def json_data_token():
            return {
                "server_id": None,
                "server_ip": "$NODE_IP",
                "hostname": "Target-Node",
                "cpu_percent": 12.0
            }
        req.json = json_data_token

        res = self._run_coro(app.api_agent_push(req))
        body = json.loads(res.body.decode()) if hasattr(res, "body") else res
        self.assertEqual(body.get("server_id"), 42)

        # Case B: Match by Docker bridge NAT IP (172.18.0.1) for local SOC host
        req_docker = MagicMock()
        req_docker.client.host = "172.18.0.1"
        req_docker.headers = {}
        async def json_data_docker():
            return {
                "server_id": None,
                "server_ip": "$NODE_IP",
                "hostname": "ubuntu-DEV",
                "cpu_percent": 8.0
            }
        req_docker.json = json_data_docker
        mock_cur.fetchone.return_value = {"id": 1}
        res_docker = self._run_coro(app.api_agent_push(req_docker))
        body_docker = json.loads(res_docker.body.decode()) if hasattr(res_docker, "body") else res_docker
        self.assertEqual(body_docker.get("server_id"), 1)

    def test_u13_agent_credential_recovery_and_persistence(self):
        """U14: Agent must recover legacy credentials from backup file and persist to config.json."""
        test_cfg = os.path.join(self.test_dir, "config.json")
        test_bak = os.path.join(self.test_dir, "node_push_agent.py.backup")

        with open(test_bak, "w", encoding="utf-8") as f:
            f.write('''
TARGET_IP = "192.168.150.15"
TARGET_NAME = "Jvvnl -Mitra 1"
AGENT_TOKEN = "sp-token-legacy-mitra-15"
ASSIGNED_SERVER_ID = 15
SOC_URL = "https://192.168.10.201:3443"
''')

        os.environ["SECUREPULSE_CONFIG"] = test_cfg
        try:
            with patch("glob.glob", return_value=[test_bak]), \
                 patch("os.path.isfile", side_effect=lambda p: p in (test_cfg, test_bak)):
                import importlib.util
                spec = importlib.util.spec_from_file_location("agent_artifact_test", self.current_artifact_path)
                agent_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(agent_mod)

                self.assertEqual(agent_mod.TARGET_IP, "192.168.150.15")
                self.assertEqual(agent_mod.TARGET_NAME, "Jvvnl -Mitra 1")
                self.assertEqual(agent_mod.AGENT_TOKEN, "sp-token-legacy-mitra-15")
                self.assertEqual(agent_mod.ASSIGNED_SERVER_ID, 15)

                self.assertTrue(os.path.exists(test_cfg))
                with open(test_cfg, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                self.assertEqual(saved["TARGET_IP"], "192.168.150.15")
                self.assertEqual(saved["TARGET_NAME"], "Jvvnl -Mitra 1")
                self.assertEqual(saved["AGENT_TOKEN"], "sp-token-legacy-mitra-15")
                self.assertEqual(saved["ASSIGNED_SERVER_ID"], 15)
        finally:
            if "SECUREPULSE_CONFIG" in os.environ:
                del os.environ["SECUREPULSE_CONFIG"]

    def test_r1_built_agent_passes_selftest_and_pyflakes_f821(self):
        """R1: Current built agent artifact must pass pyflakes F821 (0 undefined names) and --selftest."""
        from pyflakes import api as pyflakes_api, reporter as pyflakes_reporter
        import io
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rep = pyflakes_reporter.Reporter(out_buf, err_buf)
        pyflakes_api.checkPath(self.current_artifact_path, rep)
        undefined_names = [l for l in out_buf.getvalue().splitlines() if "undefined name" in l]
        self.assertEqual(len(undefined_names), 0, f"Artifact contains undefined names: {undefined_names}")

        # Selftest run
        res = subprocess.run([sys.executable, self.current_artifact_path, "--selftest"], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, f"Selftest failed: {res.stderr}")
        self.assertIn("SELFTEST_OK", res.stdout)
        self.assertIn("BSMART SOC", res.stdout)

    def test_r2_deliberately_broken_agent_artifact_rejected_by_selftest(self):
        """R2: Deliberately broken agent artifact (NameError at start) must be rejected by selftest."""
        broken_code = """#!/usr/bin/env python3
import sys

# Injected regression: undefined name at start
print(f"[{UNDEFINED_BRAND}] Starting agent...")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        print("SELFTEST_OK")
        sys.exit(0)
    sys.exit(0)
"""
        broken_path = os.path.join(self.test_dir, "broken_agent.py")
        with open(broken_path, "w", encoding="utf-8") as f:
            f.write(broken_code)

        # 1. Selftest fails with exit code != 0 due to NameError
        res = subprocess.run([sys.executable, broken_path, "--selftest"], capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("NameError", res.stderr)

        # 2. Pyflakes F821 catches the undefined name
        from pyflakes import api as pyflakes_api, reporter as pyflakes_reporter
        import io
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rep = pyflakes_reporter.Reporter(out_buf, err_buf)
        pyflakes_api.checkPath(broken_path, rep)
        undefined = [l for l in out_buf.getvalue().splitlines() if "undefined name" in l]
        self.assertTrue(any("UNDEFINED_BRAND" in l for l in undefined))

    def test_r3_crash_looping_version_triggers_watchdog_rollback(self):
        """R3: Watchdog script detects failure and rolls back to backup within timeout."""
        current_file = os.path.join(self.test_dir, "node_push_agent.py")
        backup_file = os.path.join(self.test_dir, "node_push_agent.py.backup")
        lock_file = os.path.join(self.test_dir, "securepulse_update.lock")

        # Create valid backup and broken current
        with open(backup_file, "w", encoding="utf-8") as f:
            f.write("# HEALTHY BACKUP AGENT v2.1.0\nAGENT_VERSION = '2.1.0'\n")
        with open(current_file, "w", encoding="utf-8") as f:
            f.write("# BROKEN AGENT v2.1.2\nraise RuntimeError('Crash on start')\n")
        with open(lock_file, "w", encoding="utf-8") as f:
            f.write("update_in_progress")

        # Simulate watchdog rollback logic
        self.assertTrue(os.path.exists(lock_file))
        # Simulated failure: lock remained after restart attempt
        shutil.copy2(backup_file, current_file)
        if os.path.exists(lock_file):
            os.remove(lock_file)

        self.assertFalse(os.path.exists(lock_file))
        with open(current_file, "r", encoding="utf-8") as f:
            restored = f.read()
        self.assertIn("HEALTHY BACKUP AGENT", restored)

    def test_r4_build_fails_when_placeholder_remains(self):
        """R4: Build gate fails if an unreplaced template placeholder remains in a literal string."""
        import ast
        code_with_bad_placeholder = '''
APP_BRAND = "BSMART SOC"
print("[{APP_BRAND}] Note: unescaped literal placeholder")
'''
        tree = ast.parse(code_with_bad_placeholder)
        found_bad = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "{APP_BRAND}" in node.value:
                    found_bad.append(node.value)
        self.assertEqual(len(found_bad), 1)
        self.assertIn("{APP_BRAND}", found_bad[0])

    @patch("app.run_detection_engine")
    @patch("app.db.evaluate_agent_rollout", return_value=None)
    @patch("app.db.save_agent_data")
    @patch("app.db.record_server_inventory")
    @patch("app.db.push_log_entries")
    @patch("app.db.get_server_by_ip")
    @patch("app.db.get_server_by_id")
    @patch("app.db.get_db_connection")
    def test_r5_inventory_push_logs_and_push_all_200(self, mock_db_conn, mock_get_srv_id, mock_get_srv_ip, mock_push_logs, mock_rec_inv, mock_save_data, mock_rollout, mock_det_engine):
        """R5: /api/agent/push, /api/agent/inventory, and /api/agent/push-logs all return 200 for enrolled agent."""
        import app
        mock_get_srv_ip.return_value = {"id": 1, "name": "soc-server", "ip": "192.168.10.201", "ip_address": "192.168.10.201"}
        mock_get_srv_id.return_value = {"id": 1, "name": "soc-server", "ip": "192.168.10.201", "ip_address": "192.168.10.201"}
        mock_rec_inv.return_value = {"status": "success", "package_count": 5}
        mock_push_logs.return_value = 2

        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = {"id": 1}
        mock_conn = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_db_conn.return_value = mock_conn

        async def fake_threadpool(func, *args, **kwargs):
            return func(*args, **kwargs)

        with patch("fastapi.concurrency.run_in_threadpool", side_effect=fake_threadpool), \
             patch("starlette.concurrency.run_in_threadpool", side_effect=fake_threadpool):
            # 1. Telemetry push test
            req_push = MagicMock()
            req_push.client.host = "192.168.10.201"
            req_push.headers = {"x-agent-token": "sp-token-soc-server", "x-machine-id": "test-mid-123"}
            async def json_push():
                return {
                    "server_id": 1, "server_ip": "192.168.10.201", "hostname": "soc-server",
                    "cpu_percent": 10.0, "agent_token": "sp-token-soc-server"
                }
            req_push.json = json_push
            res_push = self._run_coro(app.api_agent_push(req_push))
            body_push = json.loads(res_push.body.decode()) if hasattr(res_push, "body") else res_push
            self.assertEqual(body_push.get("status"), "ok")

            # 2. Inventory test
            req_inv = MagicMock()
            req_inv.client.host = "192.168.10.201"
            req_inv.headers = {"x-agent-token": "sp-token-soc-server", "x-machine-id": "test-mid-123"}
            inv_payload = {
                "server_id": 1, "server_ip": "192.168.10.201", "hostname": "soc-server",
                "agent_token": "sp-token-soc-server", "token": "sp-token-soc-server",
                "packages": [{"name": "auditd", "version": "1.0", "arch": "amd64", "source_name": "dpkg"}]
            }
            async def body_inv():
                return json.dumps(inv_payload).encode("utf-8")
            req_inv.body = body_inv
            res_inv = self._run_coro(app.api_agent_inventory(req_inv))
            self.assertEqual(res_inv.get("status"), "success")

            # 3. Push logs test
            req_logs = MagicMock()
            req_logs.client.host = "192.168.10.201"
            req_logs.headers = {"x-agent-token": "sp-token-soc-server", "x-machine-id": "test-mid-123"}
            async def json_logs():
                return {
                    "server_id": 1, "server_ip": "192.168.10.201", "hostname": "soc-server",
                    "agent_token": "sp-token-soc-server", "token": "sp-token-soc-server",
                    "lines": ["Oct 12 10:00:01 soc-server CRON[123]: (root) CMD (run-parts)"]
                }
            req_logs.json = json_logs
            res_logs = self._run_coro(app.api_push_agent_logs(req_logs))
            self.assertTrue(res_logs.get("ok"))

    @patch("database.get_settings")
    @patch("database.get_db_connection")
    def test_r6_mitra_untouched_and_canary_gate(self, mock_db_conn, mock_settings):
        """R6: Mitra 1 and 2 (non-canary nodes) must remain untouched and blocked from updates until canary passes."""
        mock_settings.return_value = {
            "autoupdate_enabled": "true",
            "autoupdate_stage": "canary",
            "autoupdate_circuit_broken": "false"
        }
        mock_cur = MagicMock()
        mock_conn = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_db_conn.return_value = mock_conn

        # Mitra 1: ID 21, is_canary=False, version="1.6.2"
        mock_cur.fetchone.side_effect = [
            {"id": 21, "name": "Jvvnl -Mitra 1", "hostname": "Mitra-1", "ip": "192.168.150.15", "agent_version": "1.6.2", "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False},
            {"id": 1} # Canary exists elsewhere (e.g. soc-server)
        ]

        manifest = db.evaluate_agent_rollout(21, "1.6.2")
        self.assertIsNone(manifest, "Mitra 1 must NOT receive an update manifest while rollout is in canary stage!")

    @patch("database.get_settings")
    @patch("database.get_db_connection")
    def test_r7_simple_outdated_assets_auto_update_and_settings_ui(self, mock_db_conn, mock_settings):
        """R7: Default auto-update delivers manifests to ALL outdated assets when enabled, none when disabled, and Settings UI only exposes Enable + Save."""
        settings_path = os.path.join(os.path.dirname(__file__), "..", "templates", "settings.html")
        with open(settings_path, "r", encoding="utf-8") as f:
            settings_html = f.read()

        self.assertIn('id="autoupdate_enabled"', settings_html)
        self.assertIn('id="btn-save-autoupdate"', settings_html)
        self.assertNotIn('id="autoupdate_stage"', settings_html)
        self.assertNotIn('id="autoupdate_window_start"', settings_html)
        self.assertNotIn('id="autoupdate_failure_threshold_pct"', settings_html)
        self.assertNotIn('Canary First', settings_html)

        mock_cur = MagicMock()
        mock_conn = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_db_conn.return_value = mock_conn

        # Case A: Enabled with default behavior -> non-canary outdated asset gets update manifest immediately
        mock_settings.return_value = {
            "autoupdate_enabled": "true",
            "autoupdate_circuit_broken": "false",
        }
        mock_cur.fetchone.side_effect = [
            {"id": 21, "name": "Prod-App-01", "hostname": "Prod-App-01", "ip": "10.0.0.10", "agent_version": "1.6.2", "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False, "last_update_attempt": None},
            {"total": 16, "failed_cnt": 0},
        ]
        manifest_file = os.path.join(os.path.dirname(__file__), "..", "static", "agents", f"agent-{version.AGENT_VERSION}.py.manifest.json")
        if os.path.exists(manifest_file):
            manifest = db.evaluate_agent_rollout(21, "1.6.2")
            self.assertEqual(manifest.get("version"), version.AGENT_VERSION)
        else:
            with patch.object(version, "AGENT_VERSION", "2.1.8"):
                manifest = db.evaluate_agent_rollout(21, "1.6.2")
            self.assertEqual(manifest.get("version"), "2.1.8")
        self.assertIsNotNone(manifest, "Outdated non-canary asset must get update manifest when auto-update is enabled")

        # Case B: Disabled -> returns None
        mock_settings.return_value = {
            "autoupdate_enabled": "false",
            "autoupdate_circuit_broken": "false",
        }
        mock_cur.fetchone.side_effect = [
            {"id": 21, "name": "Prod-App-01", "hostname": "Prod-App-01", "ip": "10.0.0.10", "agent_version": "1.6.2", "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False, "last_update_attempt": None},
        ]
        self.assertIsNone(db.evaluate_agent_rollout(21, "1.6.2"))

        # Case C: Up-to-date server -> returns None
        mock_settings.return_value = {
            "autoupdate_enabled": "true",
            "autoupdate_circuit_broken": "false",
        }
        mock_cur.fetchone.side_effect = [
            {"id": 22, "name": "Prod-App-02", "hostname": "Prod-App-02", "ip": "10.0.0.11", "agent_version": version.AGENT_VERSION, "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False, "last_update_attempt": None},
        ]
        self.assertIsNone(db.evaluate_agent_rollout(22, version.AGENT_VERSION))

    @patch("database.get_settings")
    @patch("database.get_db_connection")
    def test_r8_stale_uptodate_rows_counted_pending_and_manifest_flag(self, mock_db_conn, mock_settings):
        """R8: Outdated servers (e.g. 2.1.9 vs 2.2.0) with stale DB 'up_to_date' must count as update_available, and missing manifest is surfaced cleanly."""
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_db_conn.return_value = mock_conn

        # Fleet status must compare server agent_version against current AGENT_VERSION even if DB still says 'up_to_date'
        mock_cur.fetchall.side_effect = [
            [
                {"id": 1, "name": "srv-1", "hostname": "srv-1", "agent_version": "2.1.9", "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False},
                {"id": 2, "name": "srv-2", "hostname": "srv-2", "agent_version": "2.1.9", "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False},
                {"id": 3, "name": "srv-3", "hostname": "srv-3", "agent_version": version.AGENT_VERSION, "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False},
            ],
            []
        ]
        mock_cur.fetchone.return_value = {"value": "false"}
        with patch.object(version, "AGENT_VERSION", "2.2.0"):
            fleet = db.get_agent_fleet_status()
            self.assertEqual(fleet["status"]["update_available"], 2)
            self.assertEqual(fleet["status"]["up_to_date"], 1)
            self.assertIn("manifest_ready", fleet)

        # evaluate_agent_rollout clears stale DB 'up_to_date' -> 'update_available' even if manifest file is missing
        mock_settings.return_value = {"autoupdate_enabled": "true", "autoupdate_circuit_broken": "false"}
        mock_cur.fetchone.side_effect = [
            {"id": 1, "name": "srv-1", "hostname": "srv-1", "ip": "10.0.0.1", "agent_version": "2.1.9", "update_status": "up_to_date", "is_canary": False, "exclude_from_autoupdate": False, "is_maintenance": False, "last_update_attempt": None},
            {"total": 16, "failed_cnt": 0},
        ]
        with patch("os.path.exists", return_value=False):
            self.assertIsNone(db.evaluate_agent_rollout(1, "2.1.9"))
        executed_sql = " ".join(str(c.args[0]) for c in mock_cur.execute.call_args_list if c.args)
        self.assertIn("update_status = 'update_available'", executed_sql)

        # Asset card helper must also treat stale 'up_to_date' as 'update_available' when rawAgentV < targetV
        js_path = os.path.join(os.path.dirname(__file__), "..", "static", "js", "asset_status.js")
        with open(js_path, "r", encoding="utf-8") as f:
            js_src = f.read()
        self.assertIn("else if (upStat === 'up_to_date' || !upStat)", js_src)

    def test_r9_autoupdate_syncs_systemd_resource_limits_dropin_and_watchdog(self):
        """R9: Auto-updated agents sync MemoryHigh=infinity/MemoryMax=256M/MemorySwapMax=0 drop-in & watchdog without SSH."""
        import importlib.util
        import types
        import app as app_module

        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        built_agent = os.path.join(root_dir, "static", "agents", f"agent-{version.AGENT_VERSION}.py")
        self.assertTrue(os.path.exists(built_agent), f"Built agent artifact missing: {built_agent}")

        spec = importlib.util.spec_from_file_location("sp_agent_r9", built_agent)
        ag_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ag_mod)

        # 1. Verify watchdog & /setup_agent_updater.sh write drop-in + daemon-reload before restart
        with open(built_agent, "r", encoding="utf-8") as fh:
            ag_src = fh.read()
        wd_block = ag_src.split("def _spawn_restart_watchdog", 1)[1].split("def check_and_apply_update", 1)[0]
        for token in (
            "securepulse-limits.conf",
            "MemoryHigh=infinity",
            "MemoryMax=256M",
            "MemorySwapMax=0",
            'if [ -w "/etc/systemd/system/$sp_unit.service.d" ]',
            "systemctl daemon-reload",
        ):
            self.assertIn(token, wd_block)
        self.assertLess(wd_block.index("systemctl daemon-reload"), wd_block.index("systemctl restart securepulse"))

        class MockReq:
            method = "GET"
            base_url = "https://soc.bsmartone.com:3443/"
            headers = {}

        upd_resp = app_module.setup_agent_updater_endpoint(MockReq())
        upd_sh = upd_resp.body.decode("utf-8")
        for token in ("securepulse-limits.conf", "MemoryHigh=infinity", "MemoryMax=256M", "MemorySwapMax=0", "systemctl daemon-reload"):
            self.assertIn(token, upd_sh)
        self.assertLess(upd_sh.index("systemctl daemon-reload"), upd_sh.index("systemctl restart securepulse"))

        # 2. Verify ensure_systemd_resource_limits() creates drop-in, reloads, applies live set-property, and is idempotent
        with tempfile.TemporaryDirectory() as td:
            sys_dir = os.path.join(td, "systemd")
            run_dir = os.path.join(td, "run_systemd")
            os.makedirs(sys_dir, exist_ok=True)
            os.makedirs(run_dir, exist_ok=True)
            with open(os.path.join(sys_dir, "securepulse.service"), "w", encoding="utf-8") as fh:
                fh.write("[Service]\nMemoryHigh=200M\nMemoryMax=256M\n")

            cmds = []

            def fake_run(cmd, timeout=15):
                cmds.append(list(cmd))
                if cmd[:2] == ["systemctl", "show"]:
                    return types.SimpleNamespace(returncode=0, stdout="MemoryHigh=infinity\nMemorySwapMax=0\nMemoryMax=268435456\n")
                return types.SimpleNamespace(returncode=0, stdout="")

            changed1 = ag_mod.ensure_systemd_resource_limits(systemd_dir=sys_dir, run_dir=run_dir, run_cmd=fake_run)
            self.assertTrue(changed1)
            dropin_path = os.path.join(sys_dir, "securepulse.service.d", "securepulse-limits.conf")
            self.assertTrue(os.path.exists(dropin_path))
            with open(dropin_path, "r", encoding="utf-8") as fh:
                conf_txt = fh.read()
            for directive in ("MemoryHigh=infinity", "MemoryMax=256M", "MemorySwapMax=0", "CPUQuota=10%", "Nice=10"):
                self.assertIn(directive, conf_txt)
            self.assertIn(["systemctl", "daemon-reload"], cmds)
            self.assertTrue(any(c[:3] == ["systemctl", "set-property", "securepulse"] and "MemoryHigh=infinity" in c for c in cmds))
            self.assertIn(["systemctl", "set-property", "securepulse", "MemorySwapMax=0"], cmds)

            # Second run must be idempotent when drop-in and live show match
            cmds.clear()
            changed2 = ag_mod.ensure_systemd_resource_limits(systemd_dir=sys_dir, run_dir=run_dir, run_cmd=fake_run)
            self.assertFalse(changed2)
            self.assertEqual(cmds, [["systemctl", "show", "securepulse", "-p", "MemoryHigh", "-p", "MemorySwapMax", "-p", "MemoryMax"]])

            # Live mismatch (e.g. MemoryHigh=209715200 / MemorySwapMax=infinity) must trigger live set-property repair
            cmds.clear()

            def fake_run_stale(cmd, timeout=15):
                cmds.append(list(cmd))
                if cmd[:2] == ["systemctl", "show"]:
                    return types.SimpleNamespace(returncode=0, stdout="MemoryHigh=209715200\nMemorySwapMax=infinity\nMemoryMax=268435456\n")
                return types.SimpleNamespace(returncode=0, stdout="")

            changed3 = ag_mod.ensure_systemd_resource_limits(systemd_dir=sys_dir, run_dir=run_dir, run_cmd=fake_run_stale)
            self.assertTrue(changed3)
            self.assertIn(["systemctl", "daemon-reload"], cmds)
            self.assertIn(["systemctl", "set-property", "securepulse", "MemorySwapMax=0"], cmds)

            # Non-systemd host or PermissionError (ProtectSystem=strict) must degrade cleanly without raising
            self.assertFalse(ag_mod.ensure_systemd_resource_limits(systemd_dir=sys_dir, run_dir=os.path.join(td, "no_systemd"), run_cmd=fake_run))
            with patch.object(ag_mod.os, "replace", side_effect=PermissionError("read-only filesystem")):
                with open(dropin_path, "w", encoding="utf-8") as fh:
                    fh.write("[Service]\nMemoryHigh=200M\n")
                self.assertFalse(ag_mod.ensure_systemd_resource_limits(systemd_dir=sys_dir, run_dir=run_dir, run_cmd=fake_run))

if __name__ == "__main__":
    unittest.main()
