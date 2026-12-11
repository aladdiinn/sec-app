import importlib.util
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

os.environ["TESTING"] = "1"
os.environ["SECRET_KEY"] = "test-secret-key-32-chars-long-abc"
os.environ["DB_PASSWORD"] = "testpassword"

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT_DIR)

import app as app_module
import app_siem_db

_COLLECTOR_PATH = os.path.join(ROOT_DIR, "app_collector", "app_collector.py")
_SPEC = importlib.util.spec_from_file_location("app_collector_mod", _COLLECTOR_PATH)
app_collector = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(app_collector)


class _DummyCursor:
    def __init__(self, fetchone_seq=None, fetchall_seq=None):
        self.executed = []
        self._fetchone_seq = list(fetchone_seq or [])
        self._fetchall_seq = list(fetchall_seq or [])
        self.rowcount = 1

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        self.executed.append((str(sql), params))

    def fetchone(self):
        if self._fetchone_seq:
            return self._fetchone_seq.pop(0)
        return None

    def fetchall(self):
        if self._fetchall_seq:
            return self._fetchall_seq.pop(0)
        return []


class _DummyConn:
    def __init__(self, cur):
        self._cur = cur
        self.committed = False
        self.closed = False

    def cursor(self):
        return self._cur

    def commit(self):
        self.committed = True

    def rollback(self):
        pass

    def close(self):
        self.closed = True


class TestPythonAndUniversalWebSiem(unittest.TestCase):
    def setUp(self):
        with app_module._cross_log_lock:
            app_module._recent_cross_log_db_errors.clear()
            app_module._recent_cross_log_web_events.clear()
        with app_module._sqli_lock:
            app_module._sqli_tracker.clear()
        app_module._apps_cache.clear()

    def test_parse_web_access_log_supports_tomcat_nginx_uvicorn_tornado_django(self):
        # 1. Tomcat / Nginx / Gunicorn combined
        m1 = app_module._parse_web_access_log(
            '198.51.100.10 - alice [11/Dec/2026:15:00:00 +0530] "GET /api/items?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
        )
        self.assertIsNotNone(m1)
        self.assertEqual((m1["ip"], m1["user"], m1["method"], m1["path"], m1["status"], m1["bytes"]),
                         ("198.51.100.10", "alice", "GET", "/api/items?id=1", "200", "512"))

        # 2. Uvicorn default access log (with :port and optional timestamp prefix)
        m2 = app_module._parse_web_access_log(
            'INFO:     203.0.113.55:51234 - "POST /api/login?pwd=secret HTTP/1.1" 401 Unauthorized'
        )
        self.assertIsNotNone(m2)
        self.assertEqual((m2["ip"], m2["method"], m2["path"], m2["status"]),
                         ("203.0.113.55", "POST", "/api/login?pwd=secret", "401"))

        m2_v6 = app_module._parse_web_access_log(
            '2026-12-11 15:05:00,100 INFO:     [::1]:54321 - "GET /docs HTTP/1.1" 200 OK'
        )
        self.assertIsNotNone(m2_v6)
        self.assertEqual((m2_v6["ip"], m2_v6["method"], m2_v6["path"], m2_v6["status"]),
                         ("::1", "GET", "/docs", "200"))

        # 3. Tornado access log
        m3 = app_module._parse_web_access_log(
            'WARNING:tornado.access:404 GET /admin/.env (198.51.100.9) 3.12ms'
        )
        self.assertIsNotNone(m3)
        self.assertEqual((m3["ip"], m3["method"], m3["path"], m3["status"]),
                         ("198.51.100.9", "GET", "/admin/.env", "404"))

        # 4. Django runserver log
        m4 = app_module._parse_web_access_log(
            '[11/Dec/2026 15:05:00] "GET /search?q=test HTTP/1.1" 200 1024'
        )
        self.assertIsNotNone(m4)
        self.assertEqual((m4["method"], m4["path"], m4["status"], m4["bytes"]),
                         ("GET", "/search?q=test", "200", "1024"))

    def test_noise_filter_handles_uvicorn_end_of_line_status(self):
        # Trailing 200 on static asset -> noise (dropped)
        static_ok = 'INFO:     10.10.10.5:51234 - "GET /static/app.js HTTP/1.1" 200'
        self.assertTrue(app_collector.is_noise_tomcat_access_log(static_ok))
        self.assertTrue(app_module.is_noise_tomcat_access_log(static_ok))

        # Status 500 on static asset -> NOT noise (kept)
        static_err = 'INFO:     10.10.10.5:51234 - "GET /static/app.js HTTP/1.1" 500'
        self.assertFalse(app_collector.is_noise_tomcat_access_log(static_err))
        self.assertFalse(app_module.is_noise_tomcat_access_log(static_err))

        # SQLi probe on 200 -> NOT noise, NOT routine
        sqli_ok = 'INFO:     10.10.10.5:51234 - "GET /api/data?id=1\' UNION SELECT 1,2-- HTTP/1.1" 200'
        self.assertFalse(app_collector.is_noise_tomcat_access_log(sqli_ok))
        self.assertFalse(app_collector.is_routine_access_line(sqli_ok))

        # Routine GET API health hit -> routine candidate for aggregation
        routine = 'INFO:     10.10.10.5:51234 - "GET /api/ping HTTP/1.1" 200 OK'
        self.assertTrue(app_collector.is_routine_access_line(routine))

    def test_edge_secret_redaction_preserves_attacks_and_masks_creds(self):
        raw = 'INFO: 10.0.0.1:444 - "POST /login?username=alice&pwd=MySecret99&otp=123456 HTTP/1.1" 401 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc postgres://u:s3cr3t@10.0.0.2:5432/db'
        red = app_collector.redact_edge_secrets(raw)
        self.assertIn("username=alice", red)
        self.assertIn("pwd=******", red)
        self.assertIn("otp=******", red)
        self.assertNotIn("MySecret99", red)
        self.assertNotIn("123456", red)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9.abc", red)
        self.assertNotIn("s3cr3t", red)

    def test_collector_port_isolated_discovery_for_python_and_tomcat_on_same_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            bot1_dir = os.path.join(tmp, "consumer-bot-1")
            bot2_dir = os.path.join(tmp, "consumer-bot-2")
            tc_logs = os.path.join(tmp, "tomcat-8080", "logs")
            os.makedirs(bot1_dir)
            os.makedirs(bot2_dir)
            os.makedirs(tc_logs)

            nohup1 = os.path.realpath(os.path.join(bot1_dir, "nohup.out"))
            nohup2 = os.path.realpath(os.path.join(bot2_dir, "nohup.out"))
            tc_cat = os.path.realpath(os.path.join(tc_logs, "catalina.out"))
            tc_acc = os.path.realpath(os.path.join(tc_logs, "localhost_access_log.2026-12-11.txt"))
            for p in (nohup1, nohup2, tc_cat, tc_acc):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("")

            ss_output = "\n".join([
                'LISTEN 0 2048 0.0.0.0:8000 0.0.0.0:* users:(("python3",pid=500458,fd=3),("uvicorn",pid=481030,fd=3))',
                'LISTEN 0 2048 0.0.0.0:8001 0.0.0.0:* users:(("uvicorn",pid=3699447,fd=14))',
                'LISTEN 0 100  *:8080       *:*       users:(("java",pid=1003835,fd=64))',
            ])

            fake_ss = MagicMock(stdout=ss_output)

            def _fake_inspect(pid, active_files, seen_paths, tomcat_dirs, matched_services):
                if pid in ("481030", "500458"):
                    app_collector._add_web_file(active_files, seen_paths, nohup1, "web_app")
                elif pid == "3699447":
                    app_collector._add_web_file(active_files, seen_paths, nohup2, "web_app")
                elif pid == "1003835":
                    tomcat_dirs.append(os.path.realpath(tc_logs))

            with patch.object(app_collector.sys, "platform", "linux"), \
                 patch.object(app_collector.subprocess, "run", return_value=fake_ss), \
                 patch.object(app_collector, "_extract_cmdline_and_pid_tree", side_effect=lambda p: p), \
                 patch.object(app_collector, "_inspect_pid_for_web_logs", side_effect=_fake_inspect), \
                 patch.object(app_collector, "_find_nginx_proxy_logs_for_port"):
                res_8000 = app_collector.find_web_log_files("8000")
                res_8080 = app_collector.find_tomcat_log_files("8080")

            self.assertEqual(res_8000, [{"path": nohup1, "source": "web_app"}])
            paths_8080 = {x["path"]: x["source"] for x in res_8080}
            self.assertEqual(paths_8080, {tc_acc: "tomcat_access", tc_cat: "tomcat_catalina"})
            self.assertNotIn(nohup1, paths_8080)

    def test_api_app_events_ingests_uvicorn_sqli_psycopg2_and_memoryerror(self):
        cur = _DummyCursor(fetchone_seq=[None, {"id": 99}, None, {"id": 100}])
        conn = _DummyConn(cur)
        req = MagicMock()
        req.headers = {"X-Enrollment-Token": "tok-py"}

        payload = {
            "app_id": 12,
            "node_name": "HES-BOT-1",
            "role": "web",
            "events": [
                {
                    "source": "web_app",
                    "file": "/application/HES/consumer-bot-1/nohup.out",
                    "line": 'INFO:     198.51.100.77:51234 - "GET /api/consumers?pwd=mysecret&id=1\' UNION SELECT 1,2-- HTTP/1.1" 500 Internal Server Error',
                },
                {
                    "source": "web_app",
                    "file": "/application/HES/consumer-bot-1/nohup.out",
                    "line": 'psycopg2.errors.SyntaxError: ERROR: syntax error at or near "UNION"',
                },
                {
                    "source": "web_app",
                    "file": "/application/HES/consumer-bot-1/nohup.out",
                    "line": "MemoryError: Unable to allocate 512.0 MiB for array",
                },
            ],
        }

        with patch.object(app_module, "get_client_ip", return_value="10.0.15.122"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 21, "application_id": 12, "project_id": 4}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn), \
             patch.object(app_module.db, "is_request_allowlisted", return_value=False), \
             patch.object(app_module, "is_path_suppressed", return_value=False), \
             patch.object(app_module.psycopg2.extras, "execute_values") as mock_bulk, \
             patch.object(app_module, "trigger_critical_app_incident_email") as mock_mail, \
             patch.object(app_siem_db, "increment_application_threat_counts") as mock_inc:
            res = app_module.api_app_events(req, payload)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["highest_severity"], "critical")
        self.assertEqual(mock_bulk.call_count, 1)

        rows = mock_bulk.call_args[0][2]
        self.assertEqual(len(rows), 3)
        # Row 0: Uvicorn SQLi (medium/high/critical with redacted pwd)
        self.assertEqual(rows[0][5], "SQL_INJECTION")
        self.assertEqual(rows[0][6], "198.51.100.77")
        self.assertIn("pwd=******", rows[0][9])
        self.assertNotIn("mysecret", rows[0][9])
        # Row 1: Python psycopg2 DB_EXCEPTION correlated to 198.51.100.77
        self.assertEqual(rows[1][5], "DB_EXCEPTION")
        self.assertEqual(rows[1][6], "198.51.100.77")
        self.assertEqual(rows[1][10], 500)
        # Row 2: Python MemoryError -> APP_CRITICAL_ERROR
        self.assertEqual(rows[2][5], "APP_CRITICAL_ERROR")
        self.assertEqual(rows[2][12], "critical")

        mock_inc.assert_called_once()
        self.assertGreaterEqual(mock_mail.call_count, 1)

    def test_heartbeat_returns_latest_collector_version(self):
        cur = _DummyCursor(fetchone_seq=[{"status": "NORMAL"}])
        conn = _DummyConn(cur)
        req = MagicMock()
        req.headers = {"X-Enrollment-Token": "tok-py"}
        with patch.object(app_module, "get_client_ip", return_value="10.0.15.122"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 21, "application_id": 12}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn):
            res = app_module.api_app_heartbeat(req, {"token": "tok-py", "version": "1.8.0", "monitored_files": []})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["latest_version"], app_collector.COLLECTOR_VERSION)
        self.assertEqual(res["latest_version"], "1.9.0")


if __name__ == "__main__":
    unittest.main()
