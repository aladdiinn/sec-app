import os
import sqlite3
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from starlette.requests import Request

os.environ["TESTING"] = "1"
os.environ["SECRET_KEY"] = "test-secret-key-32-chars-long-abc"
os.environ["DB_PASSWORD"] = "testpassword"

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import app as app_module
import database as db


def _run_async(coro):
    if hasattr(coro, "__await__") or hasattr(coro, "send"):
        def step(c, val=None, exc=None):
            while True:
                try:
                    fut = c.throw(exc) if exc else c.send(val)
                    val, exc = None, None
                    if isinstance(fut, types.GeneratorType) or hasattr(fut, "__await__"):
                        sub = fut.__await__() if hasattr(fut, "__await__") else fut
                        val = step(sub)
                    else:
                        val = None
                except StopIteration as e:
                    return e.value
        return step(coro)
    return coro


class _RowConn:
    def __init__(self, path):
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row

    def cursor(self):
        return db.SQLiteConnectionWrapper(self._conn).cursor()

    def commit(self):
        return self._conn.commit()

    def rollback(self):
        return self._conn.rollback()

    def close(self):
        return self._conn.close()


class TestThreatMapCriticalOnly(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.td.name, "threat_map.db")
        c = sqlite3.connect(self.db_path)
        c.executescript("""
            CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT, is_default INTEGER DEFAULT 0);
            CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT, hostname TEXT, ip TEXT, ip_address TEXT, project_id INTEGER, severity TEXT, status TEXT);
            CREATE TABLE applications (id INTEGER PRIMARY KEY, name TEXT, primary_url TEXT, project_id INTEGER);
            CREATE TABLE app_incidents (
                id INTEGER PRIMARY KEY, application_id INTEGER, title TEXT, attacker_key TEXT,
                client_ip TEXT, user_name TEXT, severity TEXT, status TEXT,
                events_count INTEGER, stages_count INTEGER, mitre_tactics TEXT,
                first_event_at TEXT, last_event_at TEXT
            );
            CREATE TABLE app_events (
                id INTEGER PRIMARY KEY, application_id INTEGER, client_ip TEXT,
                event_type TEXT, url_path TEXT, node TEXT, status_code INTEGER,
                severity TEXT, status TEXT, event_time TEXT
            );
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY, server_id INTEGER, title TEXT, severity TEXT,
                description TEXT, status TEXT, assigned_to TEXT, occurrences INTEGER, dedup_key TEXT,
                evidence_data TEXT, first_seen TEXT, last_seen TEXT, updated_at TEXT, created_at TEXT
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY, server_id INTEGER, case_id INTEGER, alert_type TEXT,
                severity TEXT, title TEXT, message TEXT, status TEXT, is_resolved INTEGER DEFAULT 0,
                mitre_tactic TEXT, mitre_technique TEXT, occurrences INTEGER DEFAULT 1, dedup_key TEXT,
                evidence_data TEXT, first_seen TEXT, last_seen TEXT, created_at TEXT
            );

            INSERT INTO projects (id, name, is_default) VALUES (1, 'Unassigned', 1), (2, 'JVVNL', 0);
            INSERT INTO servers (id, name, hostname, ip, ip_address, project_id, severity, status)
                VALUES (11, 'srv-jvvnl-1', 'srv-jvvnl-1', '192.168.150.11', '192.168.150.11', 2, 'info', 'online'),
                       (12, 'srv-unassigned', 'srv-unassigned', '192.168.10.201', '192.168.10.201', 1, 'critical', 'online');
            INSERT INTO applications (id, name, primary_url, project_id)
                VALUES (9, 'JVVNL - Bhijliprabhand', 'https://bijliprabandh.com/login', 2);

            -- 1. Active open CRITICAL website incident (MUST APPEAR)
            INSERT INTO app_incidents (id, application_id, title, client_ip, user_name, severity, status, events_count, stages_count, mitre_tactics, first_event_at, last_event_at)
                VALUES (101, 9, 'Successful SQL Injection Data Extraction (HTTP 200)', '157.50.206.39', 'attacker', 'critical', 'Open', 3, 1, '["Initial Access"]', '2026-12-03T10:00:00Z', '2026-12-03T10:05:00Z');
            INSERT INTO app_events (id, application_id, client_ip, event_type, url_path, node, status_code, severity, status, event_time)
                VALUES (501, 9, '157.50.206.39', 'SQL_INJECTION', '/login?id=1 UNION SELECT 1--', 'JVVNL-1', 200, 'critical', 'open', '2026-12-03T10:05:00Z');

            -- 2. Closed CRITICAL & Open MEDIUM website incidents (MUST NOT APPEAR)
            INSERT INTO app_incidents (id, application_id, title, client_ip, severity, status, events_count, first_event_at, last_event_at)
                VALUES (102, 9, 'Closed Critical SQLi', '202.83.19.201', 'critical', 'Closed', 1, '2026-12-03T09:00:00Z', '2026-12-03T09:00:00Z'),
                       (103, 9, 'Open Medium XSS', '202.83.19.201', 'medium', 'Open', 1, '2026-12-03T10:01:00Z', '2026-12-03T10:01:00Z');

            -- 3. Active open CRITICAL server incident + duplicate linked alert (incident appears once, duplicate alert skipped)
            INSERT INTO incidents (id, server_id, title, severity, description, status, occurrences, last_seen)
                VALUES (201, 11, 'Unauthorized Root Escalation', 'critical', 'SSH root escalation from 122.176.10.5', 'open', 4, '2026-12-03T10:04:00Z'),
                       (202, 11, 'Resolved Old Incident', 'critical', 'Resolved', 'closed', 1, '2026-12-03T08:00:00Z');
            INSERT INTO alerts (id, server_id, case_id, alert_type, severity, title, message, status, is_resolved, created_at)
                VALUES (301, 11, 201, 'SUDO_ESCALATION', 'critical', 'Linked Duplicate Alert', 'dup', 'open', 0, '2026-12-03T10:04:00Z'),
                       (306, 11, NULL, 'SUDO_ESCALATION', 'critical', 'Unauthorized Root Escalation', 'SSH root escalation from 122.176.10.5', 'open', 0, '2026-12-03T10:04:00Z'),
                       (302, 11, NULL, 'AUDIT_DELETE', 'critical', 'Critical Audit File Deletion', 'rm -rf triggered on node', 'open', 0, '2026-12-03T10:03:00Z'),
                       (303, 11, NULL, 'INFO_CHECK', 'warning', 'Warning Alert', 'should be excluded', 'open', 0, '2026-12-03T10:02:00Z'),
                       (304, 11, NULL, 'RESOLVED_CRIT', 'critical', 'Resolved Critical Alert', 'should be excluded', 'open', 1, '2026-12-03T10:01:00Z'),
                       (305, 12, NULL, 'UNASSIGNED_CRIT', 'critical', 'Other Project Alert', 'only visible in project 1', 'open', 0, '2026-12-03T10:06:00Z');
        """)
        c.commit()
        c.close()

    def tearDown(self):
        self.td.cleanup()

    def test_threat_map_returns_only_active_open_critical_alerts_with_details_and_project_scope(self):
        req = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/geoip",
            "query_string": b"", "headers": [], "client": ("127.0.0.1", 50000),
            "session": {"user_id": 10, "project_id": 2},
        })
        scoped_user = {"id": 10, "username": "jvvnl_op", "role": "normal", "is_admin": False}

        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(self.db_path)), \
             patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]):
            res = _run_async(app_module.api_get_geoip(req))

        items = res["items"]
        summary = res["summary"]
        titles = [it["title"] for it in items]

        # Strictly only project 2 active open critical items (app_incident 101, incident 201, unlinked alert 302 — unlinked duplicate 306 merged cleanly)
        self.assertEqual(len(items), 3)
        self.assertEqual(summary["total_critical"], 3)
        self.assertEqual(summary["web_critical"], 1)
        self.assertEqual(summary["asset_critical"], 2)
        self.assertIn("Successful SQL Injection Data Extraction (HTTP 200)", titles)
        self.assertIn("Unauthorized Root Escalation", titles)
        self.assertIn("Critical Audit File Deletion", titles)

        # Excluded: closed, warning, resolved, linked duplicate, other project (Unassigned), and plain protected servers
        for forbidden in ("Closed Critical SQLi", "Open Medium XSS", "Resolved Old Incident", "Linked Duplicate Alert", "Warning Alert", "Resolved Critical Alert", "Other Project Alert"):
            self.assertNotIn(forbidden, titles)
        self.assertFalse(any(it.get("type") == "server" for it in items))

        # Verify Origin IP extraction + location_name + detail fields for click inspector
        web_item = next(it for it in items if it["source_category"] == "web")
        self.assertEqual(web_item["ip"], "157.50.206.39")
        self.assertIn("Jaipur", web_item["location_name"])
        self.assertIn("/login?id=1 UNION SELECT 1--", web_item["message"])
        self.assertEqual(web_item["target_name"], "JVVNL - Bhijliprabhand")

        inc_item = next(it for it in items if it["title"] == "Unauthorized Root Escalation")
        self.assertEqual(inc_item["ip"], "122.176.10.5")
        self.assertEqual(inc_item["alert_type"], "SUDO_ESCALATION")
        self.assertFalse(inc_item["is_internal_origin"])

        host_item = next(it for it in items if it["title"] == "Critical Audit File Deletion")
        self.assertEqual(host_item["ip"], "192.168.150.11")
        self.assertIn("Internal LAN", host_item["location_name"])
        self.assertTrue(host_item["is_internal_origin"])
        self.assertIsNotNone(host_item["lat"])
        self.assertIsNotNone(host_item["lon"])

    def test_unauthenticated_threat_map_returns_401(self):
        req = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/geoip",
            "query_string": b"", "headers": [], "client": ("127.0.0.1", 50000), "session": {},
        })
        with patch.object(app_module, "get_session_user", return_value=None):
            res = _run_async(app_module.api_get_geoip(req))
        self.assertEqual(res.status_code, 401)


if __name__ == "__main__":
    unittest.main()
