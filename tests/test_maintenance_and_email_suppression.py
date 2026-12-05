import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key-32-chars-long-abc")
os.environ.setdefault("DB_PASSWORD", "testpassword")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import database as db
import ses_mailer
import app as app_module


def _build_temp_sqlite_db(path: str):
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            hostname TEXT,
            ip TEXT,
            ip_address TEXT,
            status TEXT DEFAULT 'online',
            severity TEXT DEFAULT 'info',
            is_maintenance INTEGER DEFAULT 0,
            maintenance_until TEXT,
            project_id INTEGER DEFAULT 1,
            approved_by TEXT DEFAULT 'admin',
            api_token TEXT DEFAULT 'tok',
            agent_token TEXT DEFAULT 'tok',
            last_seen TEXT
        );
        CREATE TABLE projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT
        );
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            alert_type TEXT,
            title TEXT,
            message TEXT,
            severity TEXT,
            status TEXT DEFAULT 'open',
            is_resolved INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            severity TEXT,
            description TEXT,
            status TEXT DEFAULT 'open',
            assigned_to TEXT DEFAULT 'Unassigned',
            server_id INTEGER,
            dedup_key TEXT,
            occurrences INTEGER DEFAULT 1,
            event_time REAL,
            evidence_data TEXT,
            first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
            last_seen TEXT DEFAULT CURRENT_TIMESTAMP,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE email_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            recipient TEXT,
            subject TEXT,
            status TEXT,
            ses_message_id TEXT,
            error_message TEXT,
            alert_id INTEGER
        );
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT,
            resource_type TEXT,
            resource_id INTEGER,
            details TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            status TEXT DEFAULT 'UP',
            settings TEXT DEFAULT '{}'
        );
        CREATE TABLE application_components (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id INTEGER,
            linked_server_id INTEGER,
            node_name TEXT,
            role TEXT,
            enabled INTEGER DEFAULT 1
        );
        CREATE TABLE server_identity_links (
            current_server_id INTEGER,
            linked_server_id INTEGER
        );
        CREATE TABLE timed_change_windows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            title TEXT,
            started_at TEXT,
            expires_at TEXT,
            max_duration_hours INTEGER DEFAULT 4,
            created_by TEXT,
            is_active INTEGER DEFAULT 1
        );
        INSERT INTO projects (id, name) VALUES (1, 'Default');
        INSERT INTO settings (key, value) VALUES ('email_notifications_enabled', 'true');
        INSERT INTO servers (id, name, hostname, ip, ip_address, status, severity, is_maintenance, maintenance_until)
            VALUES (1, 'srv-maint', 'srv-maint', '10.10.0.10', '10.10.0.10', 'online', 'critical', NULL, NULL);
        INSERT INTO servers (id, name, hostname, ip, ip_address, status, severity, is_maintenance, maintenance_until)
            VALUES (2, 'srv-normal', 'srv-normal', '10.10.0.20', '10.10.0.20', 'online', 'critical', 0, NULL);
        INSERT INTO applications (id, name, status, settings) VALUES (1, 'Portal', 'UP', '{}');
        INSERT INTO application_components (id, application_id, linked_server_id, node_name, role, enabled)
            VALUES (1, 1, 1, 'srv-maint', 'tomcat', 1);
        """
    )
    conn.commit()
    conn.close()


class _FakeRequest:
    def __init__(self, body=None, session=None):
        self._body = body or {}
        self.session = session or {"username": "admin"}

    async def json(self):
        return self._body


def _run_coro_sync(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise AssertionError("Expected coroutine to complete cleanly without external I/O suspension")


class TestMaintenanceAndEmailSuppression(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        _build_temp_sqlite_db(self.tmp.name)

    def tearDown(self):
        if os.path.exists(self.tmp.name):
            os.remove(self.tmp.name)

    def _connect(self):
        c = sqlite3.connect(self.tmp.name)
        c.row_factory = sqlite3.Row
        return db.SQLiteConnectionWrapper(c)

    def test_toggle_maintenance_handles_null_and_persists(self):
        with patch("database.get_db_connection", side_effect=self._connect):
            # Server 1 starts with is_maintenance = NULL -> toggles ON cleanly
            self.assertTrue(db.toggle_maintenance(1))
            self.assertTrue(db.is_server_in_maintenance(server_id=1))
            # Toggles OFF cleanly
            self.assertFalse(db.toggle_maintenance(1))
            self.assertFalse(db.is_server_in_maintenance(server_id=1))

    def test_patch_server_indefinite_timed_and_stop_with_zero_hours(self):
        async def _run():
            # Enable indefinite via {is_maintenance: true}
            res1 = await app_module.api_patch_server(1, _FakeRequest({"is_maintenance": True}))
            self.assertTrue(bool(res1["server"]["is_maintenance"]))
            self.assertIsNone(res1["server"]["maintenance_until"])

            # Stop using legacy payload {is_maintenance: false, maintenance_hours: 0}
            res2 = await app_module.api_patch_server(1, _FakeRequest({"is_maintenance": False, "maintenance_hours": 0}))
            self.assertFalse(bool(res2["server"]["is_maintenance"]))
            self.assertIsNone(res2["server"]["maintenance_until"])

            # Timed 4h window sets both is_maintenance=True and future maintenance_until
            res3 = await app_module.api_patch_server(1, _FakeRequest({"is_maintenance": True, "maintenance_hours": 4}))
            self.assertTrue(bool(res3["server"]["is_maintenance"]))
            self.assertIsNotNone(res3["server"]["maintenance_until"])

            # Disable clears maintenance_until
            res4 = await app_module.api_patch_server(1, _FakeRequest({"is_maintenance": False}))
            self.assertFalse(bool(res4["server"]["is_maintenance"]))
            self.assertIsNone(res4["server"]["maintenance_until"])

        with patch("database.get_db_connection", side_effect=self._connect):
            _run_coro_sync(_run())

    def test_email_suppressed_for_server_in_maintenance_and_isolated(self):
        with patch("database.get_db_connection", side_effect=self._connect), \
             patch("ses_mailer.send_email_per_recipient", return_value={"ok": True}) as mock_send:
            # Put server 1 in maintenance
            self.assertTrue(db.toggle_maintenance(1))

            # Direct send_smart_alert_email must suppress email without calling send_email_per_recipient
            sent = ses_mailer.send_smart_alert_email(
                alert_id=101,
                alert_title="Critical Root Escalation",
                alert_type="SUDO_ROOT_ESCALATION",
                message="sudo su executed",
                severity="critical",
                timestamp="2026-12-05 16:00:00 UTC",
                server_ip="10.10.0.10",
                hostname="srv-maint",
            )
            self.assertFalse(sent)
            mock_send.assert_not_called()

            # Check suppressed entry logged in email_log
            conn = sqlite3.connect(self.tmp.name)
            row = conn.execute("SELECT status, subject, error_message FROM email_log ORDER BY id DESC LIMIT 1;").fetchone()
            conn.close()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], "SUPPRESSED")
            self.assertIn("[MAINTENANCE]", row[1])

            # Server 2 with future maintenance_until must also suppress mail
            future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
            db.update_server(2, maintenance_until=future)
            self.assertTrue(db.is_server_in_maintenance(server_id=2))
            sent2 = ses_mailer.send_smart_alert_email(
                alert_id=102,
                alert_title="Firewall Disabled",
                alert_type="FIREWALL_DISABLED",
                message="ufw disable",
                severity="critical",
                timestamp="2026-12-05 16:00:00 UTC",
                server_ip="10.10.0.20",
                hostname="srv-normal",
            )
            self.assertFalse(sent2)
            mock_send.assert_not_called()

            # Linked application incident must also suppress email when linked node is in maintenance
            with patch("threading.Thread") as mock_thread:
                app_module.trigger_critical_app_incident_email(
                    app_id=1,
                    inc_id=99,
                    title="SQL Injection Attempt",
                    event_type="SQLI",
                    severity="critical",
                    client_ip="1.2.3.4",
                    user_name="attacker",
                    payload_sample="SELECT * FROM users",
                    node_name="srv-maint",
                    role="tomcat",
                )
                mock_thread.assert_not_called()


if __name__ == "__main__":
    unittest.main()
