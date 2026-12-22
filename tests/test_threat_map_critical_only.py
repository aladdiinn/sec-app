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
import geoip_service


class _CiStubMMDBReader:
    """Fallback offline MaxMind reader stub used only when data/GeoLite2-City.mmdb is absent (e.g. CI)."""
    _RECORDS = {
        "157.50.206.39": ("India", "IN", "Karnataka", "Bengaluru", 12.9753, 77.591),
        "202.83.19.201": ("India", "IN", "Karnataka", "Bengaluru", 12.9753, 77.591),
        "210.89.54.74": ("India", "IN", "Karnataka", "Bengaluru", 12.9753, 77.591),
        "122.176.10.5": ("India", "IN", "Delhi", "New Delhi", 28.6139, 77.209),
    }

    def get(self, ip):
        rec = self._RECORDS.get(str(ip or "").strip())
        if not rec:
            return None
        country, iso, region, city, lat, lon = rec
        return {
            "country": {"names": {"en": country}, "iso_code": iso},
            "subdivisions": [{"names": {"en": region}}],
            "city": {"names": {"en": city}},
            "location": {"latitude": lat, "longitude": lon},
        }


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
        self._orig_mmdb_reader = geoip_service._MMDB_READER
        if geoip_service._get_mmdb_reader() is None:
            geoip_service._MMDB_READER = _CiStubMMDBReader()
            geoip_service._GEOIP_CACHE.clear()
        self.td = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.td.name, "threat_map.db")
        c = sqlite3.connect(self.db_path)
        c.executescript("""
            CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT, is_default INTEGER DEFAULT 0);
            CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT, hostname TEXT, ip TEXT, ip_address TEXT, public_ip TEXT, project_id INTEGER, severity TEXT, status TEXT, is_maintenance INTEGER DEFAULT 0);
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
                severity TEXT, status TEXT, event_time TEXT, user_name TEXT
            );
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY, server_id INTEGER, title TEXT, severity TEXT,
                description TEXT, status TEXT, assigned_to TEXT, occurrences INTEGER, dedup_key TEXT,
                evidence_data TEXT, event_time TEXT, first_seen TEXT, last_seen TEXT, updated_at TEXT, created_at TEXT
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY, server_id INTEGER, case_id INTEGER, alert_type TEXT,
                severity TEXT, title TEXT, message TEXT, status TEXT, is_resolved INTEGER DEFAULT 0,
                mitre_tactic TEXT, mitre_technique TEXT, occurrences INTEGER DEFAULT 1, dedup_key TEXT,
                evidence_data TEXT, event_time TEXT, first_seen TEXT, last_seen TEXT, created_at TEXT
            );
            CREATE TABLE login_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, username TEXT, ip_address TEXT,
                login_type TEXT, success INTEGER, location TEXT, timestamp TEXT
            );
            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, action TEXT,
                target TEXT, target_type TEXT, target_id INTEGER, details TEXT, detail TEXT,
                created_at TEXT, timestamp TEXT
            );
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE alert_suppressions (id INTEGER PRIMARY KEY, rule_or_generator TEXT, match_field TEXT, match_type TEXT, match_value TEXT, server_id INTEGER, enabled INTEGER, expires_at TEXT);
            CREATE TABLE incident_correlation_log (id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, pair_type TEXT, primary_incident_id INTEGER, primary_event_time REAL, secondary_event_time REAL, time_delta_sec REAL, match_reason TEXT, previous_state TEXT, merged_state TEXT, shadow_only INTEGER);

            INSERT INTO projects (id, name, is_default) VALUES (1, 'Unassigned', 1), (2, 'JVVNL', 0);
            INSERT INTO servers (id, name, hostname, ip, ip_address, public_ip, project_id, severity, status)
                VALUES (11, 'srv-jvvnl-1', 'srv-jvvnl-1', '192.168.150.11', '192.168.150.11', NULL, 2, 'info', 'online'),
                       (12, 'srv-unassigned', 'srv-unassigned', '192.168.10.201', '192.168.10.201', NULL, 1, 'critical', 'online'),
                       (13, 'soc-server', 'soc-server', '192.168.10.99', '192.168.10.99', '202.83.19.201', 2, 'critical', 'online');
            INSERT INTO applications (id, name, primary_url, project_id)
                VALUES (9, 'JVVNL - Bhijliprabhand', 'https://bijliprabandh.com/login', 2);

            -- 1. Active open CRITICAL website incident (MUST APPEAR)
            INSERT INTO app_incidents (id, application_id, title, client_ip, user_name, severity, status, events_count, stages_count, mitre_tactics, first_event_at, last_event_at)
                VALUES (101, 9, 'Successful SQL Injection Data Extraction (HTTP 200)', '157.50.206.39', 'attacker', 'critical', 'Open', 3, 1, '["Initial Access"]', datetime('now', '-10 minutes'), datetime('now', '-5 minutes'));
            INSERT INTO app_events (id, application_id, client_ip, event_type, url_path, node, status_code, severity, status, event_time)
                VALUES (501, 9, '157.50.206.39', 'SQL_INJECTION', '/login?id=1 UNION SELECT 1--', 'JVVNL-1', 200, 'critical', 'open', datetime('now', '-5 minutes'));

            -- 2. Closed CRITICAL & Open MEDIUM website incidents (MUST NOT APPEAR)
            INSERT INTO app_incidents (id, application_id, title, client_ip, severity, status, events_count, first_event_at, last_event_at)
                VALUES (102, 9, 'Closed Critical SQLi', '202.83.19.201', 'critical', 'Closed', 1, datetime('now', '-60 minutes'), datetime('now', '-60 minutes')),
                       (103, 9, 'Open Medium XSS', '202.83.19.201', 'medium', 'Open', 1, datetime('now', '-9 minutes'), datetime('now', '-9 minutes'));

            -- 3. Active open CRITICAL server incident + duplicate linked alert (incident appears once, duplicate alert skipped)
            INSERT INTO incidents (id, server_id, title, severity, description, status, occurrences, last_seen)
                VALUES (201, 11, 'Unauthorized Root Escalation', 'critical', 'SSH root escalation from 122.176.10.5', 'open', 4, datetime('now', '-6 minutes')),
                       (202, 11, 'Resolved Old Incident', 'critical', 'Resolved', 'closed', 1, datetime('now', '-120 minutes'));
            INSERT INTO alerts (id, server_id, case_id, alert_type, severity, title, message, status, is_resolved, created_at)
                VALUES (301, 11, 201, 'SUDO_ESCALATION', 'critical', 'Linked Duplicate Alert', 'dup', 'open', 0, datetime('now', '-6 minutes')),
                       (306, 11, NULL, 'SUDO_ESCALATION', 'critical', 'Unauthorized Root Escalation', 'SSH root escalation from 122.176.10.5', 'open', 0, datetime('now', '-6 minutes')),
                       (302, 11, NULL, 'AUDIT_DELETE', 'critical', 'Critical Audit File Deletion', 'rm -rf triggered on node', 'open', 0, datetime('now', '-7 minutes')),
                       (303, 11, NULL, 'INFO_CHECK', 'warning', 'Warning Alert', 'should be excluded', 'open', 0, datetime('now', '-8 minutes')),
                       (304, 11, NULL, 'RESOLVED_CRIT', 'critical', 'Resolved Critical Alert', 'should be excluded', 'open', 1, datetime('now', '-9 minutes')),
                       (305, 12, NULL, 'UNASSIGNED_CRIT', 'critical', 'Other Project Alert', 'only visible in project 1', 'open', 0, datetime('now', '-4 minutes'));
        """)
        c.commit()
        c.close()

    def tearDown(self):
        if geoip_service._MMDB_READER is not self._orig_mmdb_reader:
            geoip_service._MMDB_READER = self._orig_mmdb_reader
            geoip_service._GEOIP_CACHE.clear()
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
        self.assertIn("Bengaluru", web_item["location_name"])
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
        # Pure internal nodes without a public IP never spoof fake Madhya Pradesh coordinates
        self.assertIsNone(host_item["lat"])
        self.assertIsNone(host_item["lon"])

    def test_asset_public_ip_and_vpn_session_correlation_resolves_bengaluru(self):
        c = sqlite3.connect(self.db_path)
        c.execute(
            "INSERT INTO audit_logs (username, action, target, details, created_at) VALUES (?, 'LOGIN_SUCCESS', 'prajwal', ?, datetime('now'));",
            ("prajwal", "Successful authentication from IP 202.83.19.201"),
        )
        # Alert on server 11 (NO server.public_ip!) with VPN IP 10.212.134.202 -> must correlate prajwal -> 202.83.19.201 (Bengaluru)
        c.execute(
            "INSERT INTO alerts (id, server_id, alert_type, severity, title, message, status, is_resolved, created_at) VALUES (?, ?, 'AUTH_FAIL', 'critical', ?, ?, 'open', 0, datetime('now'));",
            (401, 11, "Targeted SSH Authentication Failure", "3 failed SSH login attempts for user 'prajwal' from 10.212.134.202"),
        )
        # Alert on server 13 (HAS server.public_ip = '202.83.19.201') with generic/unknown actor -> resolves via asset public_ip!
        c.execute(
            "INSERT INTO alerts (id, server_id, alert_type, severity, title, message, status, is_resolved, created_at) VALUES (?, ?, 'CRON_PERSISTENCE', 'critical', ?, ?, 'open', 0, datetime('now'));",
            (402, 13, "Asset NAT Host Alert", "Scheduled crontab persistence triggered on gateway"),
        )
        c.commit()
        c.close()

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

        ssh_item = next(it for it in res["items"] if it["title"] == "Targeted SSH Authentication Failure")
        self.assertEqual(ssh_item["ip"], "202.83.19.201")
        self.assertEqual(ssh_item["private_ip"], "10.212.134.202")
        self.assertEqual(ssh_item["ip_source"], "actor_session_correlation")
        self.assertIn("Bengaluru", ssh_item["location_name"])
        self.assertFalse(ssh_item["is_internal_origin"])
        self.assertAlmostEqual(ssh_item["lat"], 12.9753, delta=0.5)
        self.assertAlmostEqual(ssh_item["lon"], 77.591, delta=0.5)

        nat_item = next(it for it in res["items"] if it["title"] == "Asset NAT Host Alert")
        self.assertEqual(nat_item["ip"], "202.83.19.201")
        self.assertEqual(nat_item["private_ip"], "192.168.10.99")
        self.assertEqual(nat_item["ip_source"], "asset_public_ip")
        self.assertIn("Bengaluru", nat_item["location_name"])

        # Also verify proxy header preference for public IP over private VPN hop
        resolved_xff = app_module._resolve_client_ip("10.212.134.202, 202.83.19.201", None, "172.17.0.1")
        self.assertEqual(resolved_xff, "202.83.19.201")

    def test_unauthenticated_threat_map_returns_401(self):
        req = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/geoip",
            "query_string": b"", "headers": [], "client": ("127.0.0.1", 50000), "session": {},
        })
        with patch.object(app_module, "get_session_user", return_value=None):
            res = _run_async(app_module.api_get_geoip(req))
        self.assertEqual(res.status_code, 401)

    def test_threat_map_skips_non_human_roles_and_memoizes_actor_lookups(self):
        c = sqlite3.connect(self.db_path)
        for idx in range(5):
            c.execute(
                "INSERT INTO alerts (id, server_id, alert_type, severity, title, message, status, is_resolved, created_at) VALUES (?, ?, 'CRON', 'critical', ?, ?, 'open', 0, datetime('now'));",
                (500 + idx, 11, f"Cron Persistence Attempt — vishwas.s #{idx}", "Repeated alert by vishwas.s from 192.168.150.11"),
            )
            c.execute(
                "INSERT INTO incidents (id, server_id, title, severity, description, status, assigned_to, created_at, updated_at) VALUES (?, ?, ?, 'critical', ?, 'open', 'SOC L2 Analyst', datetime('now'), datetime('now'));",
                (600 + idx, 11, f"SOC Role Assigned Incident #{idx}", "Host alert without human user"),
            )
        c.commit()
        c.close()

        req = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/threat-map",
            "query_string": b"", "headers": [], "client": ("127.0.0.1", 50000),
            "session": {"user_id": 10, "project_id": 2},
        })
        scoped_user = {"id": 10, "username": "jvvnl_op", "role": "normal", "is_admin": False}
        call_actors = []
        orig_resolver = db.resolve_actor_recent_public_ip

        def spy_resolver(actor, server_id=None, _memo=None):
            res = orig_resolver(actor, server_id=server_id, _memo=_memo)
            if str(actor).strip().lower() in db._NON_HUMAN_USERNAMES:
                return res
            call_actors.append((str(actor).strip().lower(), server_id, _memo is not None))
            return res

        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(self.db_path)), \
             patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]), \
             patch.object(db, "resolve_actor_recent_public_ip", side_effect=spy_resolver):
            res = _run_async(app_module.api_get_geoip(req))

        self.assertGreaterEqual(len(res["items"]), 5)
        self.assertTrue(all(has_memo for _, _, has_memo in call_actors))
        self.assertNotIn("soc l2 analyst", [a for a, _, _ in call_actors])

    def test_public_ip_210_89_54_74_and_subnet_wan_fallback(self):
        c = sqlite3.connect(self.db_path)
        c.execute(
            "INSERT INTO servers (id, name, hostname, ip, ip_address, public_ip, project_id, severity, status) "
            "VALUES (14, 'srv-jvvnl-gw', 'srv-jvvnl-gw', '192.168.150.1', '192.168.150.1', '210.89.54.74', 2, 'info', 'online');"
        )
        c.commit()
        c.close()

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

        # Server 11 (192.168.150.11, own public_ip NULL) inherits same-project /24 sibling WAN public IP 210.89.54.74 -> Bengaluru
        host_item = next(it for it in res["items"] if it["title"] == "Critical Audit File Deletion")
        self.assertEqual(host_item["ip"], "210.89.54.74")
        self.assertEqual(host_item["private_ip"], "192.168.150.11")
        self.assertEqual(host_item["ip_source"], "project_subnet_wan")
        self.assertIn("Bengaluru", host_item["location_name"])
        self.assertFalse(host_item["is_internal_origin"])
        self.assertEqual(res["summary"]["top_origin"], "Bengaluru")

    def test_coarse_country_only_mmdb_refines_city_coordinates(self):
        class _CoarseCountryMMDB:
            def get(self, _ip):
                return {
                    "country": {"names": {"en": "India"}, "iso_code": "IN"},
                    "subdivisions": [],
                    "city": {},
                    "location": {"latitude": 21.9974, "longitude": 79.0011},
                }

        orig_reader = geoip_service._MMDB_READER
        try:
            geoip_service._MMDB_READER = _CoarseCountryMMDB()
            geoip_service._GEOIP_CACHE.clear()
            geoip_service._ONLINE_GEO_FAIL_UNTIL = 0.0

            payload = b'{"success": true, "country": "India", "country_code": "IN", "region": "Karnataka", "city": "Bengaluru", "latitude": 12.9716, "longitude": 77.5946, "connection": {"isp": "Tata Play Broadband"}}'
            class _FakeResp:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self): return payload

            with patch.dict(os.environ, {"TESTING": "", "SKIP_GEOIP_DOWNLOAD": "false", "SKIP_PUBLIC_IP_LOOKUP": "false"}), \
                 patch.object(geoip_service.urllib.request, "urlopen", return_value=_FakeResp()):
                res = geoip_service.get_ip_location("210.89.54.74")

            self.assertEqual(res["city"], "Bengaluru")
            self.assertEqual(res["region"], "Karnataka")
            self.assertAlmostEqual(res["lat"], 12.9716, delta=0.01)
            self.assertAlmostEqual(res["lon"], 77.5946, delta=0.01)
        finally:
            geoip_service._MMDB_READER = orig_reader
            geoip_service._GEOIP_CACHE.clear()

    def test_production_audit_logs_detail_timestamp_columns_without_details_or_created_at(self):
        # Simulate exact production PostgreSQL audit_logs columns (detail/ip_address/timestamp, NO details/created_at)
        prod_audit_db = os.path.join(self.td.name, "prod_audit_only.db")
        c = sqlite3.connect(prod_audit_db)
        c.executescript("""
            CREATE TABLE login_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, username TEXT, ip_address TEXT,
                login_type TEXT, success INTEGER, location TEXT, timestamp TEXT
            );
            CREATE TABLE app_events (
                id INTEGER PRIMARY KEY, user_name TEXT, client_ip TEXT, event_time TEXT
            );
            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT,
                action TEXT NOT NULL,
                target TEXT,
                target_type TEXT,
                target_id INTEGER,
                detail TEXT,
                ip_address TEXT,
                machine_id TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP
            );
        """)
        c.commit()
        c.close()

        conn = _RowConn(prod_audit_db)
        try:
            ok = db.record_login_audit_event(
                conn,
                7,
                "LOGIN_SUCCESS",
                "sateesh.j",
                "Successful authentication from IP 210.89.54.74",
                ip_address="210.89.54.74",
            )
            self.assertTrue(ok)
        finally:
            conn.close()

        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(prod_audit_db)):
            resolved = db.resolve_actor_recent_public_ip("sateesh.j")
        self.assertEqual(resolved, "210.89.54.74")

    def test_fast_init_db_skips_heavy_migrations_without_error(self):
        fast_db = os.path.join(self.td.name, "fast_init.db")
        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(fast_db)), \
             patch.object(db, "backfill_historical_audit_attributions") as mock_hist:
            db.init_db(run_heavy_migrations=False)
            app_module.ensure_app_siem_schema_columns(run_boot_cleanup=False)
        mock_hist.assert_not_called()

        c = sqlite3.connect(fast_db)
        cur = c.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='index';")
        idx_names = {r[0] for r in cur.fetchall()}
        cur.execute("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_log_configs_server_id' AND tbl_name='server_log_configs';")
        srv_cfg_idx = cur.fetchall()
        c.close()
        self.assertIn("idx_audit_logs_timestamp", idx_names)
        self.assertIn("idx_audit_logs_action_timestamp", idx_names)
        self.assertEqual(len(srv_cfg_idx), 1)

    def test_threat_map_website_suggestions_and_high_severity_filter(self):
        """Threat Map returns monitored websites catalog and supports ?severities=critical,high without altering default CRITICAL filter."""
        c = sqlite3.connect(self.db_path)
        c.execute(
            "INSERT INTO applications (id, name, primary_url, project_id) VALUES (55, 'JVVNL-Bijlimitra', 'https://www.bijlimitra.com', 2);"
        )
        c.execute(
            "INSERT INTO app_incidents (id, application_id, title, attacker_key, client_ip, user_name, severity, status, events_count, stages_count, first_event_at, last_event_at) "
            "VALUES (551, 55, 'API_KNO_ENUMERATION from 157.50.206.39', 'kno:157.50.206.39', '157.50.206.39', '', 'high', 'open', 137, 1, datetime('now', '-2 minutes'), datetime('now'));"
        )
        c.execute(
            "INSERT INTO app_events (id, application_id, client_ip, event_type, url_path, node, status_code, severity, status, event_time) "
            "VALUES (5501, 55, '157.50.206.39', 'API_KNO_ENUMERATION', '/getPaymentDetailsByKno', 'jaidcplcpncms02', 200, 'high', 'open', datetime('now'));"
        )
        c.commit()
        c.close()

        scoped_user = {"id": 10, "username": "jvvnl_op", "role": "normal", "is_admin": False}
        req_default = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/geoip",
            "query_string": b"", "headers": [], "client": ("127.0.0.1", 50000),
            "session": {"user_id": 10, "project_id": 2},
        })
        req_high = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/geoip",
            "query_string": b"severities=critical,high", "headers": [], "client": ("127.0.0.1", 50000),
            "session": {"user_id": 10, "project_id": 2},
        })

        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(self.db_path)), \
             patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]):
            res_def = _run_async(app_module.api_get_geoip(req_default))
            res_high = _run_async(app_module.api_get_geoip(req_high, severities="critical,high"))

        # Default mode still strictly excludes high alerts, while websites catalog surfaces high_count for suggestions
        self.assertFalse(any(it.get("title", "").startswith("API_KNO_ENUMERATION") for it in res_def["items"]))
        bij = next((w for w in (res_def.get("websites") or []) if w["name"] == "JVVNL-Bijlimitra"), None)
        self.assertIsNotNone(bij)
        self.assertEqual(bij["primary_url"], "https://www.bijlimitra.com")
        self.assertEqual(bij["high_count"], 1)

        # critical,high mode includes the HIGH website attack with GeoIP + target_url
        bij_alert = next((it for it in res_high["items"] if it.get("target_name") == "JVVNL-Bijlimitra"), None)
        self.assertIsNotNone(bij_alert)
        self.assertEqual(bij_alert["severity"], "high")
        self.assertEqual(bij_alert["target_url"], "https://www.bijlimitra.com")
        self.assertEqual(bij_alert["ip"], "157.50.206.39")
        self.assertIn("Bengaluru", bij_alert["location_name"])

        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        with open(os.path.join(root_dir, "templates", "threat_map.html"), "r", encoding="utf-8") as f:
            tm_html = f.read()
        for tok in ("threat-suggest-dropdown", "normalizeUrlSearch", "setThreatSeverityScope", "sev-btn-high"):
            self.assertIn(tok, tm_html)

    def test_threat_map_asset_suggestions_and_scoped_target_drills(self):
        """Threat Map surfaces assets catalog and supports app_id / server_id drills even when >100 newer alerts exist elsewhere."""
        c = sqlite3.connect(self.db_path)
        c.execute(
            "INSERT INTO applications (id, name, primary_url, project_id) VALUES (55, 'JVVNL-Bijlimitra', 'https://www.bijlimitra.com', 2);"
        )
        # Seed 110 newer high alerts on app 55 so default limit=100 fleet fetch pushes app 9 out of the top-100 slice
        for i in range(110):
            c.execute(
                "INSERT INTO app_incidents (id, application_id, title, attacker_key, client_ip, user_name, severity, status, events_count, stages_count, first_event_at, last_event_at) "
                "VALUES (?, 55, ?, ?, '157.50.206.39', '', 'high', 'open', 5, 1, datetime('now'), datetime('now', '+' || ? || ' seconds'));",
                (1000 + i, f"Noise Flood #{i}", f"kno:{i}", i + 10),
            )
        # Seed 110 newer server alerts on server 13 so server 11's alerts are pushed out of global top-100
        for i in range(110):
            c.execute(
                "INSERT INTO alerts (id, server_id, alert_type, severity, title, message, status, is_resolved, created_at) "
                "VALUES (?, 13, 'WEB_BURST', 'warning', ?, 'msg', 'open', 0, datetime('now', '+' || ? || ' seconds'));",
                (2000 + i, f"Server 13 Warning #{i}", i + 10),
            )
        c.commit()
        c.close()

        scoped_user = {"id": 10, "username": "jvvnl_op", "role": "normal", "is_admin": False}
        req_base = Request({
            "type": "http", "method": "GET", "path": "/api/dashboard/geoip",
            "query_string": b"", "headers": [], "client": ("127.0.0.1", 50000),
            "session": {"user_id": 10, "project_id": 2},
        })

        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(self.db_path)), \
             patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]):
            res_fleet = _run_async(app_module.api_get_geoip(req_base, severities="all"))
            res_app9 = _run_async(app_module.api_get_geoip(req_base, severities="all", app_id=9))
            res_srv11 = _run_async(app_module.api_get_geoip(req_base, severities="all", server_id=11))

        # Fleet response returns full assets catalog in project 2 with counts
        assets = res_fleet.get("assets") or []
        srv11 = next((a for a in assets if a["id"] == 11), None)
        srv13 = next((a for a in assets if a["id"] == 13), None)
        self.assertIsNotNone(srv11)
        self.assertEqual(srv11["name"], "srv-jvvnl-1")
        self.assertEqual(srv11["ip_address"], "192.168.150.11")
        self.assertEqual(srv11["critical_count"], 2)
        self.assertEqual(srv11["open_count"], 3)
        self.assertIsNotNone(srv13)
        self.assertEqual(srv13["open_count"], 110)

        # Without app_id/server_id, newer 110 alerts pushed app 9 / server 11 out of top 100
        self.assertFalse(any(it.get("target_id") == 9 for it in res_fleet["items"]))
        self.assertFalse(any(it.get("source_category") != "web" and it.get("target_id") == 11 for it in res_fleet["items"]))

        # Selecting app_id=9 or server_id=11 returns their alerts reliably (not 0!)
        self.assertGreater(len(res_app9["items"]), 0)
        self.assertTrue(all(it["source_category"] == "web" and it["target_id"] == 9 for it in res_app9["items"]))
        self.assertEqual(len(res_srv11["items"]), 3)
        self.assertTrue(all(it["source_category"] != "web" and it["target_id"] == 11 for it in res_srv11["items"]))

        # Drill request with include_catalogs=0 skips heavy catalog scans while keeping alerts identical
        with patch.object(db, "get_db_connection", side_effect=lambda: _RowConn(self.db_path)), \
             patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]), \
             patch.object(db, "get_threat_map_websites", side_effect=AssertionError("should skip websites catalog")), \
             patch.object(db, "get_threat_map_assets", side_effect=AssertionError("should skip assets catalog")):
            res_fast = _run_async(app_module.api_get_geoip(req_base, severities="all", server_id=11, include_catalogs=0))
        self.assertEqual(res_fast["websites"], [])
        self.assertEqual(res_fast["assets"], [])
        self.assertEqual(len(res_fast["items"]), 3)


if __name__ == "__main__":
    unittest.main()
