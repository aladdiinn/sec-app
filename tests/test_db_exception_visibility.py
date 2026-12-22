import json
import os
import time
import unittest
from unittest.mock import MagicMock, patch

import app as app_module
import app_siem_db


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


class TestDbExceptionVisibilityAndDashboardStatus(unittest.TestCase):
    def setUp(self):
        with app_module._cross_log_lock:
            app_module._recent_cross_log_db_errors.clear()
            app_module._recent_cross_log_web_events.clear()
        app_module._apps_cache.clear()

    def test_extract_catalina_context_correlates_recent_http_error_and_parses_reason(self):
        with app_module._cross_log_lock:
            app_module._recent_cross_log_web_events.append(
                (time.time(), 42, "10.20.30.40", "/ncms/search?pwd=secret123&id=1'", 500)
            )
        ev = {
            "source": "tomcat_catalina",
            "file": "/application/ncms/apache-tomcat-9.0.98/logs/catalina.out",
            "line": "07-Dec-2026 13:20:00.123 SEVERE [http-nio-8080-exec-4] org.postgresql.util.PSQLException: ERROR: syntax error at or near \"'\"",
        }
        ctx = app_module._extract_catalina_context(ev["line"], ev, 42)
        self.assertEqual(ctx["inst_lbl"], "ncms / apache-tomcat-9.0.98")
        self.assertEqual(ctx["log_file"], "/application/ncms/apache-tomcat-9.0.98/logs/catalina.out")
        self.assertEqual(ctx["client_ip"], "10.20.30.40")
        self.assertEqual(ctx["status_code"], 500)
        self.assertIn("pwd=******", ctx["url_path"])
        self.assertNotIn("secret123", ctx["url_path"])
        self.assertEqual(ctx["exc_cls"], "PSQLException")
        self.assertIn("syntax error", ctx["reason"].lower())

    def test_enrich_historical_db_exception_row_from_raw_json(self):
        row = {
            "id": 99,
            "event_type": "DB_EXCEPTION",
            "severity": "high",
            "node": "JVVNL- NCMS -2",
            "source_type": "tomcat_catalina",
            "client_ip": None,
            "user_name": None,
            "method": None,
            "url_path": None,
            "status_code": None,
            "statement_excerpt": None,
            "raw": json.dumps({
                "source": "tomcat_catalina",
                "file": "/opt/tomcat/logs/catalina.out",
                "line": "org.postgresql.util.PSQLException: Connection to 192.168.150.16:5432 refused",
            }),
        }
        enriched = app_module._enrich_app_event_row(row)
        self.assertEqual(enriched["log_file"], "/opt/tomcat/logs/catalina.out")
        self.assertIn("PSQLException", enriched["detail_summary"])
        self.assertIn("PostgreSQL", enriched["why_flagged"])
        self.assertIn("Connection to", enriched["statement_excerpt"])

    def test_explain_item_covers_db_exception(self):
        exp = app_module.explainItem("event", {
            "id": 101,
            "event_type": "DB_EXCEPTION",
            "severity": "high",
            "node": "JVVNL-NCMS-2",
            "log_file": "/opt/tomcat/logs/catalina.out",
            "statement_excerpt": "java.sql.SQLException: ERROR: relation \"missing_tbl\" does not exist",
        })
        self.assertIn("DB_EXCEPTION", exp["title"])
        self.assertIn("missing_tbl", exp["what_happened"])
        self.assertIn("T1190", exp["why_flagged"])
        self.assertIn("PostgreSQL", exp["recommended_action"])

    def test_api_app_events_enriches_db_exception_without_incident_or_high_email(self):
        cur = _DummyCursor(fetchone_seq=[])
        conn = _DummyConn(cur)
        req = MagicMock()
        req.headers = {"X-Enrollment-Token": "tok-1"}

        payload = {
            "app_id": 7,
            "node_name": "JVVNL- NCMS -2",
            "role": "web",
            "events": [
                {
                    "source": "tomcat_catalina",
                    "file": "/application/ncms/tomcat/logs/catalina.out",
                    "line": "07-Dec-2026 19:08:09 SEVERE org.postgresql.util.PSQLException: ERROR: syntax error at or near \"UNION\"",
                }
            ],
        }
        with patch.object(app_module, "get_client_ip", return_value="192.168.150.16"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 12, "application_id": 7, "project_id": 1}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn), \
             patch.object(app_module.psycopg2.extras, "execute_values") as mock_bulk, \
             patch.object(app_module, "trigger_critical_app_incident_email") as mock_mail, \
             patch.object(app_siem_db, "increment_application_threat_counts") as mock_inc:
            res = app_module.api_app_events(req, payload)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["highest_severity"], "high")
        self.assertEqual(mock_bulk.call_count, 1)
        bulk_rows = mock_bulk.call_args[0][2]
        self.assertEqual(len(bulk_rows), 1)
        self.assertEqual(bulk_rows[0][5], "DB_EXCEPTION")
        self.assertEqual(bulk_rows[0][9], "/application/ncms/tomcat/logs/catalina.out")
        self.assertIn("PSQLException", bulk_rows[0][16])

        # Original workflow preserved: DB_EXCEPTION does not create incidents or send HIGH emails
        incident_inserts = [s for s, _ in cur.executed if "INSERT INTO app_incidents" in s]
        self.assertEqual(len(incident_inserts), 0)
        self.assertEqual(mock_mail.call_count, 0)

        # Cached O(1) application counters & TROUBLE status updated without clearing global cache
        mock_inc.assert_called_once_with(conn, 7, crit_cnt=0, high_cnt=1, sec_cnt=1)
        status_updates = [s for s, _ in cur.executed if "UPDATE applications SET status = 'TROUBLE'" in s]
        self.assertEqual(len(status_updates), 1)

    def test_trigger_critical_app_incident_email_blocks_high_severity(self):
        with patch("ses_mailer.send_smart_alert_email") as mock_send, \
             patch.object(app_module.db, "is_app_or_node_in_maintenance", return_value=False), \
             patch.object(app_module.db, "is_server_in_maintenance", return_value=False):
            app_module.trigger_critical_app_incident_email(
                7, 25, "High Alert", "DB_EXCEPTION", "high", "10.0.0.1", None, "sample", "node-1", "web"
            )
            self.assertEqual(mock_send.call_count, 0)

    def test_get_applications_surfaces_high_open_security_events_as_trouble(self):
        cur = _DummyCursor(fetchall_seq=[[
            {
                "id": 9,
                "name": "JVVNL-NCMS",
                "primary_url": "https://jvvnl.ubsncms.com:8443/jvvnlpgrs/login",
                "environment": "Production",
                "description": "",
                "status": "ACTIVE",
                "project_id": 1,
                "settings": {},
                "created_by": "admin",
                "created_at": None,
                "updated_at": None,
                "is_read": False,
                "read_at": None,
                "project_name": "JVVNL",
                "total_components": 2,
                "reporting_components": 2,
                "last_seen_component": None,
                "last_event_at": None,
                "open_incidents": 0,
                "critical_incidents": 0,
                "high_incidents": 0,
                "open_security_events": 1,
                "critical_security_events": 0,
                "high_security_events": 1,
                "events_per_min": 0,
            }
        ]])
        conn = _DummyConn(cur)
        apps = app_siem_db.get_applications(conn)
        self.assertEqual(len(apps), 1)
        app_row = apps[0]
        self.assertEqual(app_row["computed_status"], "TROUBLE")
        self.assertEqual(app_row["open_threats_count"], 1)
        self.assertEqual(app_row["high_events"], 1)
        self.assertIn("HIGH", app_row["status_desc"])
        sql_executed = cur.executed[0][0]
        self.assertIn("a.open_security_events_cnt", sql_executed)
        self.assertNotIn("30 days", sql_executed)

    def test_explain_item_covers_db_privilege_escalation_and_db_events(self):
        exp = app_module.explainItem("event", {
            "id": 202,
            "event_type": "DB_PRIVILEGE_ESCALATION",
            "severity": "high",
            "node": "postgres",
            "log_file": "/data/pgsql/14/bescom_live_data/log/postgresql-Fri.log",
            "statement_excerpt": "GRANT ALL ON ALL SEQUENCES IN SCHEMA ami_master TO mdm_deployment;",
        })
        self.assertIn("GRANT", exp["why_flagged"])
        self.assertNotIn("Monitored application telemetry event", exp["why_flagged"])
        self.assertIn("T1098", exp["why_flagged"])

        exp_drop = app_module.explainItem("event", {
            "id": 203,
            "event_type": "DB_DROP_OBJECT",
            "severity": "critical",
            "node": "postgres",
            "statement_excerpt": "DROP TABLE audit_archive;",
        })
        self.assertIn("DROP", exp_drop["why_flagged"])

    def test_app_detail_modal_preserves_open_why_drawers_during_refresh(self):
        modal_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "templates",
            "app_detail_modal.html",
        )
        with open(modal_path, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("window.expandedEventDetailRows = window.expandedEventDetailRows || new Set();", src)
        self.assertIn("const hasOpenWhy = window.expandedEventDetailRows && window.expandedEventDetailRows.size > 0;", src)
        self.assertIn("&& !hasOpenWhy)", src)
        self.assertIn("style=\"display:${isExpanded ? 'table-row' : 'none'};", src)
        self.assertIn("if (silent && prevScrollTop > 0)", src)
        self.assertIn("if (shouldOpen) window.expandedEventDetailRows.add(key);", src)
        self.assertIn("else window.expandedEventDetailRows.delete(key);", src)

    def test_app_detail_modal_has_no_stray_ev_id_and_defaults_incidents_all_time(self):
        modal_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "templates",
            "app_detail_modal.html",
        )
        with open(modal_path, "r", encoding="utf-8") as f:
            src = f.read()
        comp_block = src.split("app.components.map(c =>", 1)[1].split(").join('')", 1)[0]
        self.assertNotIn("ev.id", comp_block, "Overview components renderer must not reference undefined ev.id")
        users_block = src.split("users.map(u =>", 1)[1].split(").join('')", 1)[0]
        self.assertNotIn("ev.id", users_block, "Users tab renderer must not reference undefined ev.id")
        self.assertGreaterEqual(src.count("window.expandedEventDetailRows.has(String(ev.id))"), 1)
        inc_sel_block = src.split('id="incidents-filter-timeframe"', 1)[1].split("</select>", 1)[0]
        self.assertIn('<option value="all" selected>All Time</option>', inc_sel_block)
        self.assertNotIn('value="7d" selected', inc_sel_block)
        for sel_id in ("events-filter-timeframe", "users-filter-timeframe"):
            blk = src.split(f'id="{sel_id}"', 1)[1].split("</select>", 1)[0]
            self.assertIn('<option value="all">All Time</option>', blk)
        self.assertIn("Show All Telemetry (incl. Info)", src)
        self.assertIn("Show All Users", src)
        self.assertIn('id="app-add-exclusion-modal"', src)
        self.assertIn('id="app-excl-ip"', src)
        self.assertIn('id="app-excl-global"', src)
        self.assertIn('id="app-close-suppress-opts"', src)

    def test_parse_timeframe_range_all_time_and_agent_rss_parsing(self):
        start_dt, end_dt, label = app_module.parse_timeframe_range("all")
        self.assertEqual(label, "All Time")
        self.assertEqual(start_dt.year, 1970)
        self.assertGreater(end_dt, start_dt)
        self.assertEqual(app_module._parse_optional_mb(36.24), 36.2)
        self.assertIsNone(app_module._parse_optional_mb(-1))
        self.assertIsNone(app_module._parse_optional_mb(None))

    def test_app_suppressions_ip_and_global_scope(self):
        import sqlite3
        raw_conn = sqlite3.connect(":memory:")
        raw_conn.row_factory = sqlite3.Row
        raw_conn.execute("""
            CREATE TABLE app_suppressions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                application_id INTEGER,
                rule_id INTEGER,
                rule_name TEXT,
                target_pattern TEXT NOT NULL,
                source_ip TEXT DEFAULT '',
                is_global INTEGER DEFAULT 0,
                reason TEXT NOT NULL,
                expires_at TEXT,
                created_by TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
        """)

        class _SqliteCurWrapper:
            def __init__(self, c):
                self._c = c.cursor()
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def execute(self, sql, params=()):
                q = str(sql).replace("%s", "?").replace("NOW()", "CURRENT_TIMESTAMP")
                self._c.execute(q, params or ())
            def fetchone(self):
                r = self._c.fetchone()
                return dict(r) if r is not None else None
            def fetchall(self):
                return [dict(r) for r in self._c.fetchall()]

        class _SqliteConnWrapper:
            def __init__(self, c):
                self._c = c
            def cursor(self):
                return _SqliteCurWrapper(self._c)
            def commit(self):
                self._c.commit()
            def rollback(self):
                self._c.rollback()
            def close(self):
                pass

        req = MagicMock()
        orig_cache = dict(app_module._app_suppressions_cache)
        orig_ts = app_module._app_suppressions_last_fetch
        try:
            with patch.object(app_module, "get_session_user", return_value={"username": "tester"}), \
                 patch.object(app_module.db, "get_db_connection", side_effect=lambda: _SqliteConnWrapper(raw_conn)):
                bad_ip = app_module.api_add_app_suppression(req, 1, {"pattern": "/stockSummary", "source_ip": "not-an-ip"})
                self.assertEqual(bad_ip.status_code, 400)

                r1 = app_module.api_add_app_suppression(req, 1, {
                    "pattern": "/stockSummary",
                    "source_ip": "10.0.15.20",
                    "is_global": False,
                    "reason": "Known internal poller",
                })
                self.assertEqual(r1["scope"], "app")
                self.assertEqual(r1["source_ip"], "10.0.15.20")

                r1_second_ip = app_module.api_add_app_suppression(req, 1, {
                    "pattern": "/stockSummary",
                    "source_ip": "10.0.15.21",
                    "is_global": False,
                    "reason": "Second poller",
                })
                self.assertNotEqual(r1["id"], r1_second_ip["id"])

                r_path_only = app_module.api_add_app_suppression(req, 1, {
                    "pattern": "/healthz",
                    "source_ip": "",
                    "is_global": False,
                })
                self.assertEqual(r_path_only["scope"], "app")

                r_glob = app_module.api_add_app_suppression(req, 1, {
                    "pattern": "/getApiAndOperationSettingDetails",
                    "source_ip": "192.168.10.0/24",
                    "is_global": True,
                })
                self.assertEqual(r_glob["scope"], "global")

                app1_list = app_module.api_get_app_suppressions(req, 1)
                self.assertEqual(len(app1_list), 4)
                app2_list = app_module.api_get_app_suppressions(req, 2)
                self.assertEqual(len(app2_list), 1)
                self.assertEqual(app2_list[0]["scope"], "global")

                app_module._app_suppressions_last_fetch = 0.0
                self.assertTrue(app_module.is_path_suppressed(1, "/api/stockSummary?id=1", "10.0.15.20"))
                self.assertTrue(app_module.is_path_suppressed(1, "/api/stockSummary?id=1", "10.0.15.21"))
                self.assertFalse(app_module.is_path_suppressed(1, "/api/stockSummary?id=1", "10.0.15.99"))
                self.assertFalse(app_module.is_path_suppressed(1, "/api/stockSummary?id=1", None))
                self.assertFalse(app_module.is_path_suppressed(2, "/api/stockSummary?id=1", "10.0.15.20"))

                self.assertTrue(app_module.is_path_suppressed(1, "/healthz", "203.0.113.5"))
                self.assertFalse(app_module.is_path_suppressed(2, "/healthz", "203.0.113.5"))

                self.assertTrue(app_module.is_path_suppressed(2, "/getApiAndOperationSettingDetails", "192.168.10.45"))
                self.assertFalse(app_module.is_path_suppressed(2, "/getApiAndOperationSettingDetails", "8.8.8.8"))

                app_module.api_delete_app_suppression(req, 2, r_glob["id"])
                app_module._app_suppressions_last_fetch = 0.0
                self.assertFalse(app_module.is_path_suppressed(2, "/getApiAndOperationSettingDetails", "192.168.10.45"))
        finally:
            app_module._app_suppressions_cache = orig_cache
            app_module._app_suppressions_last_fetch = orig_ts
            raw_conn.close()

    def test_standard_dmy_date_formatting_in_templates_and_reports(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "templates", "base.html"), "r", encoding="utf-8") as f:
            base_src = f.read()
        self.assertIn("window.SOC_DATE_LOCALE = 'en-GB';", base_src)
        self.assertIn("hour12: false", base_src)
        self.assertIn("hourCycle: 'h23'", base_src)
        self.assertNotIn("hour12: true", base_src)
        self.assertIn("window.formatSocDateTime", base_src)
        self.assertIn("Date.prototype.toLocaleString", base_src)
        self.assertIn("Date.prototype.toLocaleDateString", base_src)
        with open(os.path.join(root, "templates", "app_detail_modal.html"), "r", encoding="utf-8") as f:
            adm_src = f.read()
        self.assertNotIn("hour12: true", adm_src)
        self.assertIn("hour12: false", adm_src)
        with open(os.path.join(root, "app.py"), "r", encoding="utf-8") as f:
            app_src = f.read()
        self.assertIn('strftime("%d/%m/%Y %H:%M:%S UTC")', app_src)
        self.assertIn("strftime('%d/%m/%Y %H:%M:%S UTC')", app_src)

    def test_report_scope_metadata_resolution_and_starting_blocks(self):
        import sqlite3
        import database as db
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.executescript("""
            CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE servers (
                id INTEGER PRIMARY KEY, hostname TEXT, name TEXT, ip_address TEXT, ip TEXT,
                public_ip TEXT, os_info TEXT, agent_version TEXT, project_id INTEGER
            );
            INSERT INTO projects (id, name) VALUES (2, 'BESCOM-MDM');
            INSERT INTO servers (id, hostname, name, ip_address, ip, public_ip, os_info, agent_version, project_id)
            VALUES (78, 'BESCOM_T&D_ MDM_METER DB', 'BESCOM_T&D_ MDM_METER DB', '10.0.0.30', '10.0.0.30', '13.200.1.5', 'Ubuntu 22.04 LTS', '2.2.12', 2);
        """)
        cur = db.DictRowWrapper(conn)
        meta_srv = db.resolve_report_scope_metadata(cur, project_id="all", server_id="78")
        self.assertEqual(meta_srv["project_name"], "BESCOM-MDM")
        self.assertIsNotNone(meta_srv["server"])
        self.assertEqual(meta_srv["server"]["hostname"], "BESCOM_T&D_ MDM_METER DB")
        self.assertEqual(meta_srv["server"]["ip"], "10.0.0.30")
        self.assertEqual(meta_srv["server"]["public_ip"], "13.200.1.5")

        meta_proj = db.resolve_report_scope_metadata(cur, project_id="2", server_id="all")
        self.assertEqual(meta_proj["project_name"], "BESCOM-MDM")
        self.assertIsNone(meta_proj["server"])

        meta_un = db.resolve_report_scope_metadata(cur, project_id="unassigned", server_id="all")
        self.assertEqual(meta_un["project_name"], "Unassigned Assets")
        conn.close()

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "templates", "reports.html"), "r", encoding="utf-8") as f:
            rep_src = f.read()
        self.assertIn("function renderReportScopeCard(", rep_src)
        self.assertIn("Website Target & Report Scope", rep_src)
        self.assertIn("Target Server & Report Scope", rep_src)
        self.assertIn("Malware Scan Target & Scope", rep_src)
        self.assertIn("User Audit Target & Scope", rep_src)
        self.assertIn("Database SIEM Target & Scope", rep_src)
        self.assertIn("DB Session Audit Target & Scope", rep_src)
        self.assertIn("return formatSocDateTime(iso, '—');", rep_src)
        self.assertNotIn("| Project ID:", rep_src)

        with open(os.path.join(root, "templates", "app_detail_modal.html"), "r", encoding="utf-8") as f:
            mod_src = f.read()
        self.assertIn("function _buildModalAppScopeCard(", mod_src)
        self.assertIn("Website Target &amp; Scope", mod_src)


if __name__ == "__main__":
    unittest.main()
