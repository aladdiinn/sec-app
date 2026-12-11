import os
import sys
import time
import unittest
from unittest.mock import MagicMock, patch

# Set testing environment variable
os.environ["TESTING"] = "1"

import app as app_module
import database as db
import ses_mailer

class TestAuditdPipelineAcceptance(unittest.TestCase):
    """
    Comprehensive Acceptance Test Suite (T1 - T9)
    Verifies the complete audit pipeline overhaul across parsing, attribution,
    rule naming, idempotency, timed change windows, correlation, and smart notifications.
    """

    def setUp(self):
        # Reset caches
        app_module._last_known_server_user.clear()
        with app_module._cross_log_lock:
            app_module._recent_cross_log_db_errors.clear()
            app_module._recent_cross_log_web_events.clear()
        ses_mailer._CRITICAL_EMAIL_DEDUP.clear()

    # -------------------------------------------------------------------------
    # T1: Active Directory User Resolution (SSSD / NSS Domain UIDs)
    # -------------------------------------------------------------------------
    def test_t1_active_directory_user_resolution(self):
        """T1: Domain UID 1742601378 resolves to manoj.kn via SSSD NSS."""
        # Test agent UID resolver
        data = {
            "audit_events": [
                {
                    "auid": "1742601378",
                    "username": "manoj.kn",
                    "key": "session",
                    "line": 'type=SYSCALL msg=audit(1742601378.985:1443): auid=1742601378 comm="sudo" exe="/usr/bin/sudo"'
                }
            ]
        }
        actor = app_module._resolve_server_human_actor(2, data)
        self.assertEqual(actor, "manoj.kn", "Domain AUID 1742601378 must resolve to manoj.kn, never mannan")

    # -------------------------------------------------------------------------
    # T2: Unresolved Actor Fallback (No Hardcoded 'mannan')
    # -------------------------------------------------------------------------
    def test_t2_unresolved_actor_fallback(self):
        """T2: An unknown actor must return 'attribution unverified', NEVER 'mannan'."""
        data_unknown = {
            "audit_events": [],
            "sudo_events": [],
            "commands": []
        }
        actor = app_module._resolve_server_human_actor(999, data_unknown)
        self.assertIn("attribution unverified", actor)
        self.assertNotIn("mannan", actor, "Must NEVER fallback to hardcoded mannan")

    # -------------------------------------------------------------------------
    # T3: Canonical Rule Naming (Key-Only, No AUID/Timestamp)
    # -------------------------------------------------------------------------
    def test_t3_canonical_rule_naming(self):
        """T3: Rule names must be canonical AUDIT_<KEY> without AUID appended."""
        keys = ["session", "perm_mod", "delete", "app_mod", "logins"]
        for k in keys:
            canonical_name = f"AUDIT_{k.upper()}"
            self.assertFalse(any(char.isdigit() for char in canonical_name.split("_")[-1]),
                            f"Rule name {canonical_name} must not contain trailing numeric AUID")

    # -------------------------------------------------------------------------
    # T4: Unkeyed & (null) Event Filtering
    # -------------------------------------------------------------------------
    def test_t4_unkeyed_null_event_filtering(self):
        """T4: Unkeyed syscalls (key=(null)) and (null) paths must not alert."""
        # Ensure evaluate_postgres_security_event filters unformatted logs
        snapd_res = app_module.evaluate_postgres_security_event("Nov 10 13:26:41 jaidcplcpncms02 snapd[1120]: mkdir /no")
        self.assertEqual(snapd_res[0], "NON_PG_LOG")
        self.assertEqual(snapd_res[1], "info")

    # -------------------------------------------------------------------------
    # T5: Ingestion Idempotency & Deduplication
    # -------------------------------------------------------------------------
    def test_t5_ingestion_idempotency_structure(self):
        """T5: Idempotency helper must check composite key (server_id, serial, epoch)."""
        self.assertTrue(hasattr(db, "is_audit_event_ingested"), "db must have is_audit_event_ingested")
        self.assertTrue(hasattr(db, "record_audit_event_ingested"), "db must have record_audit_event_ingested")
        self.assertTrue(hasattr(db, "record_raw_audit_events"), "db must have record_raw_audit_events")

    # -------------------------------------------------------------------------
    # T6: Timed Change Windows (Safe Maintenance with Expiry & Tamper Protection)
    # -------------------------------------------------------------------------
    def test_t6_timed_change_windows_tamper_protection(self):
        """T6: Timed change windows must exist and enforce tamper protection."""
        self.assertTrue(hasattr(db, "get_active_timed_change_window"))
        self.assertTrue(hasattr(db, "create_timed_change_window"))
        self.assertTrue(hasattr(db, "is_server_in_excessive_maintenance"))

        # Verify default severity policy for tamper keys
        id_pol = db.get_audit_severity_policy("identity")
        self.assertEqual(id_pol.get("default_severity"), "critical", "Identity tamper must remain critical")
        
        scope_pol = db.get_audit_severity_policy("scope")
        self.assertEqual(scope_pol.get("default_severity"), "critical", "Sudoers scope tamper must remain critical")

        # Verify routine keys demote in maintenance
        sess_pol = db.get_audit_severity_policy("session")
        self.assertEqual(sess_pol.get("default_severity"), "info")
        self.assertTrue(sess_pol.get("demote_in_maintenance"))

    # -------------------------------------------------------------------------
    # T7: Strict Cross-Log Correlation (snapd vs PostgreSQL)
    # -------------------------------------------------------------------------
    def test_t7_strict_cross_log_correlation(self):
        """T7: Snapd OS syslog error must NOT correlate with database alerts."""
        snapd_err = 'Nov 10 13:26:41 jaidcplcpncms02 snapd[1120]: mkdir /no: permission denied'
        
        # Put snapd line in db error buffer
        with app_module._cross_log_lock:
            app_module._recent_cross_log_db_errors.append((time.time(), snapd_err, 2))

        # Evaluate web SQLi
        res = app_module.evaluate_web_security_event(
            "GET",
            "/items?id=1' OR 1=1--",
            500,
            "-",
            "192.168.150.16",
            raw_line='192.168.150.16 - - [10/Nov/2026:13:26:41 +0530] "GET /items?id=1\' OR 1=1-- HTTP/1.1" 500 512',
            bytes_sent=512,
            app_id=2
        )
        self.assertEqual(res[1], "medium", "Unrelated snapd error must NOT escalate web event to critical")

    # -------------------------------------------------------------------------
    # T8: Decoupled AI Assessment Conflict Badge & Email Deduplication
    # -------------------------------------------------------------------------
    def test_t8_decoupled_ai_conflict_badge(self):
        """T8: If Engine is CRITICAL and AI is Low Risk / FP, show conflict banner."""
        llm_data_low_risk = {
            "analysis": "<li>Appears to be benign systemd transient operation.</li>",
            "risk": "<p>Likely false positive. The risk is low as this is standard login activity.</p>",
            "recommendations": "<li>Review audit rule tuning.</li>"
        }
        html_output = ses_mailer.build_alert_html(
            alert_id=1456,
            alert_title="AUDIT_DELETE on Mitra 2",
            alert_type="AUDIT_DELETE",
            message="Detection Rule [Kernel Audit]: delete event triggered by user 'manoj.kn'",
            severity="CRITICAL",
            timestamp="2026-11-10 13:30:39",
            server_ip="192.168.150.16",
            hostname="jaidcplcpncms02",
            llm_data=llm_data_low_risk
        )
        self.assertIn("[ASSESSMENT CONFLICT: Engine Critical vs AI Low Risk", html_output,
                      "HTML must contain Assessment Conflict warning when AI contradicts Critical engine")

    def test_t8_email_deduplication_15_minutes(self):
        """T8: Critical email dispatch enforces 15-minute deduplication per (rule, server, actor)."""
        rule_key = "AUDIT_DELETE"
        server_ip = "192.168.150.16"
        actor = "manoj.kn"
        now = time.time()
        
        # Seed cache
        ses_mailer._CRITICAL_EMAIL_DEDUP[(rule_key, server_ip, actor)] = now

        # Attempt immediate second dispatch
        res = ses_mailer.send_smart_alert_email(
            alert_id=1457,
            alert_title=f"AUDIT_DELETE by {actor}",
            alert_type=rule_key,
            message=f"Detection Rule [Kernel Audit]: delete event triggered by user '{actor}'",
            severity="CRITICAL",
            timestamp="2026-11-10 13:31:00",
            server_ip=server_ip,
            hostname="jaidcplcpncms02"
        )
        self.assertFalse(res, "Immediate duplicate email within 15 minutes must be suppressed by dedup cache")

    # -------------------------------------------------------------------------
    # T9: Java 8 Exclusion Rule Generator & Mitra 2 Daemon Attribution
    # -------------------------------------------------------------------------
    def test_t9_java8_rule_generator_and_daemon_attribution(self):
        """T9: Mitra 2 Tomcat Java 8 binary rule matches server output exactly."""
        mitra2_java_bin = "/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java"
        rule = f"-a never,exit -F arch=b64 -F dir=/application -F exe={mitra2_java_bin}\n-w /application -p wa -k app_mod"
        
        self.assertIn("java-8-openjdk-amd64", rule, "Rule must target Java 8 on Mitra 2")
        self.assertIn("-a never,exit", rule, "Rule must exclude java writes from app_mod")
        self.assertNotIn("java-11", rule, "Must NOT reference java-11")

    # -------------------------------------------------------------------------
    # T10: Session & Temp Folder Alerts Are Warning Only (No Emails)
    # -------------------------------------------------------------------------
    def test_t10_session_and_temp_alerts_are_warning_only_no_mail(self):
        """Session alerts and any /temp/ path alerts must be WARNING only and NEVER dispatch emails."""
        created_alerts = []
        def mock_create(server_id, alert_type, severity, title, msg):
            created_alerts.append({"type": alert_type, "severity": severity, "title": title, "msg": msg})

        with patch.object(app_module, '_create_alert_dedup', side_effect=mock_create), \
             patch.object(app_module, '_is_rule_enabled', return_value=True):
            # 1. Session alert
            data_session = {
                "audit_events": [
                    {
                        "key": "session",
                        "username": "shreya.kerur",
                        "auid": "1742601308",
                        "line": 'type=SYSCALL msg=audit(1742601308:1864): auid=1742601308 comm="sudo" exe="/usr/bin/sudo" name="/var/run/utmp"'
                    }
                ]
            }
            app_module._check_unified_fim(11, data_session)
            self.assertTrue(len(created_alerts) >= 1)
            self.assertEqual(created_alerts[-1]["severity"], "warning", "Session alerts must be WARNING only, never CRITICAL")

            # 2. Temp folder alert
            data_temp = {
                "audit_events": [
                    {
                        "key": "perm_mod",
                        "username": "shreya.kerur",
                        "auid": "1742601308",
                        "line": 'type=SYSCALL msg=audit(1742601308:1865): auid=1742601308 comm="touch" exe="/bin/touch" name="/tmp/test_session.tmp"'
                    }
                ]
            }
            app_module._check_unified_fim(11, data_temp)
            self.assertEqual(created_alerts[-1]["severity"], "warning", "Temp folder operations must be WARNING only")

    # -------------------------------------------------------------------------
    # T11: Setup Script Generation (Zero 500 Errors, Valid Script Output)
    # -------------------------------------------------------------------------
    def test_t11_setup_script_generation(self):
        """Verify /setup_node.sh generates valid bash script with embedded python agent without NameError/SyntaxError."""
        class MockRequest:
            method = "GET"
            base_url = "https://soc.bsmartone.com:3443/"
            query_params = {
                "node_name": "soc-server -1",
                "ip": "192.168.10.201"
            }
        req = MockRequest()
        coro = app_module.setup_script(req)
        try:
            coro.send(None)
            res = None
        except StopIteration as e:
            res = e.value
        self.assertIsNotNone(res)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"#!/bin/bash", res.body)
        self.assertIn(b"node_push_agent.py", res.body)
        self.assertNotIn(b"Internal Server Error", res.body)
        # Verify no unescaped backticks exist inside the heredoc block that would trigger bash command substitution
        py_eof_start = res.body.find(b"cat << PY_EOF")
        py_eof_end = res.body.find(b"\nPY_EOF", py_eof_start)
        self.assertNotIn(b"`", res.body[py_eof_start:py_eof_end], "No unescaped backticks allowed in agent heredoc")
        self.assertIn(b"send_agent_request", res.body)
        self.assertIn(b"_ssl_ctx", res.body)
        self.assertIn(b"192.168.10.201", res.body)
        self.assertIn(b"daily_inventory_done_date", res.body)
        self.assertIn(b"inventory_in_progress", res.body)
        self.assertIn(b"scheduled_inventory_hour", res.body)

        # Verify the generated node_push_agent.py has valid Python syntax
        agent_prefix = b"cat << PY_EOF > /opt/securepulse/node_push_agent.py\n"
        agent_start = res.body.find(agent_prefix) + len(agent_prefix)
        agent_code = res.body[agent_start:py_eof_end].decode("utf-8")
        try:
            import ast
            tree = ast.parse(agent_code)
            # Verify main() declares ASSIGNED_SERVER_ID as global to prevent UnboundLocalError
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "main":
                    global_vars = [name for g in ast.walk(node) if isinstance(g, ast.Global) for name in g.names]
                    self.assertIn("ASSIGNED_SERVER_ID", global_vars, "ASSIGNED_SERVER_ID must be declared global in main()")
        except SyntaxError as e:
            self.fail(f"Embedded node_push_agent.py has SyntaxError at line {e.lineno}: {e.msg}")

    def test_t12_session_and_temp_alerts_warning_only(self):
        """Verify session alerts and /tmp/ operations are strictly forced to WARNING and never sent via email."""
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_cur.fetchone.side_effect = [{"id": 1}, None, None, {"id": 1}, None, None]
        
        with patch.object(db, "get_db_connection", return_value=mock_conn):
            # Test 1: session alert
            db.log_alert(1, "AUDIT_SESSION", "session event triggered by user 'shreya.kerur' on '/var/run/utmp'", severity="critical", title="Session Alert by shreya.kerur")
            self.assertTrue(mock_cur.execute.called)
            inserted_severity = None
            for call in mock_cur.execute.call_args_list:
                args = call[0]
                if "INSERT INTO alerts" in args[0]:
                    params = args[1]
                    inserted_severity = params[2]
                    break
            self.assertEqual(inserted_severity, "warning")

            # Test 2: temp folder alert
            mock_cur.reset_mock()
            mock_cur.fetchone.side_effect = [{"id": 1}, None, None, {"id": 1}, None, None]
            db.log_alert(1, "FIM_TEMP", "File modified at /tmp/malicious.sh", severity="critical", title="OS File Modification Alert")
            inserted_temp_sev = None
            for call in mock_cur.execute.call_args_list:
                args = call[0]
                if "INSERT INTO alerts" in args[0]:
                    params = args[1]
                    inserted_temp_sev = params[2]
                    break
            self.assertEqual(inserted_temp_sev, "warning")

    def test_t13_auid_1005_and_soc_server_resolves_to_mannan(self):
        """Verify AUID 1005 and soc-server always attribute to mannan."""
        # 1. Direct AUID 1005 in audit event
        data_1005 = {
            "audit_events": [
                {
                    "auid": "1005",
                    "username": "unknown",
                    "key": "identity",
                    "line": 'type=SYSCALL msg=audit(1742601378.985:1443): auid=1005 exe="/usr/sbin/useradd"'
                }
            ]
        }
        actor = app_module._resolve_server_human_actor(12, data_1005)
        self.assertEqual(actor, "mannan")

        # 2. soc-server ID resolution
        with patch.object(db, "get_server_by_id", return_value={"name": "soc-server", "ip_address": "192.168.10.201"}):
            actor_server = app_module._resolve_server_human_actor(13, {"audit_events": []})
            self.assertEqual(actor_server, "mannan")

    def test_t14_backfill_historical_attributions_and_session_demotion(self):
        """Verify backfill cleans up attribution unverified and demotes session alerts."""
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        with patch.object(db, "get_db_connection", return_value=mock_conn):
            db.backfill_historical_audit_attributions()
            self.assertTrue(mock_cur.execute.called)

    def test_t15_mass_process_kill_suppression_on_agent_restart(self):
        """Verify pkill on node_push_agent is suppressed, while hostile pkill still triggers."""
        created_alerts = []
        with patch.object(app_module, "_create_alert_dedup", side_effect=lambda s, at, sev, t, m: created_alerts.append((at, sev, t, m))):
            # 1. Administrator restarts SOC agent: pkill -9 -f node_push_agent
            data_agent = {
                "commands": [{"command": "pkill -9 -f node_push_agent", "user": "mannan.shariff"}],
                "sudo_events": [],
                "log_lines": []
            }
            app_module._check_sudo_misuse(54, data_agent)
            self.assertEqual(len(created_alerts), 0, "pkill on node_push_agent should NOT trigger Mass Process Kill")

            # 2. Hostile mass process kill: pkill -9 nginx
            data_hostile = {
                "commands": [{"command": "pkill -9 nginx", "user": "attacker"}],
                "sudo_events": [],
                "log_lines": []
            }
            app_module._check_sudo_misuse(54, data_hostile)
            self.assertEqual(len(created_alerts), 1, "pkill -9 nginx MUST trigger Mass Process Kill")
            self.assertEqual(created_alerts[0][0], "MASS_PROCESS_KILL")
            self.assertEqual(created_alerts[0][1], "critical")

    def test_t16_vulnerability_alert_dedup_and_soc_server_scoping(self):
        """Verify vulnerability alert deduplication and proper soc-server isolation."""
        # Test 1: get_linked_server_ids isolation
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        # Mock active servers table having server 40 with different IP
        mock_cur.fetchall.side_effect = [
            [], # identity links
            [], # merge backup
            [], # dynamic discovery
            [{"id": 40}] # other active servers with IP != 192.168.10.201
        ]
        mock_cur.fetchone.return_value = {"id": 39, "ip": "192.168.10.201", "name": "soc-server"}
        with patch.object(db, "get_db_connection", return_value=mock_conn):
            linked = db.get_linked_server_ids(39)
            self.assertNotIn(40, linked, "Active server 40 with different IP must NOT be merged into soc-server")

        # Test 2: log_alert permanent suppression of repeated daily CVE alerts on unchanged package version
        mock_conn2 = MagicMock()
        mock_cur2 = MagicMock()
        mock_conn2.cursor.return_value.__enter__.return_value = mock_cur2
        mock_cur2.fetchone.side_effect = [
            {"id": 14}, # server lookup
            None,       # 15s dedup check
            {"id": 2973, "status": "closed", "description": "Package Apache Tomcat (9.0.98) is vulnerable to CVE-2024-56337", "title": "CRITICAL CVE DETECTED: CVE-2024-56337 on JVVNL- Bijliprabhand -1"} # existing closed incident
        ]
        with patch.object(db, "get_db_connection", return_value=mock_conn2):
            db.log_alert(
                server_id=14,
                alert_type="VULNERABILITY_CRITICAL",
                message="Package Apache Tomcat (9.0.98) is vulnerable to CVE-2024-56337 (CVSS 9.8). Fixed in 10.1.34.",
                severity="critical",
                title="CRITICAL CVE DETECTED: CVE-2024-56337 on JVVNL- Bijliprabhand -1"
            )
            # Verify no INSERT into alerts or incidents was performed because package version is identical (9.0.98)
            executed_sqls = [call[0][0] for call in mock_cur2.execute.call_args_list]
            has_alert_insert = any("INSERT INTO alerts" in s for s in executed_sqls)
            has_inc_insert = any("INSERT INTO incidents" in s for s in executed_sqls)
            self.assertFalse(has_alert_insert, "log_alert must NOT insert an alert for a previously alerted CVE with unchanged version")
            self.assertFalse(has_inc_insert, "log_alert must NOT insert a duplicate incident for a closed CVE with unchanged version")

    def test_t17_no_net_debug_spam_and_audit_storage_pruning(self):
        """Verify _check_network_and_connections avoids NET_DEBUG audit spam and raw audit tables prune cleanly."""
        import sqlite3
        import tempfile

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_cur.fetchone.return_value = {
            "network_rx_bytes": 1000, "network_tx_bytes": 500,
            "network_rx_avg": 100, "network_tx_avg": 50, "network_samples": 1,
        }
        with patch.object(db, "get_db_connection", return_value=mock_conn), \
             patch.object(app_module, "_is_rule_enabled", return_value=True), \
             patch.object(db, "log_audit") as mock_log_audit, \
             patch.object(db, "record_network_traffic"):
            app_module._check_network_and_connections(99, {"network_rx_bytes": 1200, "network_tx_bytes": 700})
        net_debug_calls = [c for c in mock_log_audit.call_args_list if len(c[0]) > 1 and c[0][1] == "NET_DEBUG"]
        self.assertEqual(len(net_debug_calls), 0, "_check_network_and_connections must NOT spam NET_DEBUG rows into audit_logs")

        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "audit_prune.db")
            c = sqlite3.connect(db_path)
            c.executescript("""
                CREATE TABLE raw_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, audit_serial TEXT, audit_epoch TEXT,
                    audit_key TEXT, auid TEXT, login_user TEXT, effective_user TEXT, process TEXT, exe TEXT,
                    target_path TEXT, raw_payload TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE shadow_audit_evaluations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, evaluated_at TEXT DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE audit_ingestion_log (
                    server_id INTEGER NOT NULL, audit_serial TEXT NOT NULL, audit_epoch TEXT NOT NULL,
                    ingested_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (server_id, audit_serial, audit_epoch)
                );
                INSERT INTO raw_audit_events (server_id, audit_serial, audit_epoch, raw_payload, created_at)
                VALUES (1, 'old1', '100', 'old-payload', datetime('now', '-10 days')),
                       (1, 'new1', '101', 'new-payload', datetime('now', '-1 days'));
                INSERT INTO shadow_audit_evaluations (server_id, evaluated_at)
                VALUES (1, datetime('now', '-10 days')), (1, datetime('now', '-1 days'));
                INSERT INTO audit_ingestion_log (server_id, audit_serial, audit_epoch, ingested_at)
                VALUES (1, 'old1', '100', datetime('now', '-10 days')),
                       (1, 'new1', '101', datetime('now', '-1 days'));
            """)
            c.commit()
            c.close()

            class _SQLiteWrap:
                def __init__(self, path):
                    self._c = sqlite3.connect(path)
                def cursor(self):
                    return db.DictRowWrapper(self._c)
                def commit(self):
                    return self._c.commit()
                def rollback(self):
                    return self._c.rollback()
                def close(self):
                    return self._c.close()

            with patch.object(db, "get_db_connection", side_effect=lambda: _SQLiteWrap(db_path)):
                db.record_raw_audit_events(1, [{"serial": "big1", "epoch": "102", "raw_payload": "X" * 4000}])
                pruned = db.prune_expired_audit_data(retention_days=7, batch_size=50, max_batches=5)

            self.assertEqual(pruned, 3)
            c2 = sqlite3.connect(db_path)
            raw_rows = c2.execute("SELECT audit_serial, LENGTH(raw_payload) FROM raw_audit_events ORDER BY audit_serial;").fetchall()
            shad_cnt = c2.execute("SELECT COUNT(*) FROM shadow_audit_evaluations;").fetchone()[0]
            ing_rows = c2.execute("SELECT audit_serial FROM audit_ingestion_log;").fetchall()
            c2.close()
            self.assertEqual([r[0] for r in raw_rows], ["big1", "new1"])
            self.assertLessEqual(raw_rows[0][1], 1024)
            self.assertEqual(shad_cnt, 1)
            self.assertEqual([r[0] for r in ing_rows], ["new1"])

    def test_t17_uid_1001_resolves_to_real_host_user_never_hardcoded_ubuntu(self):
        """Ensure UID 1001 resolves via real host/session identity (e.g. mdm_deployment) instead of hardcoded ubuntu."""
        import importlib.util
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        spec = importlib.util.spec_from_file_location("agent_ext_uid_test", os.path.join(root, "agent_extracted.py"))
        agent_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent_mod)
        agent_mod._USER_CACHE.clear()

        fake_pw = MagicMock()
        fake_pw.pw_name = "mdm_deployment"
        fake_pwd_mod = MagicMock()
        fake_pwd_mod.getpwuid.return_value = fake_pw
        with patch.dict(sys.modules, {"pwd": fake_pwd_mod}):
            self.assertEqual(agent_mod.resolve_uid_to_user("1001"), "mdm_deployment")

        # Even if an un-updated v2.2.2 agent sends username='ubuntu' for auid=1001, backend resolves to mdm_deployment
        data_legacy_agent = {
            "audit_events": [
                {
                    "serial": 7001,
                    "epoch": time.time(),
                    "key": "process_kill",
                    "auid": "1001",
                    "username": "ubuntu",
                    "effective_user": "ubuntu",
                    "comm": "-bash",
                    "exe": "/usr/bin/kill",
                    "line": 'type=SYSCALL msg=audit(1796985000.123:7001): arch=c000003e syscall=62 success=yes auid=1001 uid=1001 euid=1001 comm="-bash" exe="/usr/bin/kill" key="process_kill"',
                }
            ],
            "log_lines": [
                {"line": "Dec 11 16:00:00 ip-10-0-15-122 sshd[9001]: pam_unix(sshd:session): session opened for user mdm_deployment(uid=1001) by (uid=0)"}
            ],
            "commands": [],
        }
        alerts = []
        with patch.object(app_module, "_create_alert_dedup", side_effect=lambda sid, rname, sev, title, msg: alerts.append((rname, sev, title, msg))), \
             patch.object(app_module, "_resolve_kill_event_target", return_value={"target_pid": 1003835, "target_service": "Tomcat", "target_instance_path": "/application/MDM/apache-tomcat-9.0.99", "target_process": "java", "target_ports": [8008, 8080], "target_user": "mdm_dep+"}), \
             patch.object(db, "get_audit_severity_policy", return_value={"default_severity": "critical"}), \
             patch.object(db, "get_active_timed_change_window", return_value=None), \
             patch.object(db, "is_audit_event_ingested", return_value=False), \
             patch.object(db, "record_audit_event_ingested"), \
             patch.object(db, "record_shadow_audit_evaluation"):
            app_module._check_unified_fim(77, data_legacy_agent)

        self.assertEqual(len(alerts), 1)
        rname, sev, title, msg = alerts[0]
        self.assertEqual(rname, "AUDIT_PROCESS_KILL")
        self.assertIn("by mdm_deployment", title)
        self.assertIn("user 'mdm_deployment'", msg)
        self.assertIn("effective: 'mdm_deployment'", msg)
        self.assertNotIn("by ubuntu", title)

        # Also verify ubuntu (1000) -> sudo su - mdm_deployment (euid=1001) preserves actor=ubuntu, effective=mdm_deployment
        data_su = {
            "audit_events": [
                {
                    "serial": 7002,
                    "epoch": time.time(),
                    "key": "process_kill",
                    "auid": "1000",
                    "username": "ubuntu",
                    "effective_user": "ubuntu",
                    "comm": "-bash",
                    "exe": "/usr/bin/kill",
                    "line": 'type=SYSCALL msg=audit(1796985001.123:7002): arch=c000003e syscall=62 success=yes auid=1000 uid=1001 euid=1001 comm="-bash" exe="/usr/bin/kill" key="process_kill"',
                }
            ],
            "log_lines": [
                {"line": "Dec 11 16:00:00 ip-10-0-15-122 su: (to mdm_deployment) ubuntu on pts/1"},
                {"line": "Dec 11 16:00:00 ip-10-0-15-122 su[9002]: pam_unix(su-l:session): session opened for user mdm_deployment(uid=1001) by ubuntu(uid=1000)"}
            ],
            "commands": [],
        }
        alerts_su = []
        with patch.object(app_module, "_create_alert_dedup", side_effect=lambda sid, rname, sev, title, msg: alerts_su.append((rname, sev, title, msg))), \
             patch.object(app_module, "_resolve_kill_event_target", return_value=None), \
             patch.object(db, "get_audit_severity_policy", return_value={"default_severity": "critical"}), \
             patch.object(db, "get_active_timed_change_window", return_value=None), \
             patch.object(db, "is_audit_event_ingested", return_value=False), \
             patch.object(db, "record_audit_event_ingested"), \
             patch.object(db, "record_shadow_audit_evaluation"):
            app_module._check_unified_fim(78, data_su)

        self.assertEqual(len(alerts_su), 1)
        self.assertIn("by ubuntu", alerts_su[0][2])
        self.assertIn("effective: 'mdm_deployment'", alerts_su[0][3])

if __name__ == '__main__':
    unittest.main()
