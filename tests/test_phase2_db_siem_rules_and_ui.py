import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SKIP_GEOIP_DOWNLOAD", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DB_PASSWORD", "test-db-password")

import app as app_module
import database as db
import ses_mailer


class TestPhase2DbSiemRulesAndUi(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="phase2_db_siem_")
        self.db_path = os.path.join(self.tmpdir, "soc_phase2.db")
        app_module._dedup_alerts_cache.clear()
        app_module._pg_auth_fail_windows.clear()
        app_module._alert_ctx_local.ctx_map = {}
        db._CACHED_EMAIL_TIME = 0
        db._CACHED_EMAIL_SETTING = True

    def tearDown(self):
        db._CACHED_EMAIL_TIME = 0
        db._CACHED_EMAIL_SETTING = True
        for fn in os.listdir(self.tmpdir):
            try:
                os.remove(os.path.join(self.tmpdir, fn))
            except Exception:
                pass
        try:
            os.rmdir(self.tmpdir)
        except Exception:
            pass

    @contextmanager
    def _sqlite_env(self, rule_cache=None):
        def _conn():
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            return db.SQLiteConnectionWrapper(conn)

        with patch.object(db, "get_db_connection", side_effect=_conn):
            db.init_db()
            with db.get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT OR IGNORE INTO servers (id, name, hostname, ip, ip_address, status, is_maintenance) "
                        "VALUES (%s, 'BESCOM_DB', 'BESCOM_DB', '10.0.0.30', '10.0.0.30', 'online', 0);",
                        (78,),
                    )
                    cur.execute(
                        "INSERT OR REPLACE INTO settings (key, value) VALUES ('email_notifications_enabled', 'false');"
                    )
                conn.commit()
            with patch.object(db, "is_server_in_maintenance", return_value=False), \
                 patch.object(db, "resolve_actor_recent_public_ip", return_value=None), \
                 patch.object(ses_mailer, "send_smart_alert_email", return_value=True), \
                 patch.object(app_module, "_get_suppressions", return_value=[]), \
                 patch.object(app_module, "_get_rule_cache", return_value=rule_cache or {}):
                yield

    def test_pg_siem_all_critical_and_high_rules_and_evidence(self):
        data = {
            "server_id": 78,
            "server_ip": "10.0.0.30",
            "db_logs": [
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "LOG",
                    "excerpt": "2026-12-17 13:00:01 IST [101] postgres@prod LOG:  statement: COPY users TO '/tmp/exfil.csv' CSV HEADER",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "LOG",
                    "excerpt": "2026-12-17 13:00:02 IST [102] postgres@prod LOG:  statement: ALTER SYSTEM SET log_statement = 'none'",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "LOG",
                    "excerpt": "2026-12-17 13:00:03 IST [103] app@prod LOG:  statement: DROP TABLE consumer_ledger;",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "LOG",
                    "excerpt": "2026-12-17 13:00:04 IST [104] postgres@prod LOG:  statement: CREATE USER backdoor WITH SUPERUSER PASSWORD '[MASKED]'",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "ERROR",
                    "excerpt": "2026-12-17 13:00:05 IST [105] web@prod ERROR:  syntax error at or near \"UNION\"\nSTATEMENT:  SELECT * FROM users WHERE id = 1 UNION SELECT usename, passwd FROM pg_shadow",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "ERROR",
                    "excerpt": "2026-12-17 13:00:06 IST [106] web@prod ERROR:  permission denied for table pg_authid",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "FATAL",
                    "excerpt": "2026-12-17 13:00:07 IST [107] FATAL:  remaining connection slots are reserved for superuser connections",
                },
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "WARNING",
                    "category": "DB_LOG_GAP",
                    "excerpt": "gap skipped 55000000 bytes in /data/pgsql/14/data/log/postgresql.log",
                },
                # Benign 200ms slow query below 10000ms DoS alert threshold must NOT fire alert
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "LOG",
                    "category": "PG_SLOW_QUERY",
                    "excerpt": "2026-12-17 13:00:08 IST [108] app@prod LOG:  duration: 215.0 ms  statement: SELECT count(*) FROM meters",
                },
                # Massive 12500ms query DOES fire PG_SLOW_QUERY warning
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:aaa111",
                    "port": 6412,
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "level": "LOG",
                    "category": "PG_SLOW_QUERY",
                    "excerpt": "2026-12-17 13:00:09 IST [109] app@prod LOG:  duration: 12500.5 ms  statement: SELECT * FROM bulk_meter_reads",
                },
            ],
        }

        with self._sqlite_env():
            app_module.run_detection_engine(78, data)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        alerts = [dict(r) for r in conn.execute("SELECT alert_type, severity, title, message, evidence_data FROM alerts ORDER BY id ASC").fetchall()]
        incidents = [dict(r) for r in conn.execute("SELECT title, severity, dedup_key, occurrences FROM incidents ORDER BY id ASC").fetchall()]
        conn.close()

        by_type = {a["alert_type"]: a for a in alerts}
        self.assertEqual(len(alerts), 9)
        self.assertEqual(by_type["PG_COPY_PROGRAM"]["severity"], "critical")
        self.assertEqual(by_type["PG_CONFIG_TAMPER"]["severity"], "critical")
        self.assertEqual(by_type["PG_DB_DELETED"]["severity"], "critical")
        self.assertEqual(by_type["PG_PRIVILEGE_CHANGE"]["severity"], "critical")
        self.assertEqual(by_type["PG_SQLI_PROBE"]["severity"], "critical")
        self.assertEqual(by_type["PG_ACCESS_DENIED"]["severity"], "warning")
        self.assertEqual(by_type["PG_CONNECTION_EXHAUSTION"]["severity"], "high")
        self.assertEqual(by_type["DB_LOG_GAP"]["severity"], "warning")
        self.assertEqual(by_type["PG_SLOW_QUERY"]["severity"], "warning")

        ev_copy = json.loads(by_type["PG_COPY_PROGRAM"]["evidence_data"])
        self.assertEqual(ev_copy["source"], "db_siem")
        self.assertEqual(ev_copy["db_engine"], "postgresql")
        self.assertEqual(ev_copy["port"], 6412)
        self.assertEqual(ev_copy["db_user"], "postgres")
        self.assertIn("T1059", ev_copy["mitre"])
        self.assertEqual(len(incidents), 9)

    def test_pg_brute_force_escalation_and_post_failure_compromise(self):
        with self._sqlite_env():
            # 1 external auth failure targeting admin postgres -> high PG_AUTH_FAILURE
            app_module._check_db_siem_events(78, {
                "server_ip": "10.0.0.30",
                "db_logs": [{
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:5432:main:bbb222",
                    "port": 5432,
                    "source": "/var/log/postgresql/pg.log",
                    "level": "FATAL",
                    "excerpt": "2026-12-17 13:05:00 IST [201] FATAL:  password authentication failed for user \"postgres\" host=45.33.32.156",
                }],
            })
            # 4 more rapid failures from same external attacker -> 5th triggers critical PG_BRUTE_FORCE
            app_module._check_db_siem_events(78, {
                "server_ip": "10.0.0.30",
                "db_logs": [
                    {
                        "db_engine": "postgresql",
                        "instance_id": "postgresql:5432:main:bbb222",
                        "port": 5432,
                        "source": "/var/log/postgresql/pg.log",
                        "level": "FATAL",
                        "excerpt": f"2026-12-17 13:05:0{i} IST [20{i}] FATAL:  password authentication failed for user \"postgres\" host=45.33.32.156",
                    }
                    for i in range(2, 6)
                ],
            })
            # Subsequent login success from same attacker -> critical PG_BRUTE_FORCE_SUCCESS
            app_module._check_db_siem_events(78, {
                "server_ip": "10.0.0.30",
                "db_logs": [{
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:5432:main:bbb222",
                    "port": 5432,
                    "source": "/var/log/postgresql/pg.log",
                    "level": "LOG",
                    "excerpt": "2026-12-17 13:05:10 IST [209] LOG:  connection authorized: user=postgres database=prod host=45.33.32.156",
                }],
            })

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        alerts = [dict(r) for r in conn.execute("SELECT alert_type, severity, evidence_data FROM alerts ORDER BY id ASC").fetchall()]
        conn.close()

        types = [a["alert_type"] for a in alerts]
        self.assertIn("PG_AUTH_FAILURE", types)
        self.assertIn("PG_BRUTE_FORCE", types)
        self.assertIn("PG_BRUTE_FORCE_SUCCESS", types)

        auth_al = next(a for a in alerts if a["alert_type"] == "PG_AUTH_FAILURE")
        self.assertEqual(auth_al["severity"], "high")
        bf_al = next(a for a in alerts if a["alert_type"] == "PG_BRUTE_FORCE")
        self.assertEqual(bf_al["severity"], "critical")
        comp_al = next(a for a in alerts if a["alert_type"] == "PG_BRUTE_FORCE_SUCCESS")
        self.assertEqual(comp_al["severity"], "critical")
        self.assertEqual(json.loads(comp_al["evidence_data"])["public_ip"], "45.33.32.156")

    def test_pg_hba_posture_rule_toggle_and_multi_cluster_incident_dedup(self):
        # 1. Open CIDR + trust auth -> PG_HBA_INSECURE (high), deduped over 24h
        inst_6412 = {
            "db_engine": "postgresql", "instance_id": "postgresql:6412:data:aaa111", "port": 6412,
            "pid": 1111, "config_file": "/data/pgsql/14/data/postgresql.conf",
            "hba_risks": ["hba_trust_auth", "hba_open_cidr"], "parser_status": "active",
        }
        with self._sqlite_env():
            app_module._check_db_siem_events(78, {"db_instances": [inst_6412]})
            # Repeated 15s push does NOT create duplicate HBA alert
            app_module._check_db_siem_events(78, {"db_instances": [inst_6412]})

        # 2. Rule toggle disables PG_DB_DELETED cleanly
        disabled_rules = {"PG_DB_DELETED": {"enabled": False}}
        with self._sqlite_env(rule_cache=disabled_rules):
            app_module._check_db_siem_events(78, {
                "db_logs": [{
                    "db_engine": "postgresql", "instance_id": "postgresql:6412:data:aaa111", "port": 6412,
                    "level": "LOG", "excerpt": "2026-12-17 13:10:00 IST [1] postgres@prod LOG:  statement: DROP TABLE disabled_rule_check",
                }],
            })

        # 3. Multi-cluster incident dedup: cluster 6412 vs cluster 5444 produce 2 distinct incidents,
        #    while repeat hit on cluster 6412 increments occurrences!
        app_module._dedup_alerts_cache.clear()
        with self._sqlite_env():
            app_module._check_db_siem_events(78, {
                "db_logs": [
                    {
                        "db_engine": "postgresql", "instance_id": "postgresql:6412:data:aaa111", "port": 6412,
                        "level": "LOG", "excerpt": "2026-12-17 13:11:00 IST [1] postgres@prod LOG:  statement: DROP TABLE t1",
                    },
                    {
                        "db_engine": "postgresql", "instance_id": "postgresql:5444:data:bbb222", "port": 5444,
                        "level": "LOG", "excerpt": "2026-12-17 13:11:01 IST [2] postgres@prod LOG:  statement: DROP TABLE t2",
                    },
                ],
            })
            # Expire fast push dedup cache to simulate second wave >15s later on cluster 6412
            app_module._dedup_alerts_cache.clear()
            app_module._check_db_siem_events(78, {
                "db_logs": [{
                    "db_engine": "postgresql", "instance_id": "postgresql:6412:data:aaa111", "port": 6412,
                    "level": "LOG", "excerpt": "2026-12-17 13:12:00 IST [1] postgres@prod LOG:  statement: DROP TABLE t3",
                }],
            })

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        hba_cnt = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE alert_type = 'PG_HBA_INSECURE'").fetchone()["c"]
        ddl_incs = [dict(r) for r in conn.execute("SELECT dedup_key, occurrences FROM incidents WHERE dedup_key LIKE '%PG_DB_DELETED%' ORDER BY id ASC").fetchall()]
        conn.close()

        self.assertEqual(hba_cnt, 1)
        self.assertEqual(len(ddl_incs), 2)
        by_dk = {row["dedup_key"]: row["occurrences"] for row in ddl_incs}
        self.assertEqual(sum(by_dk.values()), 3)
        self.assertTrue(any(v == 2 for v in by_dk.values()))
        self.assertTrue(any(v == 1 for v in by_dk.values()))

    def test_api_db_instances_detections_summary_and_ui_templates(self):
        fake_instances = [{
            "db_engine": "postgresql", "instance_id": "postgresql:6412:data:aaa111", "version": "14",
            "port": 6412, "pid": 3963657, "user": "postgres", "data_dir": "/data/pgsql/14/data",
            "active_log_file": "/data/pgsql/14/data/log/postgresql.log",
            "log_statement": "ddl", "audit_ready": True, "hba_risks": [], "read_only": True,
        }]
        with self._sqlite_env(), \
             patch.object(db, "get_db_instances", return_value=fake_instances):
            res = asyncio.run(app_module.api_get_server_db_instances(78))
            self.assertEqual(res["server_id"], 78)
            self.assertEqual(len(res["instances"]), 1)
            self.assertEqual(res["instances"][0]["port"], 6412)

            # Seed one PG_COPY_PROGRAM and verify /api/detections/summary counts it under db_alerts
            db.log_alert(78, "PG_COPY_PROGRAM", "COPY t TO '/tmp/x'", severity="critical", title="PG OS Exec")
            with patch.object(app_module, "get_effective_project_id", return_value=None):
                mock_req = type("R", (), {"headers": {}, "query_params": {}, "session": {}})()
                summary = app_module.api_detections_summary(mock_req)
            self.assertGreaterEqual(summary["db_alerts"], 1)

        # Verify shared JS + all 3 asset templates + rules catalog expose DB SIEM UI
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root_dir, "static", "js", "asset_status.js"), "r", encoding="utf-8") as f:
            js_src = f.read()
        self.assertIn("function spRenderDbInstances", js_src)
        self.assertIn("function spRefreshDbInstances", js_src)
        self.assertIn("100% READ-ONLY", js_src)

        for rel_tpl, marker in (
            (os.path.join("templates", "servers.html"), "i3t-databases"),
            (os.path.join("templates", "dashboard.html"), "i3t-databases"),
            (os.path.join("templates", "server_detail.html"), "detail-db-instances-list"),
            (os.path.join("templates", "rules.html"), "pg_copy_program"),
        ):
            with open(os.path.join(root_dir, rel_tpl), "r", encoding="utf-8") as f:
                tpl_txt = f.read()
            self.assertIn(marker, tpl_txt)


if __name__ == "__main__":
    unittest.main()
