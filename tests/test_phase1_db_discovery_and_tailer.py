import asyncio
import json
import os
import shutil
import socket
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SKIP_GEOIP_DOWNLOAD", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DB_PASSWORD", "test-db-password")

import agent_extracted
import app as app_module
import database as db


def _extract_setup_agent_ns():
    """Compile the inline node_push_agent.py script served by /setup_node.sh into an isolated namespace."""
    class MockRequest:
        method = "GET"
        base_url = "https://soc.bsmartone.com:3443/"
        query_params = {"node_name": "td-db-node", "ip": "10.0.0.30"}
        headers = {}

    coro = app_module.setup_script(MockRequest())
    try:
        coro.send(None)
        resp = None
    except StopIteration as e:
        resp = e.value

    body = resp.body.decode("utf-8")
    py_src = body.split("cat << PY_EOF > /opt/securepulse/node_push_agent.py\n", 1)[1].split("\nPY_EOF", 1)[0]
    ns = {"__name__": "setup_node_inline_agent"}
    exec(compile(py_src, "setup_node_inline_agent.py", "exec"), ns)
    return ns


def _create_mock_pg_cluster(base_dir, version, port, pid, log_rel="log/postgresql-Thu.log",
                            auto_log_statement="ddl", hba_lines=None):
    os.makedirs(os.path.join(base_dir, "log"), exist_ok=True)
    with open(os.path.join(base_dir, "PG_VERSION"), "w", encoding="utf-8") as f:
        f.write(f"{version}\n")
    with open(os.path.join(base_dir, "postmaster.pid"), "w", encoding="utf-8") as f:
        f.write(f"{pid}\n{base_dir}\n1797400000\n{port}\n/var/run/postgresql\n*\n")
    with open(os.path.join(base_dir, "postgresql.conf"), "w", encoding="utf-8") as f:
        f.write(
            "listen_addresses = '*'\n"
            f"port = {port}\n"
            "logging_collector = on\n"
            "log_directory = 'log'\n"
            "log_statement = 'none'\n"
            "log_connections = on\n"
            "log_disconnections = on\n"
            "ssl = off\n"
            "password_encryption = 'scram-sha-256'\n"
        )
    with open(os.path.join(base_dir, "postgresql.auto.conf"), "w", encoding="utf-8") as f:
        f.write(f"log_statement = '{auto_log_statement}'\n")
    if hba_lines is None:
        hba_lines = [
            "# TYPE  DATABASE        USER            ADDRESS                 METHOD",
            "local   all             postgres                                peer",
            "host    all             all             0.0.0.0/0               trust",
            "host    all             all             10.0.0.0/8              md5",
        ]
    with open(os.path.join(base_dir, "pg_hba.conf"), "w", encoding="utf-8") as f:
        f.write("\n".join(hba_lines) + "\n")

    log_abs = os.path.join(base_dir, log_rel)
    os.makedirs(os.path.dirname(log_abs), exist_ok=True)
    with open(log_abs, "w", encoding="utf-8") as f:
        f.write("")
    with open(os.path.join(base_dir, "current_logfiles"), "w", encoding="utf-8") as f:
        f.write(f"stderr {log_rel}\n")
    return log_abs


def _reset_agent_db_state(target, checkpoint_path):
    if hasattr(target, "__dict__"):
        ns = target.__dict__
    else:
        ns = target
    ns["DB_CHECKPOINT_FILE"] = checkpoint_path
    ns["_db_discovery_cache"] = {"ts": 0.0, "instances": []}
    ns["_db_cfg_cache"].clear()
    ns["_db_checkpoint_state"] = None
    ns["_db_pending_checkpoint_updates"].clear()
    ns["_db_rate_counters"].clear()
    if "_db_active_conn_pids" in ns:
        ns["_db_active_conn_pids"].clear()
    ns["_db_siem_managed_paths"].clear()
    ns["_pending_log_gaps"].clear()
    return ns


class TestPhase1DbDiscoveryAndTailer(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="phase1_db_siem_")
        self.inline_ns = _extract_setup_agent_ns()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_pg_multi_cluster_discovery_auto_conf_and_read_only_other_engines(self):
        c14_dir = os.path.join(self.tmpdir, "data", "pgsql", "14", "data")
        c18_dir = os.path.join(self.tmpdir, "data", "pgsql", "18", "data")
        c14_log = _create_mock_pg_cluster(c14_dir, "14", 6412, 3963657, log_rel="log/postgresql-Wed.log", auto_log_statement="ddl")
        c18_log = _create_mock_pg_cluster(c18_dir, "18", 5444, 4086376, log_rel="log/postgresql-Wed.log", auto_log_statement="none")

        fake_pg_procs = {
            os.path.normpath(c14_dir): {
                "pid": 3963657, "user": "postgres", "data_dir": c14_dir, "config_file": "", "port": 6412,
            },
            os.path.normpath(c18_dir): {
                "pid": 4086376, "user": "postgres", "data_dir": c18_dir, "config_file": "", "port": 5444,
            },
        }
        fake_other_dbs = [{
            "db_engine": "mongodb", "instance_id": "mongodb:27017:mongo:123456", "version": "",
            "port": 27017, "pid": 8888, "user": "mongodb", "data_dir": "/var/lib/mongodb",
            "config_file": "/etc/mongod.conf", "log_destination": "", "log_collector": "",
            "log_directory": "", "active_log_file": "/var/log/mongodb/mongod.log",
            "log_statement": "", "log_connections": "", "log_disconnections": "",
            "log_min_duration_statement": "", "listen_addresses": "127.0.0.1", "ssl": "",
            "password_encryption": "", "hba_risks": [], "audit_ready": False,
            "readiness_issues": ["adapter_queued"], "parser_status": "adapter_queued",
            "read_only": True, "last_seen_epoch": time.time(),
        }]

        # Verify parity across BOTH standalone agent_extracted and inline /setup_node.sh agent
        for label, target in [("agent_extracted", agent_extracted), ("setup_node_inline", self.inline_ns)]:
            with self.subTest(target=label):
                chk_path = os.path.join(self.tmpdir, f"{label}_chk.json")
                ns = _reset_agent_db_state(target, chk_path)
                fn_discover = ns["_discover_db_instances_readonly"]
                # Verify read-only: no network sockets opened
                with patch.object(socket.socket, "connect", side_effect=AssertionError("DB discovery must never open sockets")), \
                     patch.dict(ns, {
                         "DB_PG_DATA_GLOBS": (),
                         "_scan_proc_for_databases": lambda: (fake_pg_procs, fake_other_dbs),
                     }):
                    instances = fn_discover(force=True)

                pg_list = [x for x in instances if x["db_engine"] == "postgresql"]
                mongo_list = [x for x in instances if x["db_engine"] == "mongodb"]
                self.assertEqual(len(pg_list), 2)
                self.assertEqual(len(mongo_list), 1)
                self.assertEqual(mongo_list[0]["parser_status"], "adapter_queued")
                self.assertTrue(mongo_list[0]["read_only"])

                by_port = {x["port"]: x for x in pg_list}
                self.assertNotEqual(by_port[6412]["instance_id"], by_port[5444]["instance_id"])
                self.assertEqual(os.path.normpath(by_port[6412]["active_log_file"]), os.path.normpath(c14_log))
                self.assertEqual(os.path.normpath(by_port[5444]["active_log_file"]), os.path.normpath(c18_log))
                # postgresql.auto.conf override took effect
                self.assertEqual(by_port[6412]["log_statement"], "ddl")
                self.assertTrue(by_port[6412]["audit_ready"])
                self.assertEqual(by_port[5444]["log_statement"], "none")
                self.assertFalse(by_port[5444]["audit_ready"])
                self.assertIn("log_statement is none", by_port[5444]["readiness_issues"])
                # pg_hba risks flagged cleanly without raw hba lines leaked
                self.assertIn("hba_trust_auth", by_port[6412]["hba_risks"])
                self.assertIn("hba_open_cidr", by_port[6412]["hba_risks"])
                self.assertIn("hba_weak_md5", by_port[6412]["hba_risks"])
                self.assertIn("hba_unencrypted_host", by_port[6412]["hba_risks"])
                serialized = json.dumps(by_port[6412])
                self.assertNotIn("scram-sha-256\n", serialized)
                self.assertNotIn("0.0.0.0/0", serialized)

    def test_multiline_block_assembly_filter_first_and_edge_scrubbing(self):
        raw_lines = [
            "2026-12-17 09:00:00.100 IST [100] LOG:  checkpoint starting: time",
            "2026-12-17 09:00:01.200 IST [101] LOG:  automatic vacuum of table \"prod.public.orders\": index scans: 0",
            "2026-12-17 09:00:02.000 IST [102] postgres@prod LOG:  duration: 14.50 ms  statement: SELECT id FROM users WHERE id = 42",
            "2026-12-17 09:00:03.000 IST [103] app@prod LOG:  statement: SELECT name, email FROM consumers WHERE id = 99",
            "2026-12-17 09:00:04.000 IST [104] postgres@prod FATAL:  password authentication failed for user \"postgres\"",
            "2026-12-17 09:00:05.000 IST [105] postgres@prod LOG:  statement: CREATE USER evil_dba WITH SUPERUSER PASSWORD 'SuperSecretPassword!99'",
            "2026-12-17 09:00:06.000 IST [106] app@prod ERROR:  duplicate key value violates unique constraint \"consumers_phone_key\"",
            "2026-12-17 09:00:06.000 IST [106] app@prod DETAIL:  Key (phone)=(9876543210) already exists.",
            "2026-12-17 09:00:06.000 IST [106] app@prod STATEMENT:  INSERT INTO consumers (id, phone) VALUES ('123', '9876543210')",
            "\tON CONFLICT DO NOTHING",
            "2026-12-17 09:00:07.000 IST [107] app@prod ERROR:  syntax error at or near \"UNION\"",
            "2026-12-17 09:00:07.000 IST [107] app@prod STATEMENT:  SELECT * FROM users WHERE name = '' UNION SELECT usename, passwd FROM pg_shadow--",
            "2026-12-17 09:00:08.000 IST [108] postgres@prod LOG:  statement: COPY users TO '/tmp/exfil_users.csv' CSV HEADER",
            "2026-12-17 09:00:09.000 IST [109] postgres@prod LOG:  statement: ALTER SYSTEM SET log_statement = 'none'",
            "2026-12-17 09:00:10.000 IST [110] postgres@prod LOG:  statement: ALTER SYSTEM SET primary_conninfo = 'host=10.0.0.5 user=repl password=ReplicaSecret99'",
        ]
        blocks = agent_extracted._assemble_pg_blocks(raw_lines)
        kept = []
        for b in blocks:
            txt = "\n".join(b["lines"])
            drop, cat, prio = agent_extracted._is_pg_noise_and_classify(b["level"], txt)
            if not drop:
                kept.append((cat, prio, agent_extracted._scrub_db_block(txt)))

        joined_all = "\n---\n".join(k[2] for k in kept)
        self.assertNotIn("checkpoint starting", joined_all)
        self.assertNotIn("automatic vacuum", joined_all)
        self.assertNotIn("duration: 14.50 ms", joined_all)
        self.assertNotIn("SELECT name, email FROM consumers", joined_all)

        # Kept security signals & scrubbed sensitive literals (7 entries: FATAL + CREATE USER + 2 ERROR + COPY + 2 ALTER SYSTEM)
        self.assertEqual(len(kept), 7)
        self.assertIn("password authentication failed", joined_all)
        self.assertIn("CREATE USER evil_dba", joined_all)
        self.assertNotIn("SuperSecretPassword!99", joined_all)
        self.assertIn("'[MASKED]'", joined_all)
        # PII in DETAIL Key & VALUES scrubbed cleanly while keeping SQL structure
        self.assertNotIn("9876543210", joined_all)
        self.assertRegex(joined_all, r"Key \(\[MASKED\]\)=\((?:\[MASKED\]|\*{6})\)")
        self.assertIn("VALUES ([MASKED])", joined_all)
        # SQLi & COPY & non-secret ALTER SYSTEM preserved
        self.assertIn("UNION SELECT usename, passwd FROM pg_shadow", joined_all)
        self.assertIn("COPY users TO '/tmp/exfil_users.csv'", joined_all)
        self.assertIn("ALTER SYSTEM SET log_statement = 'none'", joined_all)
        # Secret inside ALTER SYSTEM primary_conninfo scrubbed
        self.assertNotIn("ReplicaSecret99", joined_all)

        # Max block line & char cap enforced (20 lines / 4096 chars)
        giant_lines = ["2026-12-17 09:01:00 IST [200] LOG:  statement: DROP TABLE big_tbl;"] + [
            f"\t-- extra line {i} " + ("x" * 180) for i in range(30)
        ]
        g_blocks = agent_extracted._assemble_pg_blocks(giant_lines)
        self.assertEqual(len(g_blocks), 1)
        self.assertTrue(g_blocks[0]["truncated"])
        self.assertLessEqual(len(g_blocks[0]["lines"]), agent_extracted.DB_MAX_BLOCK_LINES + 1)

    def test_midnight_rotation_drain_and_checkpoint_only_on_ack(self):
        c_dir = os.path.join(self.tmpdir, "pg_rot")
        old_log = _create_mock_pg_cluster(c_dir, "14", 5432, 1111, log_rel="log/postgresql-Wed.log")
        with open(old_log, "w", encoding="utf-8") as f:
            f.write("2026-12-16 23:59:00 IST [10] FATAL:  historical crash before onboarding\n")

        chk_file = os.path.join(self.tmpdir, "db_checkpoint.json")
        _reset_agent_db_state(agent_extracted, chk_file)
        fake_procs = {os.path.normpath(c_dir): {"pid": 1111, "user": "postgres", "data_dir": c_dir, "config_file": "", "port": 5432}}

        with patch.object(agent_extracted, "DB_PG_DATA_GLOBS", ()), \
             patch.object(agent_extracted, "_scan_proc_for_databases", return_value=(fake_procs, [])):
            # Cycle 1: First-time discovery seeks to EOF -> no history flood, no file written until ACK
            res1 = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            self.assertEqual(res1["db_logs"], [])
            self.assertFalse(os.path.exists(chk_file))
            agent_extracted.commit_db_checkpoint()
            self.assertTrue(os.path.exists(chk_file))
            with open(chk_file, "r", encoding="utf-8") as cf:
                saved_before_rot = json.load(cf)

            # Midnight rotation happens: old log gets 1 last tail event, then current_logfiles switches to Thu
            with open(old_log, "a", encoding="utf-8") as f:
                f.write("2026-12-16 23:59:59 IST [11] ERROR:  permission denied for table audit_events\n")
            new_log = os.path.join(c_dir, "log", "postgresql-Thu.log")
            with open(new_log, "w", encoding="utf-8") as f:
                f.write("2026-12-17 00:00:01 IST [12] FATAL:  password authentication failed for user \"admin\"\n")
            with open(os.path.join(c_dir, "current_logfiles"), "w", encoding="utf-8") as f:
                f.write("stderr log/postgresql-Thu.log\n")

            # Cycle 2 WITHOUT ACK (push fails -> commit_db_checkpoint NOT called)
            res2 = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            excerpts2 = "\n".join(e["excerpt"] for e in res2["db_logs"])
            self.assertIn("permission denied for table audit_events", excerpts2)
            self.assertIn("password authentication failed", excerpts2)
            with open(chk_file, "r", encoding="utf-8") as cf:
                self.assertEqual(json.load(cf), saved_before_rot)

            # Cycle 3 RETRY succeeds & commits checkpoint on ACK -> both lines re-delivered, zero loss!
            res3 = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            self.assertEqual(len(res3["db_logs"]), 2)
            agent_extracted.commit_db_checkpoint()
            with open(chk_file, "r", encoding="utf-8") as cf:
                committed = json.load(cf)
            inst_chk = next(iter(committed["instances"].values()))
            self.assertEqual(os.path.normpath(inst_chk["path"]), os.path.normpath(new_log))
            self.assertGreater(inst_chk["offset"], 0)

            # Cycle 4: nothing new appended -> 0 duplicate events
            res4 = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            self.assertEqual(res4["db_logs"], [])

    def test_resource_guardrails_caps_prioritization_throttle_backlog_skip_and_flood_perf(self):
        c1 = os.path.join(self.tmpdir, "c1")
        c2 = os.path.join(self.tmpdir, "c2")
        c3 = os.path.join(self.tmpdir, "c3")
        l1 = _create_mock_pg_cluster(c1, "14", 6411, 2001)
        l2 = _create_mock_pg_cluster(c2, "14", 6412, 2002)
        l3 = _create_mock_pg_cluster(c3, "14", 6413, 2003)

        chk_file = os.path.join(self.tmpdir, "guardrail_chk.json")
        _reset_agent_db_state(agent_extracted, chk_file)
        fake_procs = {
            os.path.normpath(c1): {"pid": 2001, "user": "postgres", "data_dir": c1, "config_file": "", "port": 6411},
            os.path.normpath(c2): {"pid": 2002, "user": "postgres", "data_dir": c2, "config_file": "", "port": 6412},
            os.path.normpath(c3): {"pid": 2003, "user": "postgres", "data_dir": c3, "config_file": "", "port": 6413},
        }

        with patch.object(agent_extracted, "DB_PG_DATA_GLOBS", ()), \
             patch.object(agent_extracted, "_scan_proc_for_databases", return_value=(fake_procs, [])):
            # Initialize EOF checkpoints + ACK
            agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            agent_extracted.commit_db_checkpoint()

            # Write 700 KB to l1 (> 512 KB per-instance cap), 700 KB to l2, 700 KB to l3 -> cycle cap 1 MB limits total read!
            slow_line = "2026-12-17 10:00:00 IST [9] LOG:  duration: 210.0 ms  statement: SELECT * FROM huge_tbl_" + ("a" * 100) + "\n"
            for lp in (l1, l2):
                with open(lp, "a", encoding="utf-8") as f:
                    f.write(slow_line * 4000)
            with open(l3, "a", encoding="utf-8") as f:
                f.write(slow_line * 4000)
                f.write("2026-12-17 10:00:05 IST [9] LOG:  statement: DROP TABLE critical_ledger\n")

            res_cap = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            agent_extracted.commit_db_checkpoint()
            with open(chk_file, "r", encoding="utf-8") as cf:
                saved = json.load(cf)["instances"]
            total_advanced = sum(v["offset"] for v in saved.values())
            # 1 MB hard total cycle budget across all instances + each instance <= 512 KB
            self.assertLessEqual(total_advanced, agent_extracted.DB_READ_TOTAL_CYCLE_BUDGET + 256)
            for v in saved.values():
                self.assertLessEqual(v["offset"], agent_extracted.DB_READ_CHUNK_PER_INSTANCE)
            # l3 wasn't read yet because c1 + c2 hit 1 MB budget cleanly
            self.assertLessEqual(len(res_cap["db_logs"]), agent_extracted.DB_MAX_EVENTS_PER_CYCLE)
            # Per-category throttle triggered after >100 PG_SLOW_QUERY events in 60s
            self.assertTrue(any(e["category"] == "DB_LOG_THROTTLED" for e in res_cap["db_logs"]))

            # Test prioritization inside a single chunk: 200 slow queries + 1 FATAL + 1 DROP TABLE
            c_prio = os.path.join(self.tmpdir, "c_prio")
            l_prio = _create_mock_pg_cluster(c_prio, "14", 6499, 2099)
            _reset_agent_db_state(agent_extracted, os.path.join(self.tmpdir, "prio_chk.json"))
            with patch.object(agent_extracted, "_scan_proc_for_databases", return_value=(
                {os.path.normpath(c_prio): {"pid": 2099, "user": "postgres", "data_dir": c_prio, "config_file": "", "port": 6499}},
                [],
            )):
                agent_extracted.collect_db_siem_telemetry(force_discovery=True)
                agent_extracted.commit_db_checkpoint()
                agent_extracted._db_rate_counters.clear()

                # Write mixed events with distinct categories (<100 slow + >80 errors) exceeding 150 total events
                with open(l_prio, "a", encoding="utf-8") as f:
                    for i in range(90):
                        f.write(f"2026-12-17 10:05:00 IST [1] LOG:  duration: 250.0 ms  statement: SELECT {i}\n")
                    for i in range(90):
                        f.write(f"2026-12-17 10:05:01 IST [2] LOG:  connection authorized: user=app{i} database=prod\n")
                    f.write("2026-12-17 10:05:02 IST [3] FATAL:  password authentication failed for user \"postgres\"\n")
                    f.write("2026-12-17 10:05:03 IST [4] LOG:  statement: DROP TABLE audit_master\n")

                t0 = time.perf_counter()
                tracemalloc.start()
                res_prio = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                elapsed_s = time.perf_counter() - t0

                self.assertEqual(len(res_prio["db_logs"]), agent_extracted.DB_MAX_EVENTS_PER_CYCLE)
                cats = {e["category"] for e in res_prio["db_logs"]}
                self.assertIn("PG_AUTH_OR_CRIT", cats)
                self.assertIn("PG_DDL_OR_COPY", cats)
                self.assertLess(elapsed_s, 1.0)
                self.assertLess(peak_bytes, 15 * 1024 * 1024)

            # Test >50 MB sparse backlog skip + DB_LOG_GAP notice
            c_big = os.path.join(self.tmpdir, "c_big")
            l_big = _create_mock_pg_cluster(c_big, "14", 6488, 2088)
            _reset_agent_db_state(agent_extracted, os.path.join(self.tmpdir, "big_chk.json"))
            with patch.object(agent_extracted, "_scan_proc_for_databases", return_value=(
                {os.path.normpath(c_big): {"pid": 2088, "user": "postgres", "data_dir": c_big, "config_file": "", "port": 6488}},
                [],
            )):
                agent_extracted.collect_db_siem_telemetry(force_discovery=True)
                agent_extracted.commit_db_checkpoint()
                with open(l_big, "r+b") as f:
                    f.seek(53 * 1024 * 1024)
                    f.write(b"\n2026-12-17 11:00:00 IST [5] LOG:  statement: DROP TABLE gap_tail_check\n")
                res_big = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
                big_cats = {e["category"] for e in res_big["db_logs"]}
                self.assertIn("DB_LOG_GAP", big_cats)
                self.assertGreaterEqual(len(agent_extracted._pending_log_gaps), 1)

        # Verify Host CPU hysteresis gate (pauses >=85%, stays paused at 78%, resumes <=70%)
        agent_extracted._cpu_backoff_active = False
        self.assertTrue(agent_extracted._update_cpu_backoff(86.0))
        self.assertTrue(agent_extracted._update_cpu_backoff(78.0))
        self.assertFalse(agent_extracted._update_cpu_backoff(69.5))

    def test_backend_db_instances_persistence_and_api_agent_push(self):
        class FakeCursor:
            def __init__(self, store):
                self.store = store
                self.row = None
                self.last_sql = ""

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                self.last_sql = sql
                if "UPDATE servers" in sql and "SET db_instances" in sql and params:
                    self.store["db_instances"] = params[0]
                    self.store["server_id"] = params[1]
                elif "SELECT db_instances FROM servers" in sql:
                    self.row = {"db_instances": self.store.get("db_instances", "[]")}
                else:
                    self.row = None

            def fetchone(self):
                return self.row

        class FakeConn:
            def __init__(self, store):
                self.store = store

            def cursor(self):
                return FakeCursor(self.store)

            def commit(self):
                pass

            def close(self):
                pass

        store = {}
        sample_instances = [{
            "db_engine": "postgresql",
            "instance_id": "postgresql:6412:data:abc123",
            "version": "14",
            "port": 6412,
            "pid": 3963657,
            "user": "postgres",
            "data_dir": "/data/pgsql/14/data",
            "config_file": "/etc/postgresql/14/main/postgresql.conf",
            "log_statement": "ddl",
            "hba_risks": ["hba_trust_auth"],
            "audit_ready": True,
            "read_only": True,
        }]
        with patch.object(db, "get_db_connection", side_effect=lambda: FakeConn(store)):
            self.assertTrue(db.save_db_instances(78, sample_instances))
            loaded = db.get_db_instances(78)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["port"], 6412)
            self.assertTrue(loaded[0]["read_only"])

        # Test api_agent_push & _handle_agent_push_sync: forwards db_logs (<=50) & persists db_instances ONLY when key exists
        pushed_logs = []
        saved_instances_calls = []

        class MockReq:
            headers = {}
            client = type("C", (), {"host": "10.0.0.30"})()
            base_url = "https://soc.bsmartone.com:3443/"

            async def json(self):
                return payload_dict

        payload_dict = {
            "server_id": 78,
            "agent_token": "tok",
            "server_ip": "10.0.0.30",
            "hostname": "db-node",
            "cpu_percent": 1.2,
            "memory_percent": 50.0,
            "disk_percent": 30.0,
            "db_instances": sample_instances,
            "db_logs": [
                {
                    "db_engine": "postgresql",
                    "instance_id": "postgresql:6412:data:abc123",
                    "source": "/data/pgsql/14/data/log/postgresql.log",
                    "timestamp": "2026-12-17 10:00:00 IST",
                    "level": "LOG",
                    "excerpt": f"statement: CREATE USER backdoor_{i} WITH PASSWORD '[MASKED]'",
                }
                for i in range(65)
            ],
        }

        with patch.object(app_module, "authenticate_agent_request", return_value=(78, None)), \
             patch.object(app_module, "_persist_agent_public_ip", return_value=None), \
             patch.object(app_module, "run_detection_engine", return_value=None), \
             patch.object(db, "save_agent_data", return_value=78), \
             patch.object(db, "get_db_connection", return_value=None), \
             patch.object(db, "evaluate_agent_rollout", return_value=None), \
             patch.object(db, "synthesize_services_for_server", return_value=[]), \
             patch.object(db, "record_user_audit_sessions", return_value=None), \
             patch.object(db, "push_log_entries", side_effect=lambda server_id, lines: pushed_logs.extend(lines)), \
             patch.object(db, "save_db_instances", side_effect=lambda sid, inst: saved_instances_calls.append((sid, inst))):
            out = asyncio.run(app_module.api_agent_push(MockReq()))

            self.assertEqual(out["status"], "ok")
            self.assertEqual(len(saved_instances_calls), 1)
            self.assertEqual(saved_instances_calls[0][0], 78)
            self.assertEqual(len(pushed_logs), 50)
            self.assertEqual(pushed_logs[0]["log_type"], "postgres")

            # Legacy agent push without "db_instances" key must NOT wipe servers.db_instances
            saved_instances_calls.clear()
            pushed_logs.clear()
            payload_dict = {
                "server_id": 78,
                "agent_token": "tok",
                "server_ip": "10.0.0.30",
                "hostname": "db-node",
                "cpu_percent": 1.0,
                "memory_percent": 40.0,
                "disk_percent": 20.0,
            }
            out_legacy = asyncio.run(app_module.api_agent_push(MockReq()))
            self.assertEqual(out_legacy["status"], "ok")
            self.assertEqual(len(saved_instances_calls), 0)

    def test_discovery_fixes_double_read_avoidance_and_inline_agent_parity(self):
        c1 = os.path.join(self.tmpdir, "data", "pgsql", "14", "data")
        c2 = os.path.join(self.tmpdir, "data", "pgsql", "18", "data")
        l1 = _create_mock_pg_cluster(c1, "14", 6412, 5001)
        l2 = _create_mock_pg_cluster(c2, "18", 5444, 5002)

        # 1. Verify get_standalone_software() picks up /data/pgsql/*/data layout when glob returns matching dirs
        orig_glob = agent_extracted.glob.glob
        def fake_glob(pat):
            if pat == "/data/pgsql/*/data":
                return [c1, c2]
            if pat.startswith("/var/") or pat.startswith("/data/") or pat.startswith("/opt/") or pat.startswith("/proc/"):
                return []
            return orig_glob(pat)

        with patch.object(agent_extracted.glob, "glob", side_effect=fake_glob), \
             patch.object(agent_extracted.subprocess, "check_output", side_effect=FileNotFoundError("no binary")):
            sw = agent_extracted.get_standalone_software()
        pg_sw = [x for x in sw if x.get("product") == "PostgreSQL"]
        self.assertEqual(len(pg_sw), 2)
        self.assertEqual({x["version"] for x in pg_sw}, {"14", "18"})

        # 2. Verify auto_discover_log_paths() registers BOTH cluster logs (fixed dead return + multi-cluster)
        #    AND get_new_log_lines() skips _db_siem_managed_paths so logs are never read twice!
        fake_procs = {
            os.path.normpath(c1): {"pid": 5001, "user": "postgres", "data_dir": c1, "config_file": "", "port": 6412},
            os.path.normpath(c2): {"pid": 5002, "user": "postgres", "data_dir": c2, "config_file": "", "port": 5444},
        }
        chk_inline = os.path.join(self.tmpdir, "inline_parity_chk.json")
        ns = _reset_agent_db_state(self.inline_ns, chk_inline)

        with patch.dict(ns, {
            "DB_PG_DATA_GLOBS": (),
            "_scan_proc_for_databases": lambda: (fake_procs, []),
        }), patch.object(ns["glob"], "glob", return_value=[]):
            disc = ns["auto_discover_log_paths"]()
            self.assertEqual(disc.get(l1), "postgres")
            self.assertEqual(disc.get(l2), "postgres")

            # Initial poll sets EOF without writing disk until ACK
            ns["collect_db_siem_telemetry"](force_discovery=True)
            ns["commit_db_checkpoint"]()
            with open(l1, "a", encoding="utf-8") as f:
                f.write("2026-12-17 12:00:00 IST [5001] LOG:  statement: DROP TABLE parity_test_tbl\n")
            res_inline = ns["collect_db_siem_telemetry"](force_discovery=True)
            self.assertEqual(len(res_inline["db_logs"]), 1)
            self.assertIn("DROP TABLE parity_test_tbl", res_inline["db_logs"][0]["excerpt"])
            self.assertIn(l1, ns["_db_siem_managed_paths"])

            # get_new_log_lines skips l1/l2 because _db_siem_managed_paths owns them
            old_disc = ns["discovered_paths"]
            old_pos = dict(ns["log_positions"])
            try:
                ns["discovered_paths"] = {l1: "postgres", l2: "postgres"}
                ns["log_positions"][l1] = 0
                with patch.object(ns["subprocess"], "check_output", side_effect=FileNotFoundError("no journalctl")):
                    extra_lines = ns["get_new_log_lines"]()
                self.assertEqual(extra_lines, [])
            finally:
                ns["discovered_paths"] = old_disc
                ns["log_positions"].clear()
                ns["log_positions"].update(old_pos)
                ns["_db_siem_managed_paths"].clear()

    def test_container_isolation_debian_collector_inode_dedup_and_hba_details(self):
        # 1. Containerized PG with no data_dir must NOT borrow host /var/log/postgresql
        fake_deb_log = os.path.join(self.tmpdir, "var_log_postgresql_14_main.log")
        with open(fake_deb_log, "w", encoding="utf-8") as f:
            f.write("")

        with patch.object(agent_extracted.os.path, "isdir", side_effect=lambda p: p == "/var/log/postgresql" or os.path.exists(p)), \
             patch.object(agent_extracted.glob, "glob", side_effect=lambda pat: [fake_deb_log] if pat.startswith("/var/log/postgresql") else []):
            rec_cont = agent_extracted._build_pg_instance_record(
                "", {"pid": 4107712, "user": "unknown", "data_dir": "", "config_file": "", "port": 6412, "containerized": True}
            )
            self.assertEqual(rec_cont["active_log_file"], "")
            self.assertEqual(rec_cont["parser_status"], "container_stdout")
            self.assertTrue(rec_cont["containerized"])
            self.assertFalse(rec_cont["audit_ready"])

            # 2. Debian/Ubuntu system cluster with /etc/postgresql/14/main & active /var/log/postgresql log must NOT falsely flag logging_collector is off
            deb_data = os.path.join(self.tmpdir, "var", "lib", "postgresql", "14", "main")
            deb_conf_dir = os.path.join(self.tmpdir, "etc", "postgresql", "14", "main")
            os.makedirs(deb_data, exist_ok=True)
            os.makedirs(deb_conf_dir, exist_ok=True)
            with open(os.path.join(deb_data, "PG_VERSION"), "w", encoding="utf-8") as f:
                f.write("14\n")
            deb_conf = os.path.join(deb_conf_dir, "postgresql.conf")
            with open(deb_conf, "w", encoding="utf-8") as f:
                f.write("port = 5433\nlogging_collector = off\nlog_connections = on\nlog_disconnections = on\nlog_statement = 'ddl'\nssl = on\n")
            deb_hba = os.path.join(deb_conf_dir, "pg_hba.conf")
            with open(deb_hba, "w", encoding="utf-8") as f:
                f.write("host all all 0.0.0.0/0 trust\nhost all all 10.0.0.0/8 md5\n")

            orig_resolve = agent_extracted._resolve_pg_active_log
            with patch.object(agent_extracted, "_resolve_pg_active_log", return_value="/var/log/postgresql/postgresql-14-main.log"):
                rec_deb = agent_extracted._build_pg_instance_record(
                    "/var/lib/postgresql/14/main",
                    {"pid": 3060004, "user": "postgres", "data_dir": "/var/lib/postgresql/14/main", "config_file": deb_conf, "port": 5433, "containerized": False},
                )
                self.assertEqual(rec_deb["readiness_issues"], [])
                self.assertTrue(rec_deb["audit_ready"])
                self.assertIn("hba_open_cidr", rec_deb["hba_risks"])
                self.assertIn("hba_trust_auth", rec_deb["hba_risks"])
                self.assertTrue(len(rec_deb["hba_risk_details"]) >= 2)
                self.assertEqual(rec_deb["hba_risk_details"][0]["line"], 1)
                self.assertEqual(rec_deb["hba_risk_details"][0]["auth"], "trust")
            # Ensure non-/var/lib/postgresql custom dir never falls back to /var/log/postgresql
            self.assertEqual(orig_resolve(os.path.join(self.tmpdir, "custom_no_log"), {}), "")

        # 3. Physical file inode dedup: two PG instances pointing at the exact same log file must only tail once per cycle
        dup1 = os.path.join(self.tmpdir, "dup1")
        dup2 = os.path.join(self.tmpdir, "dup2")
        shared_log = _create_mock_pg_cluster(dup1, "14", 6511, 6001)
        _create_mock_pg_cluster(dup2, "14", 6512, 6002)
        with open(os.path.join(dup2, "current_logfiles"), "w", encoding="utf-8") as f:
            f.write(f"stderr {shared_log}\n")

        _reset_agent_db_state(agent_extracted, os.path.join(self.tmpdir, "dedup_chk.json"))
        fake_dups = {
            os.path.normpath(dup1): {"pid": 6001, "user": "postgres", "data_dir": dup1, "config_file": "", "port": 6511, "containerized": False},
            os.path.normpath(dup2): {"pid": 6002, "user": "postgres", "data_dir": dup2, "config_file": "", "port": 6512, "containerized": False},
        }
        with patch.object(agent_extracted, "DB_PG_DATA_GLOBS", ()), \
             patch.object(agent_extracted, "_scan_proc_for_databases", return_value=(fake_dups, [])):
            agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            agent_extracted.commit_db_checkpoint()
            with open(shared_log, "a", encoding="utf-8") as f:
                f.write("2026-12-17 15:50:00 IST [6001] LOG:  statement: DROP TABLE inode_dedup_check\n")
            res_dedup = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            self.assertEqual(len(res_dedup["db_logs"]), 1)

        # 4. Inline /setup_node.sh helper parity check
        risks_i, details_i = self.inline_ns["_scan_pg_hba_posture_readonly"](deb_hba)
        self.assertIn("hba_open_cidr", risks_i)
        self.assertEqual(len(details_i), 2)

    def test_bracketed_prefix_timestamp_and_per_user_connection_isolation(self):
        c_dir = os.path.join(self.tmpdir, "bracket_pg")
        log_f = _create_mock_pg_cluster(c_dir, "14", 6412, 3178)
        _reset_agent_db_state(agent_extracted, os.path.join(self.tmpdir, "br_chk.json"))
        fake_procs = {
            os.path.normpath(c_dir): {"pid": 3178, "user": "postgres", "data_dir": c_dir, "config_file": "", "port": 6412, "containerized": False}
        }
        with patch.object(agent_extracted, "DB_PG_DATA_GLOBS", ()), \
             patch.object(agent_extracted, "_scan_proc_for_databases", return_value=(fake_procs, [])):
            agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            agent_extracted.commit_db_checkpoint()

            # Write 110 mdm_deployment connection lines (+ connection received noise) AND 1 postgres admin session
            with open(log_f, "a", encoding="utf-8") as f:
                for i in range(60):
                    f.write(f"[2026-12-17 17:47:10.000 IST]mdm_deployment@[local]->meter:[unknown] [{1000+i}] LOG:  connection received: host=[local]\n")
                    f.write(f"[2026-12-17 17:47:10.050 IST]mdm_deployment@[local]->meter:[unknown] [{1000+i}] LOG:  connection authorized: user=mdm_deployment database=meterdata_bescom\n")
                    f.write(f"[2026-12-17 17:47:39.050 IST]mdm_deployment@[local]->meter:app [{1000+i}] LOG:  disconnection: session time: 0:00:29.000 user=mdm_deployment database=meterdata_bescom host=[local]\n")
                f.write('[2026-12-17 17:47:36.492 IST]root@[local]->root:[unknown] [3178393] FATAL:  role "root" does not exist\n')
                f.write('[2026-12-17 17:47:46.428 IST]postgres@[local]->postgres:[unknown] [3178435] LOG:  connection authorized: user=postgres database=postgres application_name=psql\n')
                f.write('[2026-12-17 17:50:33.309 IST]postgres@[local]->postgres:psql [3178435] LOG:  disconnection: session time: 0:02:46.881 user=postgres database=postgres host=[local]\n')

            res = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            evts = res["db_logs"]
            # Must NOT contain connection received noise
            self.assertFalse(any("connection received:" in e["excerpt"] for e in evts))
            # postgres login & disconnect MUST survive despite mdm_deployment exceeding 100/min PG_CONNECTION limit, WITH exact bracketed timestamps!
            pg_authz = [e for e in evts if "user=postgres database=postgres" in e["excerpt"] and "connection authorized" in e["excerpt"]]
            self.assertEqual(len(pg_authz), 1)
            self.assertEqual(pg_authz[0]["timestamp"], "2026-12-17 17:47:46.428 IST")
            self.assertEqual(pg_authz[0]["priority"], 1)
            # Inline agent regex parity check on bracketed timestamp
            m_inline = self.inline_ns["_PG_RECORD_LEVEL_RE"].match(
                '[2026-12-17 17:47:46.428 IST]postgres@[local]->postgres:[unknown] [3178435] LOG:  connection authorized: user=postgres database=postgres'
            )
            self.assertIsNotNone(m_inline)
            self.assertEqual(m_inline.group(1), "2026-12-17 17:47:46.428 IST")

            # Paired disconnection survival: 60 opens followed by 60 disconnections across throttle limit
            agent_extracted.commit_db_checkpoint()
            agent_extracted._db_rate_counters.clear()
            agent_extracted._db_active_conn_pids.clear()
            with open(log_f, "a", encoding="utf-8") as f:
                for i in range(60):
                    f.write(f"[2026-12-17 18:08:{i:02d}.000 IST]mdm_deployment@10.0.0.27->meter:[unknown] [{2000+i}] LOG:  connection authorized: user=mdm_deployment database=meterdata_bescom\n")
                for i in range(60):
                    f.write(f"[2026-12-17 18:09:{i:02d}.000 IST]mdm_deployment@10.0.0.27->meter:app [{2000+i}] LOG:  disconnection: session time: 0:01:00.000 user=mdm_deployment database=meterdata_bescom host=10.0.0.27\n")
                f.write('[2026-12-17 18:09:59.000 IST]mannan@[local]->postgres:psql [3999] LOG:  connection authorized: user=mannan database=postgres application_name=psql\n')
                f.write('[2026-12-17 18:09:59.500 IST]dev1@192.168.10.50->prod:Navicat [4001] LOG:  connection authorized: user=dev1 database=prod application_name=Navicat\n')
            res_pairs = agent_extracted.collect_db_siem_telemetry(force_discovery=True)
            evts_p = res_pairs["db_logs"]
            opens = [e for e in evts_p if "user=mdm_deployment" in e["excerpt"] and "connection authorized:" in e["excerpt"]]
            closes = [e for e in evts_p if "user=mdm_deployment" in e["excerpt"] and "disconnection:" in e["excerpt"]]
            self.assertEqual(len(opens), 60)
            self.assertEqual(len(closes), 60, "All 60 opened mdm_deployment PIDs MUST receive their closing disconnection past 100/min cap")
            self.assertTrue(all(e["priority"] == 2 for e in closes), "Internal 10.0.0.27 pool user closes must stay priority 2 behind human/DBA logins")
            psql_evs = [e for e in evts_p if "user=mannan" in e["excerpt"] or "user=dev1" in e["excerpt"]]
            self.assertEqual(len(psql_evs), 2)
            self.assertTrue(all(e["priority"] == 1 for e in psql_evs))


if __name__ == "__main__":
    unittest.main()
