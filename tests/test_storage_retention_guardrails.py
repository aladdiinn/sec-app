import os
import sys
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-32-chars-long-security-validation")
os.environ.setdefault("DB_PASSWORD", "test-db-password")
os.environ.setdefault("POSTGRES_PASSWORD", "test-db-password")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


class _SQLiteDictWrap:
    """Minimal SQLite connection wrapper matching database.DictRowWrapper cursor interface."""

    def __init__(self, path: str):
        import database as db

        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._wrap_cls = db.DictRowWrapper

    def cursor(self):
        return self._wrap_cls(self._conn)

    def commit(self):
        return self._conn.commit()

    def rollback(self):
        return self._conn.rollback()

    def close(self):
        return self._conn.close()


class TestStorageRetentionGuardrails(unittest.TestCase):
    def test_advisory_lock_supports_real_dict_cursor_and_recovery(self):
        """Advisory locks must unpack RealDictCursor dict rows without KeyError: 0 and recover dropped sessions."""
        import psycopg2.extras
        import app
        import database as db

        dict_row = psycopg2.extras.RealDictRow([("pg_try_advisory_lock", True)])
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = dict_row
        mock_conn = MagicMock()
        mock_conn.cursor.return_value = mock_cur
        mock_conn._closed = False
        mock_conn._conn = MagicMock(closed=0)

        with patch.object(db, "get_db_connection", return_value=mock_conn):
            held = app._acquire_worker_advisory_lock(1005, "STORAGE-RETENTION")
        self.assertIs(held, mock_conn)

        # False dict row must reject cleanly and close the connection
        mock_cur_false = MagicMock()
        mock_cur_false.fetchone.return_value = {"pg_try_advisory_lock": False}
        mock_conn_false = MagicMock()
        mock_conn_false.cursor.return_value = mock_cur_false
        with patch.object(db, "get_db_connection", return_value=mock_conn_false):
            rejected = app._acquire_worker_advisory_lock(1001, "S3-ARCHIVER")
        self.assertIsNone(rejected)
        mock_conn_false.close.assert_called_once()

        # Simulate DB restart killing held connection -> _ensure_worker_advisory_lock must re-acquire
        broken_conn = MagicMock()
        broken_conn._closed = False
        broken_conn._conn = MagicMock(closed=1)
        with patch.object(app, "_acquire_worker_advisory_lock", return_value=mock_conn) as mock_reacq:
            recovered = app._ensure_worker_advisory_lock(broken_conn, 1005, "STORAGE-RETENTION")
        self.assertIs(recovered, mock_conn)
        mock_reacq.assert_called_once_with(1005, "STORAGE-RETENTION")

    def test_partition_purge_drops_expired_creates_future_and_never_truncates_queue(self):
        """purge_expired_app_events_partitions must drop >retention partitions, pre-create future ones, and NOT wipe logs_eviction_queue."""
        import app_siem_db

        now_utc = datetime.now(timezone.utc).date()
        old_part = f"app_events_y{(now_utc - timedelta(days=12)).strftime('%Y_m%m_d%d')}"
        fresh_part = f"app_events_y{now_utc.strftime('%Y_m%m_d%d')}"

        executed_sql = []

        class FakePgCursor:
            def __init__(self):
                self._next = None
                self.rowcount = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                s = str(sql)
                executed_sql.append(s)
                if "FROM pg_inherits" in s:
                    self._next = [
                        {"part_name": old_part},
                        {"part_name": fresh_part},
                        {"part_name": "app_events_default"},
                    ]
                elif "to_regclass('app_events')" in s:
                    self._next = {"tbl": "app_events"}
                elif "DELETE FROM app_events_default" in s:
                    self.rowcount = 0
                else:
                    self._next = None

            def fetchall(self):
                return self._next if isinstance(self._next, list) else []

            def fetchone(self):
                return self._next if isinstance(self._next, dict) else None

        fake_conn = MagicMock()
        fake_conn.cursor.return_value = FakePgCursor()

        dropped = app_siem_db.purge_expired_app_events_partitions(fake_conn, retention_days=7)
        self.assertEqual(dropped, [old_part])
        joined = "\n".join(executed_sql)
        self.assertIn(f"DROP TABLE IF EXISTS {old_part}", joined)
        self.assertNotIn(f"DROP TABLE IF EXISTS {fresh_part}", joined)
        self.assertNotIn("TRUNCATE TABLE logs_eviction_queue", joined)
        tomorrow_part = f"app_events_y{(now_utc + timedelta(days=1)).strftime('%Y_m%m_d%d')}"
        self.assertIn(f"CREATE TABLE IF NOT EXISTS {tomorrow_part}", joined)

    def test_eviction_queue_backlog_cap_and_emergency_truncate(self):
        """prune_eviction_queue_backlog trims aged rows and excess rows in SQLite and triggers TRUNCATE on PG emergency size."""
        import database as db

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "evq.db")
            c = sqlite3.connect(db_path)
            c.executescript(
                """
                CREATE TABLE logs_eviction_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    config_id INTEGER,
                    server_id INTEGER,
                    log_level TEXT,
                    source TEXT,
                    log_type TEXT,
                    message TEXT,
                    created_at TEXT
                );
                """
            )
            # 3 stale rows (older than 24h) + 5 recent rows (capped to keep 3)
            c.executemany(
                "INSERT INTO logs_eviction_queue (server_id, message, created_at) VALUES (?, ?, datetime('now', ?));",
                [
                    (1, "old-1", "-48 hours"),
                    (1, "old-2", "-36 hours"),
                    (1, "old-3", "-30 hours"),
                    (1, "new-1", "-1 hours"),
                    (1, "new-2", "-1 hours"),
                    (1, "new-3", "-1 hours"),
                    (1, "new-4", "-1 hours"),
                    (1, "new-5", "-1 hours"),
                ],
            )
            c.commit()
            c.close()

            with patch.object(db, "get_db_connection", side_effect=lambda: _SQLiteDictWrap(db_path)):
                res = db.prune_eviction_queue_backlog(max_age_hours=24, max_rows=3, batch_size=2, max_batches=10)

            self.assertEqual(res["deleted"], 5)
            c2 = sqlite3.connect(db_path)
            kept = [r[0] for r in c2.execute("SELECT message FROM logs_eviction_queue ORDER BY id ASC;").fetchall()]
            c2.close()
            self.assertEqual(kept, ["new-3", "new-4", "new-5"])

        # PostgreSQL emergency byte-size guard triggers safe TRUNCATE
        pg_sql = []

        class EmergencyPgCursor:
            def __init__(self):
                self._last = None

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                s = str(sql)
                pg_sql.append(s)
                if "pg_total_relation_size" in s:
                    self._last = {"sz": 300 * 1024 * 1024}
                elif "OFFSET" in s:
                    self._last = None

            def fetchone(self):
                return self._last

        pg_conn = MagicMock()
        pg_conn.cursor.return_value = EmergencyPgCursor()
        with patch.object(db, "get_db_connection", return_value=pg_conn):
            pg_res = db.prune_eviction_queue_backlog(emergency_mb=256.0)
        self.assertTrue(pg_res["truncated"])
        self.assertTrue(any("TRUNCATE TABLE logs_eviction_queue" in s for s in pg_sql))

    def test_s3_archiver_bounded_batching_and_ram_buffer_cap(self):
        """archive_logs_to_s3 must process bounded chunks OOM-safely, and enqueue_direct_log_to_s3 must cap RAM."""
        import s3_archiver

        with s3_archiver._s3_stream_lock:
            s3_archiver._s3_stream_buffer.clear()

        with patch.object(s3_archiver, "_MAX_DIRECT_STREAM_BUFFER", 1000), \
             patch.object(s3_archiver, "_start_flusher_thread"), \
             patch("threading.Thread"):
            for idx in range(1050):
                s3_archiver.enqueue_direct_log_to_s3(server_id=1, message=f"line-{idx}")
            with s3_archiver._s3_stream_lock:
                buf_len = len(s3_archiver._s3_stream_buffer)
                oldest_kept = s3_archiver._s3_stream_buffer[0]["message"]
                s3_archiver._s3_stream_buffer.clear()
        self.assertLessEqual(buf_len, 1000)
        self.assertNotEqual(oldest_kept, "line-0")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "arch.db")
            c = sqlite3.connect(db_path)
            c.executescript(
                """
                CREATE TABLE servers (id INTEGER PRIMARY KEY, ip TEXT, machine_id TEXT, name TEXT, hostname TEXT);
                CREATE TABLE logs_eviction_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id INTEGER,
                    log_type TEXT,
                    source TEXT,
                    message TEXT,
                    created_at TEXT
                );
                INSERT INTO servers VALUES (1, '10.0.0.5', 'srv-1', 'srv-1', 'srv-1');
                """
            )
            c.executemany(
                "INSERT INTO logs_eviction_queue (server_id, log_type, source, message, created_at) VALUES (?, ?, ?, ?, ?);",
                [(1, "tomcat", "/var/log/tomcat/catalina.out", f"msg-{i}", "2026-12-10 10:00:00") for i in range(5)],
            )
            c.commit()
            c.close()

            wrap = _SQLiteDictWrap(db_path)
            mock_s3 = MagicMock()
            with patch.object(s3_archiver, "get_s3_client", return_value=mock_s3), \
                 patch.object(s3_archiver, "ensure_bucket_exists"):
                archived = s3_archiver.archive_logs_to_s3(wrap, max_rows_per_batch=2, max_batches=2)
            wrap.close()

            self.assertEqual(archived, 4)
            self.assertEqual(mock_s3.put_object.call_count, 2)
            c2 = sqlite3.connect(db_path)
            remaining = c2.execute("SELECT COUNT(*) FROM logs_eviction_queue;").fetchone()[0]
            c2.close()
            self.assertEqual(remaining, 1)

    def test_prune_auxiliary_operational_tables_cleans_aged_rows(self):
        """prune_auxiliary_operational_tables must batch-prune network_traffic_history, NET_DEBUG, email_log, ai_log, and inventory runs."""
        import database as db

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "aux.db")
            c = sqlite3.connect(db_path)
            c.executescript(
                """
                CREATE TABLE network_traffic_history (id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at TEXT);
                CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, timestamp TEXT);
                CREATE TABLE email_log (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT);
                CREATE TABLE ai_log (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT);
                CREATE TABLE server_inventory_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT);

                INSERT INTO network_traffic_history (recorded_at) VALUES (datetime('now', '-20 days')), (datetime('now', '-2 days'));
                INSERT INTO audit_logs (action, timestamp) VALUES ('NET_DEBUG', datetime('now', '-1 hours')), ('LOGIN', datetime('now', '-120 days')), ('LOGIN', datetime('now', '-5 days'));
                INSERT INTO email_log (timestamp) VALUES (datetime('now', '-100 days')), (datetime('now', '-5 days'));
                INSERT INTO ai_log (created_at) VALUES (datetime('now', '-100 days')), (datetime('now', '-1 days'));
                INSERT INTO server_inventory_runs (created_at) VALUES (datetime('now', '-45 days')), (datetime('now', '-3 days'));
                """
            )
            c.commit()
            c.close()

            with patch.object(db, "get_db_connection", side_effect=lambda: _SQLiteDictWrap(db_path)):
                deleted = db.prune_auxiliary_operational_tables(batch_size=10, max_batches=5)

            self.assertEqual(deleted.get("network_traffic_history"), 1)
            self.assertEqual(deleted.get("audit_logs"), 2)
            self.assertEqual(deleted.get("email_log"), 1)
            self.assertEqual(deleted.get("ai_log"), 1)
            self.assertEqual(deleted.get("server_inventory_runs"), 1)

    def test_retention_cycle_pressure_guardrail_escalates_and_alerts(self):
        """When DB size or disk usage breaches critical thresholds, run_database_retention_cycle tightens windows, vacuums, and emits one dedup alert."""
        import app
        import app_siem_db
        import database as db

        mock_conn = MagicMock()
        high_metrics = {
            "db_size_bytes": 18 * 1024 ** 3,
            "db_size_gb": 18.0,
            "eviction_queue_mb": 420.0,
            "raw_audit_mb": 7200.0,
            "audit_ingestion_mb": 900.0,
            "app_events_mb": 5500.0,
            "disk_path": "/app/logs",
            "disk_total_gb": 69.0,
            "disk_used_gb": 66.5,
            "disk_free_gb": 2.5,
            "disk_used_pct": 96.4,
            "is_sqlite": False,
        }

        with patch.object(db, "get_db_connection", return_value=mock_conn), \
             patch.object(app_siem_db, "auto_prune_and_compact_app_events", return_value=150) as mock_compact, \
             patch.object(app_siem_db, "purge_expired_app_events_partitions", return_value=["app_events_y2026_m12_d01"]) as mock_purge, \
             patch.object(db, "prune_expired_audit_data", return_value=40000) as mock_raw_prune, \
             patch.object(db, "prune_expired_user_audit_data", return_value=0), \
             patch.object(db, "prune_eviction_queue_backlog", return_value={"deleted": 0, "truncated": True}) as mock_evq, \
             patch.object(db, "prune_auxiliary_operational_tables", return_value={}) as mock_aux, \
             patch.object(db, "run_table_vacuum_maintenance", return_value=["raw_audit_events"]) as mock_vac, \
             patch.object(db, "get_database_storage_metrics", return_value=high_metrics), \
             patch.object(app, "_get_local_soc_server_id", return_value=42), \
             patch.object(app, "_create_alert_dedup") as mock_alert:
            res = app.run_database_retention_cycle()

        self.assertTrue(res["pressure_triggered"])
        self.assertTrue(res["critical_pressure"])
        self.assertGreaterEqual(mock_purge.call_count, 2)
        self.assertEqual(mock_purge.call_args_list[-1].kwargs["retention_days"], 2)
        self.assertEqual(mock_raw_prune.call_args_list[-1].kwargs["retention_days"], 1)
        self.assertEqual(mock_evq.call_args_list[-1].kwargs["emergency_mb"], 64.0)
        self.assertEqual(mock_compact.call_args_list[-1].kwargs["pushed_retention_days"], 3)
        self.assertEqual(mock_aux.call_args_list[-1].kwargs["table_retention_overrides"], {"network_traffic_history": 7})
        self.assertTrue(mock_vac.called)
        mock_alert.assert_called_once()
        self.assertEqual(mock_alert.call_args[0][0], 42)
        self.assertEqual(mock_alert.call_args[0][1], "STORAGE_PRESSURE")

    def test_vacuum_maintenance_autocommit_and_allowlist(self):
        """run_table_vacuum_maintenance must enforce table allowlist, toggle autocommit cleanly, and run VACUUM."""
        import database as db

        class VacuumCursor:
            def __init__(self, raw_pg):
                self._raw_pg = raw_pg
                self._rows = []
                self.executed = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                s = str(sql)
                self.executed.append((s, self._raw_pg.autocommit))
                if "pg_stat_user_tables" in s:
                    self._rows = [{"relname": "audit_ingestion_log"}]

            def fetchall(self):
                return self._rows

        raw_pg = MagicMock()
        raw_pg.autocommit = False
        cur = VacuumCursor(raw_pg)
        mock_conn = MagicMock()
        mock_conn._conn = raw_pg
        mock_conn.cursor.return_value = cur

        with patch.object(db, "get_db_connection", return_value=mock_conn):
            vacuumed = db.run_table_vacuum_maintenance(
                tables=["raw_audit_events", "users; DROP TABLE users;"],
                dead_tuple_threshold=50000,
            )

        self.assertEqual(vacuumed, ["audit_ingestion_log", "raw_audit_events"])
        self.assertFalse(raw_pg.autocommit)
        vac_calls = [s for s, ac in cur.executed if s.startswith("VACUUM ") and ac is True]
        self.assertIn("VACUUM audit_ingestion_log;", vac_calls)
        self.assertIn("VACUUM raw_audit_events;", vac_calls)
        self.assertFalse(any("DROP TABLE" in s for s, _ in cur.executed))

    def test_storage_metrics_measures_disk_and_pg_tables(self):
        """get_database_storage_metrics returns accurate GB/MB telemetry from disk_usage and PostgreSQL catalog."""
        import database as db

        class MetricsCursor:
            def __init__(self):
                self._val = None

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                s = str(sql)
                if "pg_database_size" in s:
                    self._val = {"db_bytes": 4 * (1024 ** 3)}
                elif "logs_eviction_queue" in s:
                    self._val = {"sz": 64 * 1024 * 1024}
                elif "raw_audit_events" in s:
                    self._val = {"sz": 1024 * 1024 * 1024}
                elif "audit_ingestion_log" in s:
                    self._val = {"sz": 256 * 1024 * 1024}
                elif "pg_inherits" in s:
                    self._val = {"sum": 2 * (1024 ** 3)}

            def fetchone(self):
                return self._val

        mock_conn = MagicMock()
        mock_conn.cursor.return_value = MetricsCursor()
        with patch.object(db, "get_db_connection", return_value=mock_conn):
            metrics = db.get_database_storage_metrics(disk_probe_path=os.path.dirname(__file__))

        self.assertEqual(metrics["db_size_gb"], 4.0)
        self.assertEqual(metrics["eviction_queue_mb"], 64.0)
        self.assertEqual(metrics["raw_audit_mb"], 1024.0)
        self.assertEqual(metrics["audit_ingestion_mb"], 256.0)
        self.assertEqual(metrics["app_events_mb"], 2048.0)
        self.assertIsNotNone(metrics["disk_free_gb"])
        self.assertGreater(metrics["disk_total_gb"], 0)


if __name__ == "__main__":
    unittest.main()
