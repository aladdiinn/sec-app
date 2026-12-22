import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DB_PASSWORD", "test-db-password")

import agent_extracted
import app as app_module
from app_collector import app_collector


def _extract_setup_agent_module():
    """Compile the inline node_push_agent.py script served by /setup_node.sh into an isolated namespace."""
    class MockRequest:
        method = "GET"
        base_url = "https://soc.bsmartone.com:3443/"
        query_params = {"node_name": "td-node-1", "ip": "10.0.15.99"}
        headers = {}

    coro = app_module.setup_script(MockRequest())
    try:
        coro.send(None)
        resp = None
    except StopIteration as e:
        resp = e.value

    body = resp.body.decode("utf-8")
    start_m = "cat << PY_EOF > /opt/securepulse/node_push_agent.py\n"
    end_m = "\nPY_EOF"
    assert start_m in body, "Missing PY_EOF block in /setup_node.sh"
    py_src = body.split(start_m, 1)[1].split(end_m, 1)[0]
    assert "`" not in py_src, "Inline python must not contain unescaped backticks"
    ns = {"__name__": "setup_node_inline_agent"}
    exec(compile(py_src, "setup_node_inline_agent.py", "exec"), ns)
    return ns, body


class TestAgentResourceGuardrails(unittest.TestCase):
    def setUp(self):
        agent_extracted._pending_log_gaps.clear()
        agent_extracted._cpu_backoff_active = False
        agent_extracted._last_cpu_stat = None
        agent_extracted._last_cpu_percent = 0.0
        agent_extracted._last_cpu_time = 0.0
        app_collector._cpu_backoff_active = False
        app_collector._cpu_stat_prev = None

    def test_defaults_and_inline_setup_agent_compile(self):
        """Both agent_extracted, inline /setup_node.sh, and app_collector enforce 512 KB chunk & 50 MB gap caps."""
        ns, _ = _extract_setup_agent_module()
        for mod_or_ns in (agent_extracted.__dict__, ns, app_collector.__dict__):
            self.assertEqual(mod_or_ns["LOG_READ_CHUNK_BYTES"], 524288)
            self.assertEqual(mod_or_ns["LOG_BACKLOG_SKIP_BYTES"], 52428800)
            self.assertEqual(mod_or_ns["CPU_BACKOFF_HIGH_PCT"], 85.0)
            self.assertEqual(mod_or_ns["CPU_BACKOFF_LOW_PCT"], 70.0)

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "app_collector", "install_app_collector.sh"), "r", encoding="utf-8") as fh:
            col_sh = fh.read()
        for directive in ("Nice=10", "IOSchedulingClass=idle", "CPUAccounting=yes", "CPUQuota=10%", "MemoryAccounting=yes", "MemoryMax=200M", "MemorySwapMax=0", "TasksMax=50"):
            self.assertIn(directive, col_sh)

    def test_bounded_log_reads_cut_at_newline_and_catch_up_without_skip(self):
        """
        Sub-threshold backlogs read chunk-by-chunk on exact newline boundaries across polls
        and wait cleanly for partial trailing lines instead of truncating or skipping.
        """
        ns, _ = _extract_setup_agent_module()
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "app.log")
            expected_lines = [f"2026-12-15 INFO event_seq={i:03d} payload=stable" for i in range(18)]
            with open(log_path, "wb") as fh:
                fh.write(("\n".join(expected_lines) + "\nPARTIAL_NO_NL").encode("utf-8"))

            for label, reader in (
                ("agent_extracted", agent_extracted._read_bounded_lines),
                ("setup_node_inline", ns["_read_bounded_lines"]),
            ):
                pos = 0
                collected = []
                cycles = 0
                while True:
                    lines, new_pos, skipped = reader(log_path, pos, chunk_bytes=120, skip_limit=10000)
                    self.assertEqual(skipped, 0, f"{label} unexpectedly skipped sub-threshold backlog")
                    collected.extend(lines)
                    cycles += 1
                    if new_pos == pos:
                        break
                    pos = new_pos
                    self.assertLess(cycles, 50)
                self.assertEqual(collected, expected_lines, f"{label} lost or split complete lines")
                self.assertGreater(cycles, 2, f"{label} should catch up over multiple cycles")

            # Once newline is flushed for trailing line, next cycle picks it up cleanly
            with open(log_path, "ab") as fh:
                fh.write(b"_DONE\n")
            lines_tail, new_pos2, skipped2 = agent_extracted._read_bounded_lines(log_path, pos, chunk_bytes=120, skip_limit=10000)
            self.assertEqual(skipped2, 0)
            self.assertEqual(lines_tail, ["PARTIAL_NO_NL_DONE"])
            self.assertEqual(new_pos2, os.path.getsize(log_path))

            # LogFileTailer (app_collector) preserves exact same chunked newline-aligned behavior
            tail_file = os.path.join(td, "catalina.out")
            with open(tail_file, "wb") as fh:
                fh.write(b"")
            tailer = app_collector.LogFileTailer(tail_file, "tomcat_catalina")
            with open(tail_file, "ab") as fh:
                fh.write(("\n".join(expected_lines) + "\nTAIL_PARTIAL").encode("utf-8"))
            got = []
            for _ in range(25):
                batch = tailer.read_new_lines(chunk_bytes=120, skip_limit=10000)
                self.assertEqual(tailer.last_gap_bytes, 0)
                if not batch:
                    break
                got.extend(batch)
            self.assertEqual(got, expected_lines)
            tailer.close()

    def test_backlog_over_limit_skips_to_tail_and_raises_soc_gap_alert(self):
        """
        When backlog exceeds skip_limit, both asset agent and collector skip to aligned tail,
        report 'gap skipped N bytes', and SOC creates a dedicated backlog-gap alert.
        """
        with tempfile.TemporaryDirectory() as td:
            big_log = os.path.join(td, "huge.log")
            with open(big_log, "wb") as fh:
                for i in range(400):
                    fh.write(f"line-{i:04d} filler=xxxxxxxxxx\n".encode("utf-8"))

            lines, new_pos, skipped = agent_extracted._read_bounded_lines(big_log, 0, chunk_bytes=300, skip_limit=2000)
            self.assertGreater(skipped, 5000)
            self.assertEqual(new_pos, os.path.getsize(big_log))
            self.assertTrue(all(ln.startswith("line-") for ln in lines), "Jump alignment must never yield half lines")

            agent_extracted._record_log_gap(big_log, skipped)
            self.assertEqual(len(agent_extracted._pending_log_gaps), 1)
            gap_msg = agent_extracted._pending_log_gaps[0]["message"]
            self.assertIn(f"gap skipped {skipped} bytes", gap_msg)

            # Verify SOC detection engine triggers a real alert on log_gaps
            with patch.object(app_module, "_create_alert_dedup") as mock_alert:
                app_module._check_log_backlog_gaps(42, {"log_gaps": list(agent_extracted._pending_log_gaps)})
                mock_alert.assert_called_once()
                args = mock_alert.call_args[0]
                self.assertEqual(args[0], 42)
                self.assertEqual(args[1], "LOG_BACKLOG_GAP_HUGE_LOG")
                self.assertIn(f"gap skipped {skipped} bytes", args[4])

            # Verify app_collector LogFileTailer sets last_gap_bytes and produces gap event
            col_file = os.path.join(td, "postgres.log")
            with open(col_file, "wb") as fh:
                fh.write(b"")
            tailer = app_collector.LogFileTailer(col_file, "postgres")
            with open(col_file, "ab") as fh:
                for i in range(400):
                    fh.write(f"2026-12-15 LOG: msg-{i:04d}\n".encode("utf-8"))
            tail_lines = tailer.read_new_lines(chunk_bytes=300, skip_limit=2000)
            self.assertGreater(tailer.last_gap_bytes, 5000)
            self.assertTrue(all(ln.startswith("2026-12-15 LOG: msg-") for ln in tail_lines))
            tailer.close()

    def test_auditd_chunk_preserves_multiline_records_and_rotation(self):
        """
        _read_auditd_chunk must never split a multi-line msg=audit(epoch:serial) event across
        chunks when mid-backlog, and get_auditd_events must finish audit.log.1 cleanly across polls.
        """
        with tempfile.TemporaryDirectory() as td:
            audit_log = os.path.join(td, "audit.log")
            audit_rot = os.path.join(td, "audit.log.1")
            ckpt_file = os.path.join(td, "ckpt.json")

            def _make_rec(serial, path_val):
                return (
                    f"type=SYSCALL msg=audit(1795000.{serial}:1{serial}): arch=c000003e syscall=62 a1=9 auid=1005 uid=0 euid=0 pid=50{serial} ppid=1 comm=\"kill\" exe=\"/usr/bin/kill\" key=\"process_kill\"\n"
                    f"type=CWD msg=audit(1795000.{serial}:1{serial}): cwd=\"/root\"\n"
                    f"type=PATH msg=audit(1795000.{serial}:1{serial}): item=0 name=\"{path_val}\" nametype=NORMAL\n"
                    f"type=PROCTITLE msg=audit(1795000.{serial}:1{serial}): proctitle=6B696C6C\n"
                )

            r1 = _make_rec(1, "/opt/app1")
            r2 = _make_rec(2, "/opt/app2")
            r3 = _make_rec(3, "/opt/app3")
            with open(audit_log, "wb") as fh:
                fh.write((r1 + r2 + r3).encode("utf-8"))

            fsize = os.path.getsize(audit_log)
            # Pick chunk_bytes inside r2 (past r1 + r2's SYSCALL, before r2 finishes PROCTITLE)
            cut_inside_r2 = len(r1.encode("utf-8")) + 180
            c1_lines, pos1, skipped1 = agent_extracted._read_auditd_chunk(
                audit_log, 0, fsize, chunk_bytes=cut_inside_r2, skip_limit=100000
            )
            self.assertEqual(skipped1, 0)
            self.assertEqual(pos1, len(r1.encode("utf-8")), "Must back up before incomplete multi-line record r2")
            self.assertEqual(len(c1_lines), 4)
            self.assertTrue(all(":11):" in ln for ln in c1_lines))

            # Next chunk picks up r2 completely + r3 completely at EOF
            c2_lines, pos2, _ = agent_extracted._read_auditd_chunk(
                audit_log, pos1, fsize, chunk_bytes=len((r2 + r3).encode("utf-8")) + 50, skip_limit=100000
            )
            self.assertEqual(pos2, fsize)
            self.assertEqual(sum(1 for ln in c2_lines if ":12):" in ln), 4)
            self.assertEqual(sum(1 for ln in c2_lines if ":13):" in ln), 4)

            # Verify get_auditd_events transitions from audit.log.1 -> audit.log on rotation
            with open(audit_rot, "wb") as fh:
                fh.write((r1 + r2).encode("utf-8"))
            with open(audit_log, "wb") as fh:
                fh.write(r3.encode("utf-8"))
            rot_st = os.stat(audit_rot)
            with open(ckpt_file, "w", encoding="utf-8") as cf:
                json.dump({"device": rot_st.st_dev, "inode": rot_st.st_ino, "offset": 0, "last_serial": 0, "last_epoch": 0.0}, cf)

            old_exists = os.path.exists
            old_stat = os.stat
            real_open = open
            with patch.object(agent_extracted, "CHECKPOINT_FILE", ckpt_file), \
                 patch.object(agent_extracted, "LOG_READ_CHUNK_BYTES", len(r1.encode("utf-8")) + 120), \
                 patch.object(agent_extracted.os.path, "exists", side_effect=lambda p: old_exists(audit_log if p == "/var/log/audit/audit.log" else (audit_rot if p == "/var/log/audit/audit.log.1" else p))), \
                 patch.object(agent_extracted.os, "stat", side_effect=lambda p: old_stat(audit_log if p == "/var/log/audit/audit.log" else (audit_rot if p == "/var/log/audit/audit.log.1" else p))), \
                 patch("builtins.open", side_effect=lambda p, *a, **kw: real_open(audit_log if p == "/var/log/audit/audit.log" else (audit_rot if p == "/var/log/audit/audit.log.1" else p), *a, **kw)):
                ev1 = agent_extracted.get_auditd_events()
                self.assertEqual([e["serial"] for e in ev1], [11])
                agent_extracted.commit_audit_checkpoint()

                ev2 = agent_extracted.get_auditd_events()
                self.assertEqual([e["serial"] for e in ev2], [12])
                agent_extracted.commit_audit_checkpoint()

                ev3 = agent_extracted.get_auditd_events()
                self.assertEqual([e["serial"] for e in ev3], [13])
                agent_extracted.commit_audit_checkpoint()

    def test_cpu_proc_stat_hysteresis_and_heartbeat_during_backoff(self):
        """
        Verify /proc/stat CPU delta costs 0 sleep, applies 85% -> 70% hysteresis,
        and keeps sending heartbeat telemetry to /api/agent/heartbeat while backed off.
        """
        ns, _ = _extract_setup_agent_module()
        samples = iter([
            "cpu  100 0 0 900 0 0 0 0 0 0\n",   # baseline (total=1000, idle=900)
            "cpu  190 0 0 910 0 0 0 0 0 0\n",   # +90 busy, +10 idle -> 90.0%
            "cpu  268 0 0 932 0 0 0 0 0 0\n",   # +78 busy, +22 idle -> 78.0%
            "cpu  338 0 0 962 0 0 0 0 0 0\n",   # +70 busy, +30 idle -> 70.0%
        ])
        import io
        real_open = open

        def _fake_open(p, *a, **kw):
            if p == "/proc/stat":
                return io.StringIO(next(samples))
            return real_open(p, *a, **kw)

        with patch("builtins.open", side_effect=_fake_open), \
             patch.object(agent_extracted.time, "sleep", side_effect=AssertionError("get_cpu_percent must not sleep")), \
             patch.object(agent_extracted.time, "time", side_effect=[10.0, 15.0, 20.0, 25.0]):
            self.assertEqual(agent_extracted.get_cpu_percent(), 0.0)
            self.assertFalse(agent_extracted._update_cpu_backoff(0.0))

            c1 = agent_extracted.get_cpu_percent()
            self.assertEqual(c1, 90.0)
            self.assertTrue(agent_extracted._update_cpu_backoff(c1), "Must enter backoff >= 85%")

            c2 = agent_extracted.get_cpu_percent()
            self.assertEqual(c2, 78.0)
            self.assertTrue(agent_extracted._update_cpu_backoff(c2), "Must stay backed off between 70% and 85%")

            c3 = agent_extracted.get_cpu_percent()
            self.assertEqual(c3, 70.0)
            self.assertFalse(agent_extracted._update_cpu_backoff(c3), "Must resume at <= 70%")

        # Same hysteresis in inline /setup_node.sh agent & app_collector
        self.assertTrue(ns["_update_cpu_backoff"](85.0))
        self.assertTrue(ns["_update_cpu_backoff"](75.0))
        self.assertFalse(ns["_update_cpu_backoff"](70.0))
        self.assertTrue(app_collector._update_cpu_backoff(86.0))
        self.assertTrue(app_collector._update_cpu_backoff(72.0))
        self.assertFalse(app_collector._update_cpu_backoff(69.5))

        # Verify HeartbeatThread sends cpu_backoff status while backed off
        agent_extracted._cpu_backoff_active = True
        sent = []
        with patch.object(agent_extracted, "get_cpu_percent", return_value=88.5), \
             patch.object(agent_extracted, "get_memory_percent", return_value=41.0), \
             patch.object(agent_extracted, "get_disk_percent", return_value=50.0), \
             patch.object(agent_extracted, "send_agent_request", side_effect=lambda ep, data=None, **kw: sent.append((ep, json.loads(data.decode()))) or b'{"ok":true}'):
            hb = agent_extracted.HeartbeatThread()
            self.assertTrue(hb.send_heartbeat_once())
        self.assertEqual(sent[0][0], "/api/agent/heartbeat")
        self.assertTrue(sent[0][1]["cpu_backoff"])
        self.assertIn("cpu_backoff", sent[0][1]["degraded_collectors"])
        self.assertEqual(app_collector.COLLECTOR_VERSION, "1.9.1")
        self.assertGreater(app_collector._parse_ver_tuple("1.9.10"), app_collector._parse_ver_tuple("1.9.1"))

    def test_self_memory_reader_and_bounded_agent_caches(self):
        """Verify zero-subprocess agent self-memory reporting and hard bounds on all module-level caches."""
        ns, _ = _extract_setup_agent_module()
        with tempfile.TemporaryDirectory() as td:
            status_p = os.path.join(td, "status")
            cg_p = os.path.join(td, "memory.current")
            with open(status_p, "w", encoding="utf-8") as fh:
                fh.write("Name:\tpython3\nVmRSS:\t   36864 kB\nThreads:\t3\n")
            with open(cg_p, "w", encoding="utf-8") as fh:
                fh.write(str(50 * 1024 * 1024) + "\n")

            self.assertEqual(agent_extracted._get_agent_self_memory(status_p, (cg_p,)), (36.0, 50.0))
            self.assertEqual(ns["_get_agent_self_memory"](status_p, (cg_p,)), (36.0, 50.0))
            self.assertEqual(agent_extracted._get_agent_self_memory(os.path.join(td, "missing"), ()), (None, None))

        sent = []
        with patch.object(agent_extracted, "_get_agent_self_memory", return_value=(38.4, 49.2)), \
             patch.object(agent_extracted, "get_cpu_percent", return_value=1.2), \
             patch.object(agent_extracted, "get_memory_percent", return_value=45.0), \
             patch.object(agent_extracted, "get_disk_percent", return_value=30.0), \
             patch.object(agent_extracted, "send_agent_request", side_effect=lambda ep, data=None, **kw: sent.append(json.loads(data.decode())) or b'{"ok":true}'):
            hb = agent_extracted.HeartbeatThread()
            self.assertTrue(hb.send_heartbeat_once())
        self.assertEqual(sent[0]["agent_rss_mb"], 38.4)
        self.assertEqual(sent[0]["agent_cgroup_mb"], 49.2)

        for i in range(90):
            agent_extracted._record_log_gap(f"/var/log/app-{i}.log", 1024 + i)
        self.assertLessEqual(len(agent_extracted._pending_log_gaps), 64)

        orig_js = dict(agent_extracted._journal_seen)
        orig_jp = set(agent_extracted._journal_primed)
        orig_db_rc = dict(agent_extracted._db_rate_counters)
        orig_q = list(agent_extracted.task_results_queue)
        orig_tls = dict(agent_extracted._TLS_CTX_CACHE)
        orig_unsup = dict(agent_extracted._unsupported_endpoints)
        try:
            agent_extracted._journal_seen.clear()
            agent_extracted._journal_primed.clear()
            for i in range(45):
                agent_extracted._filter_unseen_journal_lines(f"unit-{i}", ["line-1"])
            self.assertLessEqual(len(agent_extracted._journal_seen), 32)

            agent_extracted._db_rate_counters.clear()
            for i in range(300):
                agent_extracted._check_db_rate_limit("pg:5432", "PG_CONNECTION", f"sub-{i}")
            self.assertLessEqual(len(agent_extracted._db_rate_counters), 256)

            agent_extracted.task_results_queue.clear()
            for i in range(130):
                agent_extracted._queue_task_result({"task_id": i})
            self.assertEqual(len(agent_extracted.task_results_queue), 100)
            self.assertEqual(agent_extracted.task_results_queue[0]["task_id"], 30)

            agent_extracted._TLS_CTX_CACHE.clear()
            with tempfile.TemporaryDirectory() as td:
                for i in range(12):
                    fake_ca = os.path.join(td, f"ca-{i}.pem")
                    with open(fake_ca, "w", encoding="utf-8") as cf:
                        cf.write("dummy")
                    with patch.object(agent_extracted.ssl, "create_default_context", return_value=f"ctx-{i}"):
                        agent_extracted._build_ssl_context({"CA_BUNDLE": fake_ca, "ALLOW_INSECURE_TLS": False})
            self.assertLessEqual(len(agent_extracted._TLS_CTX_CACHE), 8)

            agent_extracted._unsupported_endpoints.clear()
            import urllib.error
            err_404 = urllib.error.HTTPError("https://soc.local/api/x", 404, "Not Found", {}, None)
            with patch.object(agent_extracted.urllib.request, "urlopen", side_effect=err_404):
                for i in range(40):
                    agent_extracted.send_agent_request(f"/api/test/missing-{i}", data=b"{}")
            self.assertLessEqual(len(agent_extracted._unsupported_endpoints), 32)
        finally:
            agent_extracted._journal_seen.clear()
            agent_extracted._journal_seen.update(orig_js)
            agent_extracted._journal_primed.clear()
            agent_extracted._journal_primed.update(orig_jp)
            agent_extracted._db_rate_counters.clear()
            agent_extracted._db_rate_counters.update(orig_db_rc)
            agent_extracted.task_results_queue[:] = orig_q
            agent_extracted._TLS_CTX_CACHE.clear()
            agent_extracted._TLS_CTX_CACHE.update(orig_tls)
            agent_extracted._unsupported_endpoints.clear()
            agent_extracted._unsupported_endpoints.update(orig_unsup)

    def test_noisy_server_alert_dedup_and_proc_conn_thresholds(self):
        """Verify 1h dedup on noisy server telemetry and tuned Process Connection Anomaly warm-up & caps."""
        orig_dedup = dict(app_module._dedup_alerts_cache)
        orig_baselines = {k: dict(v) for k, v in app_module._process_conn_baselines.items()}
        fired = []
        try:
            app_module._dedup_alerts_cache.clear()
            app_module._process_conn_baselines.clear()
            now_box = [10000.0]

            with patch.object(app_module.time, "time", side_effect=lambda: now_box[0]), \
                 patch.object(app_module.db, "is_server_in_maintenance", return_value=False), \
                 patch.object(app_module, "_is_suppressed", return_value=False), \
                 patch.object(app_module.db, "log_alert", side_effect=lambda *a, **kw: fired.append((a, kw))):
                for atype in ("PROC_CONN_SPIKE_java", "LOG_BACKLOG_GAP_test", "HIGH_CPU_42", "HIGH_MEM_42"):
                    app_module._create_alert_dedup(77, atype, "warning", "T", "M")
                self.assertEqual(len(fired), 4)

                now_box[0] = 11800.0  # +30 min (< 3600s) -> must suppress
                for atype in ("PROC_CONN_SPIKE_java", "LOG_BACKLOG_GAP_test", "HIGH_CPU_42", "HIGH_MEM_42"):
                    app_module._create_alert_dedup(77, atype, "warning", "T", "M")
                self.assertEqual(len(fired), 4)

                now_box[0] = 13605.0  # > 3600s -> allowed again
                app_module._create_alert_dedup(77, "PROC_CONN_SPIKE_java", "warning", "T", "M")
                self.assertEqual(len(fired), 5)

            alerts_proc = []
            with patch.object(app_module.db, "get_db_connection", return_value=None), \
                 patch.object(app_module, "_is_rule_enabled", return_value=True), \
                 patch.object(app_module, "_create_alert_dedup", side_effect=lambda sid, atype, *r: alerts_proc.append(atype)):
                # Warm-up below 40 samples + moderate java pooled burst (200 < 500) must not alert
                for _ in range(35):
                    app_module._check_network_and_connections(99, {"network_rx_bytes": 1, "network_tx_bytes": 1, "process_connections": [{"process": "java", "connections": 15}]})
                app_module._check_network_and_connections(99, {"network_rx_bytes": 1, "network_tx_bytes": 1, "process_connections": [{"process": "java", "connections": 200}]})
                self.assertEqual(alerts_proc, [])

                # Finish warm-up >= 40 samples, then spike java to 650 (> 500 and > 6x baseline) -> alerts once
                for _ in range(10):
                    app_module._check_network_and_connections(99, {"network_rx_bytes": 1, "network_tx_bytes": 1, "process_connections": [{"process": "java", "connections": 15}]})
                app_module._check_network_and_connections(99, {"network_rx_bytes": 1, "network_tx_bytes": 1, "process_connections": [{"process": "java", "connections": 650}]})
                self.assertEqual(alerts_proc, ["PROC_CONN_SPIKE_java"])

                # Per-server process baseline map must cap at 128 keys
                many = [{"process": f"proc-{i}", "connections": 2} for i in range(160)]
                app_module._check_network_and_connections(99, {"network_rx_bytes": 1, "network_tx_bytes": 1, "process_connections": many})
                self.assertLessEqual(len(app_module._process_conn_baselines[99]), 128)
        finally:
            app_module._dedup_alerts_cache.clear()
            app_module._dedup_alerts_cache.update(orig_dedup)
            app_module._process_conn_baselines.clear()
            app_module._process_conn_baselines.update(orig_baselines)

    def test_self_cpu_collector_and_heartbeat_push_fields(self):
        """Verify zero-subprocess agent + auditd CPU% measurement (agent_extracted and /setup_node.sh) and API parsing."""
        ns, _ = _extract_setup_agent_module()
        orig_ext_state = agent_extracted._self_cpu_state
        orig_ns_state = ns.get("_self_cpu_state")
        try:
            with tempfile.TemporaryDirectory() as td:
                proc_root = os.path.join(td, "proc")
                os.makedirs(os.path.join(proc_root, "738"), exist_ok=True)
                os.makedirs(os.path.join(proc_root, "999"), exist_ok=True)
                stat_p = os.path.join(td, "stat")
                self_p = os.path.join(td, "self_stat")
                aud_pid_p = os.path.join(td, "auditd.pid")
                cg_stat_p = os.path.join(td, "cpu.stat")

                def _write_samples(host_total, self_ticks, aud_ticks=None, aud_pid="738", cg_usec=None):
                    with open(stat_p, "w", encoding="utf-8") as fh:
                        # user + idle = host_total
                        fh.write(f"cpu  {host_total} 0 0 0 0 0 0 0 0 0\n")
                    with open(self_p, "w", encoding="utf-8") as fh:
                        # comm includes spaces & parens to verify rfind(')') parsing; fields 14 & 15 are index 11 & 12 after ') '
                        fields_after = ["S"] + ["0"] * 10 + [str(self_ticks), "0", "0", "0"]
                        fh.write(f"123 (python3 (agent)) {' '.join(fields_after)}\n")
                    if aud_ticks is not None:
                        with open(aud_pid_p, "w", encoding="utf-8") as fh:
                            fh.write(f"{aud_pid}\n")
                        aud_dir = os.path.join(proc_root, str(aud_pid))
                        os.makedirs(aud_dir, exist_ok=True)
                        with open(os.path.join(aud_dir, "stat"), "w", encoding="utf-8") as fh:
                            afields = ["S"] + ["0"] * 10 + [str(aud_ticks), "0", "0", "0"]
                            fh.write(f"{aud_pid} (auditd) {' '.join(afields)}\n")
                    elif os.path.exists(aud_pid_p):
                        os.remove(aud_pid_p)
                    if cg_usec is not None:
                        with open(cg_stat_p, "w", encoding="utf-8") as fh:
                            fh.write(f"usage_usec {cg_usec}\nnr_periods 0\n")

                # 1. Baseline sample -> (None, None)
                agent_extracted._self_cpu_state = None
                ns["_self_cpu_state"] = None
                _write_samples(host_total=10000, self_ticks=100, aud_ticks=50, aud_pid="738")
                with patch("time.monotonic", side_effect=[100.0, 100.0]):
                    self.assertEqual(
                        agent_extracted._get_agent_self_cpu(stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0),
                        (None, None),
                    )
                    self.assertEqual(
                        ns["_get_agent_self_cpu"](stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0),
                        (None, None),
                    )

                # 2. +10s later: d_host=4000, d_self=16 (0.40%), d_aud=8 (0.20%)
                _write_samples(host_total=14000, self_ticks=116, aud_ticks=58, aud_pid="738")
                with patch("time.monotonic", side_effect=[110.0, 110.0]):
                    res_ext = agent_extracted._get_agent_self_cpu(stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0)
                    res_ns = ns["_get_agent_self_cpu"](stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0)
                self.assertEqual(res_ext, (0.4, 0.2))
                self.assertEqual(res_ns, (0.4, 0.2))

                # 3. Call within min_interval (dt=1s < 5s) -> must return cached (0.4, 0.2) without corrupting baseline
                _write_samples(host_total=14001, self_ticks=117, aud_ticks=59, aud_pid="738")
                with patch("time.monotonic", return_value=111.0):
                    self.assertEqual(
                        agent_extracted._get_agent_self_cpu(stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0),
                        (0.4, 0.2),
                    )

                # 4. Cgroup fallback when /run/auditd.pid is absent: +10s, 2 CPUs, 100_000 usec => 0.50%
                agent_extracted._self_cpu_state = None
                _write_samples(host_total=20000, self_ticks=200, aud_ticks=None, cg_usec=1000000)
                with patch("time.monotonic", return_value=200.0):
                    self.assertEqual(
                        agent_extracted._get_agent_self_cpu(stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0, cpu_count=2),
                        (None, None),
                    )
                _write_samples(host_total=22000, self_ticks=210, aud_ticks=None, cg_usec=1100000)
                with patch("time.monotonic", return_value=210.0):
                    res_cg = agent_extracted._get_agent_self_cpu(stat_p, self_p, (aud_pid_p,), proc_root, cg_stat_p, min_interval=5.0, cpu_count=2)
                self.assertEqual(res_cg, (0.5, 0.5))

                # 5. Missing /proc returns cleanly without raising
                agent_extracted._self_cpu_state = None
                self.assertEqual(
                    agent_extracted._get_agent_self_cpu(os.path.join(td, "nope"), self_p, (), proc_root, os.path.join(td, "no_cg")),
                    (None, None),
                )

            # HeartbeatThread must emit agent_cpu_pct and auditd_cpu_pct
            sent = []
            with patch.object(agent_extracted, "_get_agent_self_memory", return_value=(36.6, 48.2)), \
                 patch.object(agent_extracted, "_get_agent_self_cpu", return_value=(0.42, 0.18)), \
                 patch.object(agent_extracted, "get_cpu_percent", return_value=2.0), \
                 patch.object(agent_extracted, "get_memory_percent", return_value=40.0), \
                 patch.object(agent_extracted, "get_disk_percent", return_value=30.0), \
                 patch.object(agent_extracted, "send_agent_request", side_effect=lambda ep, data=None, **kw: sent.append(json.loads(data.decode())) or b'{"ok":true}'):
                hb = agent_extracted.HeartbeatThread()
                self.assertTrue(hb.send_heartbeat_once())
            self.assertEqual(sent[0]["agent_cpu_pct"], 0.42)
            self.assertEqual(sent[0]["auditd_cpu_pct"], 0.18)

            # Backend % parser validation
            self.assertEqual(app_module._parse_optional_pct(0.426), 0.43)
            self.assertEqual(app_module._parse_optional_pct(150.0), 100.0)
            self.assertIsNone(app_module._parse_optional_pct(-1.0))
            self.assertIsNone(app_module._parse_optional_pct(""))
        finally:
            agent_extracted._self_cpu_state = orig_ext_state
            ns["_self_cpu_state"] = orig_ns_state


if __name__ == "__main__":
    unittest.main()
