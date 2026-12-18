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


if __name__ == "__main__":
    unittest.main()
