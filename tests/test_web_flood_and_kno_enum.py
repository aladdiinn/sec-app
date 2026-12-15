import os
import sys
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key-32-chars-long-abc")
os.environ.setdefault("DB_PASSWORD", "testpassword")

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT_DIR)

import app as app_module
import app_siem_db
from app_collector import app_collector


class _MockCursor:
    def __init__(self, fetchone_val=None):
        self.executed = []
        self.rowcount = 1
        self._fetchone_val = fetchone_val

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        self.executed.append((str(sql), params))

    def fetchone(self):
        return self._fetchone_val

    def fetchall(self):
        return []


class _MockConn:
    def __init__(self, cur):
        self._cur = cur

    def cursor(self):
        return self._cur

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


class TestWebFloodKnoEnumAndOtpDetection(unittest.TestCase):
    def setUp(self):
        app_module._http_flood_tracker.clear()
        app_module._kno_enum_tracker.clear()
        app_module._scraping_tracker.clear()

    def test_edge_tracker_http_flood_vs_proxy_and_static_assets(self):
        """External IP crossing 120 req/60s fires one HTTP_FLOOD; proxies and static assets never trigger."""
        tracker = app_collector.EdgeSecurityTracker()
        t0 = 1700000000.0

        # Proxy IP sending 150 hits must produce 0 flood alerts
        for i in range(150):
            res = tracker.observe_http_access(
                '192.168.210.39 - - [15/Dec/2026:12:28:46 +0530] "GET /myProfile HTTP/1.1" 200 1024',
                "GET", "/myProfile", "200", "tomcat_access", "/logs/access.log", now=t0 + i * 0.1
            )
            self.assertEqual(res, [])

        # External IP sending 140 static PNGs must produce 0 flood alerts
        for i in range(140):
            res = tracker.observe_http_access(
                '103.170.68.170 - - [15/Dec/2026:12:28:46 +0530] "GET /img/logo.png HTTP/1.1" 200 4096',
                "GET", "/img/logo.png", "200", "tomcat_access", "/logs/access.log", now=t0 + i * 0.1
            )
            self.assertEqual(res, [])

        # External IP sending 125 dynamic hits within 60s triggers exactly 1 HTTP_FLOOD (cooldown suppresses repeats)
        emitted = []
        for i in range(125):
            emitted.extend(
                tracker.observe_http_access(
                    '103.170.68.170 - - [15/Dec/2026:12:28:46 +0530] "POST /getPaymentDetailsByKno HTTP/1.1" 200 512',
                    "POST", "/getPaymentDetailsByKno", "200", "tomcat_access", "/logs/access.log", now=t0 + i * 0.2
                )
            )
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["event_type"], "HTTP_FLOOD")
        self.assertEqual(emitted[0]["client_ip"], "103.170.68.170")
        self.assertEqual(emitted[0]["request_count"], 120)

    def test_edge_tracker_kno_enum_encrypted_params_and_catalina_bursts(self):
        """Detects both encrypted downloadBill?kno=v2... bursts and LoginController : IP bursts while suppressing INFO spam."""
        tracker = app_collector.EdgeSecurityTracker()
        t0 = 1700000100.0

        # 1. Encrypted v2 tokens in downloadBill query params (10 distinct IDs in 5s)
        emitted_url = []
        for i in range(10):
            path = f"/downloadBill?accountNo=v2.acct{i:03d}.sig&kno=v2.kno{i:03d}.hmac"
            emitted_url.extend(
                tracker.observe_http_access(
                    f'223.181.44.66 - - [15/Dec/2026:12:28:46 +0530] "GET {path} HTTP/1.1" 200 2048',
                    "GET", path, "200", "tomcat_access", "/logs/access.log", now=t0 + i * 0.3
                )
            )
        self.assertEqual(len(emitted_url), 1)
        self.assertEqual(emitted_url[0]["event_type"], "API_KNO_ENUMERATION")
        self.assertEqual(emitted_url[0]["client_ip"], "223.181.44.66")

        # 2. Catalina LoginController : IP bursts via _emit_edge_app_alerts (routine INFO suppressed, burst fires)
        buf = []
        for i in range(12):
            line = f"2026-12-09 15:07:53.{100+i}  INFO 595445 --- [io-3030-exec-{i}] com.pgrs.controller.LoginController      : IP 103.170.68.170"
            suppressed = app_collector._emit_edge_app_alerts(tracker, line, "tomcat_catalina", "/logs/catalina.out", buf, t0 + i * 0.1)
            self.assertTrue(suppressed, "Routine LoginController IP line must not flood raw telemetry queue")
        self.assertEqual(len(buf), 1)
        self.assertEqual(buf[0]["event_type"], "API_KNO_ENUMERATION")
        self.assertEqual(buf[0]["client_ip"], "103.170.68.170")

    def test_edge_tracker_otp_sms_flood(self):
        """Detects Bijlimitra GenericOTPSmsThread rate-limit blocks and captures source IP."""
        tracker = app_collector.EdgeSecurityTracker()
        buf = []
        line = "2026-12-09 15:07:53.646  WARN 595445 --- [    Thread-2162] com.pgrs.ncpt.util.GenericOTPSmsThread   : SMS send SKIPPED for IP [47.15.76.193] — exceeded 5 SMS per hour."
        handled = app_collector._emit_edge_app_alerts(tracker, line, "tomcat_catalina", "/logs/catalina.out", buf, 1700000200.0)
        self.assertTrue(handled)
        self.assertEqual(len(buf), 1)
        self.assertEqual(buf[0]["event_type"], "OTP_SMS_FLOOD")
        self.assertEqual(buf[0]["client_ip"], "47.15.76.193")

    def test_soc_ingestion_handles_edge_events_and_raw_patterns(self):
        """SOC api_app_events + evaluate_web_security_event + agent tomcat analyzer trigger high alerts cleanly."""
        # 1. RECORD_PARAM_RE captures full encrypted v2 tokens
        m_param = app_module.RECORD_PARAM_RE.search("/downloadBill?accountNo=v2.ilQxt2SMw5.0e8a&kno=v2.fwnS0.1c33")
        self.assertIsNotNone(m_param)
        self.assertEqual(m_param.group(1), "v2.ilQxt2SMw5.0e8a")

        # 2. Direct server-side W16 HTTP_FLOOD check when 120 hits hit external IP
        for i in range(119):
            ev_t, sev, *_ = app_module.evaluate_web_security_event(
                "POST", "/login", 200, "-", "103.255.220.240", app_id=10
            )
            self.assertEqual(ev_t, "HTTP_ACCESS")
        ev_t, sev, title, mitre, _ = app_module.evaluate_web_security_event(
            "POST", "/login", 200, "-", "103.255.220.240", app_id=10
        )
        self.assertEqual(ev_t, "HTTP_FLOOD")
        self.assertEqual(sev, "high")
        self.assertIn("120", title)
        self.assertIn("T1499", mitre)

        # 3. Synthetic collector events & raw catalina lines through api_app_events
        req = MagicMock()
        req.headers = {"X-Enrollment-Token": "tok-bijli"}
        cur = _MockCursor()
        conn = _MockConn(cur)
        events = [
            {
                "source": "tomcat_access",
                "file": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/localhost_access_log.txt",
                "event_type": "HTTP_FLOOD",
                "client_ip": "103.255.220.240",
                "request_count": 180,
                "top_paths": "/getPaymentDetailsByKno(180)",
                "line": "[SOC-EDGE] HTTP_FLOOD ip=103.255.220.240 count=180/60s",
            },
            {
                "source": "tomcat_catalina",
                "file": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/catalina.out",
                "line": "2026-12-09 15:07:53.646  WARN 595445 --- [Thread-2162] c.p.n.u.GenericOTPSmsThread : SMS send SKIPPED for IP [47.15.76.193] — exceeded 5 SMS per hour.",
            },
        ]
        # Add 10 rapid raw LoginController hits without collector pre-aggregation
        for i in range(10):
            events.append({
                "source": "tomcat_catalina",
                "file": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/catalina.out",
                "line": f"2026-12-09 16:08:29.{100+i}  INFO 1262565 --- [io-3030-exec-{i}] com.pgrs.controller.LoginController      : IP 103.170.68.170",
            })

        payload = {"token": "tok-bijli", "app_id": 10, "node_name": "JVVNL-Bijlimitra-1", "role": "web", "events": events}
        with patch.object(app_module, "get_client_ip", return_value="192.168.150.15"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 10, "application_id": 10, "status": "RECEIVING"}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn), \
             patch.object(app_module.psycopg2.extras, "execute_values") as mock_bulk, \
             patch.object(app_siem_db, "increment_application_threat_counts") as mock_inc:
            res = app_module.api_app_events(req, payload)

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["highest_severity"], "high")
        rows = mock_bulk.call_args[0][2]
        ev_types = [r[5] for r in rows]
        ips = [r[6] for r in rows]
        self.assertEqual(ev_types, ["HTTP_FLOOD", "OTP_SMS_FLOOD", "API_KNO_ENUMERATION"])
        self.assertEqual(ips, ["103.255.220.240", "47.15.76.193", "103.170.68.170"])
        self.assertEqual(mock_inc.call_args[1]["high_cnt"], 3)
        self.assertEqual(mock_inc.call_args[1]["sec_cnt"], 3)

        # 4. Node push agent _analyze_application_and_db_logs also detects OTP_SMS_FLOOD
        with patch.object(app_module, "_create_alert_dedup") as mock_alert:
            app_module._analyze_application_and_db_logs(
                15,
                {"logs": [{"line": "WARN c.p.n.u.GenericOTPSmsThread : SMS send SKIPPED for IP [47.15.76.193] — exceeded 5 SMS per hour.", "source": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/catalina.out", "log_type": "tomcat"}]},
            )
            mock_alert.assert_called_once()
            self.assertEqual(mock_alert.call_args[0][1], "OTP_SMS_FLOOD")

    def test_batch_aggregation_reports_full_burst_counts_not_threshold_10_or_120(self):
        """Both app_collector.finalize_batch_alerts and app.api_app_events report true cumulative batch counts."""
        # 1. Edge tracker finalize_batch_alerts upgrades 10->47 KNo hits and 120->185 HTTP hits
        tracker = app_collector.EdgeSecurityTracker()
        t0 = 1700001000.0
        buf = []
        for i in range(47):
            line = f"2026-12-15 13:18:41.{100+i}  INFO 2936690 --- [io-3030-exec-{i}] com.pgrs.controller.LoginController      : IP 59.89.254.114"
            app_collector._emit_edge_app_alerts(tracker, line, "tomcat_catalina", "/logs/catalina.out", buf, t0 + i * 0.05)
        for i in range(185):
            buf.extend(
                tracker.observe_http_access(
                    '117.245.59.127 - - [15/Dec/2026:13:18:45 +0530] "POST /getPaymentDetailsByKno HTTP/1.1" 200 512',
                    "POST", "/getPaymentDetailsByKno", "200", "tomcat_access", "/logs/access.log", now=t0 + 1.0 + i * 0.03
                )
            )
        tracker.finalize_batch_alerts(buf, start_idx=0, now=t0 + 7.0)
        # Re-finalizing slightly later as window slides must never shrink recorded peak counts
        tracker.finalize_batch_alerts(buf, start_idx=0, now=t0 + 20.0)
        kno_ev = next(e for e in buf if e["event_type"] == "API_KNO_ENUMERATION")
        flood_ev = next(e for e in buf if e["event_type"] == "HTTP_FLOOD")
        self.assertEqual(kno_ev["request_count"], 47)
        self.assertIn("hits=47/10s", kno_ev["line"])
        self.assertEqual(flood_ev["request_count"], 185)
        self.assertIn("count=185/60s", flood_ev["line"])

        # 2. Server api_app_events with 45 raw LoginController hits emits "(45 hits/10s from ...)"
        req = MagicMock()
        req.headers = {"X-Enrollment-Token": "tok-bijli"}
        cur = _MockCursor()
        conn = _MockConn(cur)
        raw_kno_batch = [
            {
                "source": "tomcat_catalina",
                "file": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/catalina.out",
                "line": f"2026-12-15 13:18:41.{100+i}  INFO 2936690 --- [io-3030-exec-{i}] com.pgrs.controller.LoginController      : IP 59.89.254.114",
            }
            for i in range(45)
        ]
        payload_kno = {"token": "tok-bijli", "app_id": 10, "node_name": "JVVNL-NCMS-1", "role": "web", "events": raw_kno_batch}
        with patch.object(app_module, "get_client_ip", return_value="192.168.150.15"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 10, "application_id": 10, "status": "RECEIVING"}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn), \
             patch.object(app_module.psycopg2.extras, "execute_values") as mock_bulk, \
             patch.object(app_siem_db, "increment_application_threat_counts"):
            res = app_module.api_app_events(req, payload_kno)

        self.assertEqual(res["status"], "success")
        rows = mock_bulk.call_args[0][2]
        self.assertEqual(len(rows), 1)
        self.assertIn("45 hits/10s", rows[0][16])
        self.assertEqual(rows[0][13].adapted["request_count"], 45)
        inc_insert = next(p for sql, p in cur.executed if "INSERT INTO app_incidents" in sql)
        self.assertIn("45 hits/10s from 59.89.254.114", inc_insert[1])

        # 3. Server api_app_events with 165 raw HTTP requests updates HTTP_FLOOD to "165 reqs/min"
        cur2 = _MockCursor()
        conn2 = _MockConn(cur2)
        raw_http_batch = [
            {
                "source": "tomcat_access",
                "file": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/localhost_access_log.txt",
                "line": f'122.176.42.163 - - [15/Dec/2026:13:18:45 +0530] "POST /getPaymentDetailsByKno HTTP/1.1" 200 512',
            }
            for _ in range(165)
        ]
        payload_http = {"token": "tok-bijli", "app_id": 10, "node_name": "JVVNL-NCMS-1", "role": "web", "events": raw_http_batch}
        with patch.object(app_module, "get_client_ip", return_value="192.168.150.15"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 10, "application_id": 10, "status": "RECEIVING"}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn2), \
             patch.object(app_module.psycopg2.extras, "execute_values") as mock_bulk2, \
             patch.object(app_siem_db, "increment_application_threat_counts"):
            res2 = app_module.api_app_events(req, payload_http)

        self.assertEqual(res2["status"], "success")
        flood_rows = [r for r in mock_bulk2.call_args[0][2] if r[5] == "HTTP_FLOOD"]
        self.assertEqual(len(flood_rows), 1)
        inc_insert2 = next(p for sql, p in cur2.executed if "INSERT INTO app_incidents" in sql)
        self.assertIn("165 reqs/min from 122.176.42.163", inc_insert2[1])

        # 4. Edge API_KNO_ENUMERATION upgrades an existing lower incident title (12 hits -> 84 hits)
        cur3 = _MockCursor(fetchone_val={
            "id": 77,
            "title": "Consumer KNo / Account Enumeration Burst (12 hits/10s from 117.245.59.127)",
            "events_count": 1,
            "severity": "high",
            "mitre_tactics": ["T1087 - Account Discovery / API Harvesting"],
            "alert_dispatched": False,
        })
        conn3 = _MockConn(cur3)
        edge_payload = {
            "token": "tok-bijli", "app_id": 10, "node_name": "JVVNL-NCMS-1", "role": "web",
            "events": [{
                "source": "tomcat_catalina",
                "file": "/application/Bijlimitra/apache-tomcat-9.0.98/logs/catalina.out",
                "event_type": "API_KNO_ENUMERATION",
                "client_ip": "117.245.59.127",
                "endpoint": "LoginController",
                "window": "10s",
                "request_count": 84,
                "line": "[SOC-EDGE] API_KNO_ENUMERATION ip=117.245.59.127 hits=84/10s endpoint=LoginController",
            }],
        }
        with patch.object(app_module, "get_client_ip", return_value="192.168.150.15"), \
             patch.object(app_module, "get_cached_component_by_token", return_value=({"id": 10, "application_id": 10, "status": "RECEIVING"}, None)), \
             patch.object(app_module.db, "get_db_connection", return_value=conn3), \
             patch.object(app_module.psycopg2.extras, "execute_values"), \
             patch.object(app_siem_db, "increment_application_threat_counts"):
            res3 = app_module.api_app_events(req, edge_payload)

        self.assertEqual(res3["status"], "success")
        upd_calls = [p for sql, p in cur3.executed if "UPDATE app_incidents" in sql]
        self.assertEqual(len(upd_calls), 1)
        upd_params = upd_calls[0]
        self.assertIn("84 hits/10s from 117.245.59.127", upd_params[4])


if __name__ == "__main__":
    unittest.main()
