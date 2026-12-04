import unittest
from unittest.mock import MagicMock, patch
import os
import ses_mailer

class TestSesMailerComprehensive(unittest.TestCase):

    def test_parse_recipients(self):
        # Test comma, semicolon, space, quotes, and invalid emails
        input_str = "team_cloudinfra@bcits.co.in, second@domain.com ; 'third@example.com' , \"fourth@domain.org\" , invalid-email, @no-user.com"
        recipients = ses_mailer.parse_recipients(input_str)
        self.assertEqual(len(recipients), 4)
        self.assertIn("team_cloudinfra@bcits.co.in", recipients)
        self.assertIn("second@domain.com", recipients)
        self.assertIn("third@example.com", recipients)
        self.assertIn("fourth@domain.org", recipients)
        self.assertNotIn("invalid-email", recipients)

    def test_sanitize_alert_for_external_ai(self):
        # Mask IP, token, password
        raw = "User admin failed login from 192.168.150.16 with token sp-token-4801a6894e410ea6a74df1378ddbcfd0 and password=SecretPass123"
        sanitized = ses_mailer.sanitize_alert_for_external_ai(raw)
        self.assertNotIn("192.168.150.16", sanitized)
        self.assertTrue("IP_1" in sanitized or "[REDACTED_IP]" in sanitized)
        self.assertNotIn("sp-token-4801a6894e410ea6a74df1378ddbcfd0", sanitized)
        self.assertTrue("[REDACTED_SECRET]" in sanitized or "[REDACTED_TOKEN]" in sanitized)
        self.assertNotIn("SecretPass123", sanitized)
        self.assertTrue("password=[REDACTED_SECRET]" in sanitized or "password=[REDACTED]" in sanitized)

    def test_missing_credentials_report(self):
        with patch.dict(os.environ, {}, clear=True):
            cfg = ses_mailer.get_ses_config()
            self.assertTrue(len(cfg["missing"]) > 0)
            self.assertIn("SES_AWS_REGION", cfg["missing"])
            self.assertIn("SES_SENDER_EMAIL", cfg["missing"])

    def test_critical_alert_dedup(self):
        with patch("ses_mailer.send_email_per_recipient") as mock_send:
            mock_send.return_value = {"ok": True, "results": []}
            # First send should succeed
            res1 = ses_mailer.send_smart_alert_email(
                alert_id=1, alert_title="Spike", alert_type="TEST_CRITICAL_RULE",
                message="test", severity="CRITICAL", timestamp="now",
                server_ip="10.0.0.1", hostname="test-host", force=False
            )
            self.assertTrue(res1)
            # Immediate second send for same rule and server should be deduplicated (return False)
            res2 = ses_mailer.send_smart_alert_email(
                alert_id=2, alert_title="Spike", alert_type="TEST_CRITICAL_RULE",
                message="test", severity="CRITICAL", timestamp="now",
                server_ip="10.0.0.1", hostname="test-host", force=False
            )
            self.assertFalse(res2)

    def test_disabled_email_suppression(self):
        # When email_notifications_enabled is false, alert emails must be suppressed
        with patch("ses_mailer.is_email_dispatch_enabled", return_value=False):
            with patch("ses_mailer.send_email_per_recipient") as mock_send:
                res = ses_mailer.send_smart_alert_email(
                    alert_id=3, alert_title="Alert", alert_type="TEST_RULE",
                    message="msg", severity="CRITICAL", timestamp="now",
                    server_ip="10.0.0.2", hostname="host-2", force=False
                )
                self.assertFalse(res)
                mock_send.assert_not_called()

        # Test send_test_email suppression when disabled
        with patch("ses_mailer.is_email_dispatch_enabled", return_value=False):
            with patch("database.log_email_attempt") as mock_log:
                res_test = ses_mailer.send_test_email()
                self.assertFalse(res_test["ok"])
                self.assertTrue(res_test.get("disabled"))
                mock_log.assert_called_once()

    def test_brand_email_templates(self):
        alert_html = ses_mailer.build_alert_html(
            alert_id=537, alert_title="Suspicious Outbound Port Communication",
            alert_type="DANGEROUS_PORT_SCAN", message="Raw log text",
            severity="CRITICAL", timestamp="2026-11-06 14:00:00 UTC",
            server_ip="192.168.10.201", hostname="soc-server",
            llm_data={"analysis": "Analysis point", "risk": "Risk note", "recommendations": "Action note"}
        )
        self.assertIn("BSmart", alert_html)
        self.assertIn("SOC", alert_html)
        self.assertIn("BY BCITS SMARTER SOLUTIONS", alert_html)
        self.assertIn("SYS_AUTH V2.4", alert_html)
        self.assertIn("SECURE CONNECTION ESTABLISHED", alert_html)
        self.assertIn("ENC: AES-256 | V2.4.1", alert_html)
        self.assertIn("ACCESS INCIDENT IN SOC", alert_html)
        self.assertIn("https://soc.bsmartone.com:3443/alerts", alert_html)
        self.assertEqual(ses_mailer.get_soc_base_url(), "https://soc.bsmartone.com:3443")
        self.assertIn("#INC-537", alert_html)
        self.assertIn('bgcolor="#ffffff"', alert_html)
        self.assertIn("background-color: #ffffff;", alert_html)
        self.assertIn("background: #0c1424;", alert_html)

        # Verify Tomcat instance & log source appear in email telemetry table
        tomcat_html = ses_mailer.build_alert_html(
            alert_id=123716,
            alert_title="Application Fatal Error Alert — jasper-filter / apache-tomcat-9.0",
            alert_type="TOMCAT_CRITICAL_ERROR",
            message="Detection Rule [Tomcat OutOfMemory] [Tomcat Instance: jasper-filter / apache-tomcat-9.0] [Log Source: /application/jasper-filter/apache-tomcat-9.0/logs/catalina.out]: Fatal Java exception: java.lang.OutOfMemoryError: GC overhead limit exceeded",
            severity="CRITICAL",
            timestamp="2026-12-04 06:21:05 UTC",
            server_ip="192.168.150.19",
            hostname="JVVNL- Jasper Server",
            llm_data={"analysis": "OOM", "risk": "Outage", "recommendations": "Increase Xmx"},
        )
        self.assertIn("Application / Log Source", tomcat_html)
        self.assertIn("jasper-filter / apache-tomcat-9.0", tomcat_html)
        self.assertIn("/application/jasper-filter/apache-tomcat-9.0/logs/catalina.out", tomcat_html)

        test_html = ses_mailer.build_test_email_html(
            sender="team_cloudinfra@bcits.co.in",
            rcpt="admin@bcits.co.in",
            region="us-east-1",
            timestamp="2026-11-06 15:00:00 UTC"
        )
        self.assertIn("BSmart", test_html)
        self.assertIn("SOC", test_html)
        self.assertIn("BY BCITS SMARTER SOLUTIONS", test_html)
        self.assertIn("AWS SES INTEGRATION VERIFIED", test_html)
        self.assertIn("ACCESS SOC COMMAND CENTER", test_html)
        self.assertIn('bgcolor="#ffffff"', test_html)
        self.assertIn("background-color: #ffffff;", test_html)

    def test_cross_worker_db_cooldown_suppresses_tomcat_email_storm(self):
        import sqlite3
        import tempfile
        import shutil
        import database as db

        td = tempfile.mkdtemp(prefix="ses_dedup_db_")
        db_path = os.path.join(td, "dedup.db")

        class _Conn:
            def __init__(self, p):
                self._c = sqlite3.connect(p)
                self._c.row_factory = sqlite3.Row
            def cursor(self):
                return db.SQLiteConnectionWrapper(self._c).cursor()
            def commit(self):
                return self._c.commit()
            def close(self):
                return self._c.close()

        orig_ready = db._EMAIL_DEDUP_TABLE_READY
        try:
            db._EMAIL_DEDUP_TABLE_READY = False
            with patch.object(db, "get_db_connection", side_effect=lambda: _Conn(db_path)), \
                 patch.object(db, "log_email_attempt", return_value=True), \
                 patch("ses_mailer.is_email_dispatch_enabled", return_value=True), \
                 patch("ses_mailer.generate_alert_analysis", return_value={"analysis": "", "risk": "", "recommendations": ""}), \
                 patch("ses_mailer.send_email_per_recipient", return_value={"ok": True, "results": []}) as mock_send:
                ses_mailer._CRITICAL_EMAIL_DEDUP.clear()
                ok1 = ses_mailer.send_smart_alert_email(
                    alert_id=1001,
                    alert_title="Application Fatal Error Alert — jasper / tomcat",
                    alert_type="TOMCAT_CRITICAL_ERROR",
                    message="Detection Rule [Tomcat OutOfMemory] [Tomcat Instance: jasper / tomcat] [Log Source: /application/jasper/tomcat/logs/catalina.out]: OOM 1",
                    severity="CRITICAL",
                    timestamp="now",
                    server_ip="192.168.150.19",
                    hostname="JVVNL- Jasper Server",
                )
                self.assertTrue(ok1)

                # Simulate a SECOND Uvicorn worker (empty in-process _CRITICAL_EMAIL_DEDUP cache)
                ses_mailer._CRITICAL_EMAIL_DEDUP.clear()
                ok2 = ses_mailer.send_smart_alert_email(
                    alert_id=1002,
                    alert_title="Application Fatal Error Alert — jasper / tomcat",
                    alert_type="TOMCAT_CRITICAL_ERROR",
                    message="Detection Rule [Tomcat OutOfMemory] [Tomcat Instance: jasper / tomcat] [Log Source: /application/jasper/tomcat/logs/catalina.out]: OOM 2",
                    severity="CRITICAL",
                    timestamp="now",
                    server_ip="192.168.150.19",
                    hostname="JVVNL- Jasper Server",
                )
                self.assertFalse(ok2, "Second Uvicorn worker must be suppressed by shared DB cooldown")

                # Different Tomcat instance (jasper-filter) on same host should still notify cleanly once
                ok3 = ses_mailer.send_smart_alert_email(
                    alert_id=1003,
                    alert_title="Application Fatal Error Alert — jasper-filter / tomcat",
                    alert_type="TOMCAT_CRITICAL_ERROR",
                    message="Detection Rule [Tomcat OutOfMemory] [Tomcat Instance: jasper-filter / tomcat] [Log Source: /application/jasper-filter/tomcat/logs/catalina.out]: OOM 3",
                    severity="CRITICAL",
                    timestamp="now",
                    server_ip="192.168.150.19",
                    hostname="JVVNL- Jasper Server",
                )
                self.assertTrue(ok3)
                self.assertEqual(mock_send.call_count, 2)
        finally:
            db._EMAIL_DEDUP_TABLE_READY = orig_ready
            ses_mailer._CRITICAL_EMAIL_DEDUP.clear()
            shutil.rmtree(td, ignore_errors=True)

if __name__ == '__main__':
    unittest.main()
