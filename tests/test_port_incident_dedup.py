import unittest
from unittest.mock import MagicMock, patch
import app
import agent_extracted

class TestPortIncidentDedup(unittest.TestCase):

    def setUp(self):
        app._known_server_ports.clear()
        app._dedup_alerts_cache.clear()

    @patch("app._create_alert_dedup")
    @patch("app._is_rule_enabled", return_value=True)
    def test_dangerous_port_only_alerts_on_newly_opened(self, mock_rule, mock_alert):
        server_id = 99
        # 1. Initial report with port 5432
        data1 = {"open_ports": [{"port": 5432, "process": "postgres"}, {"port": 22, "process": "sshd"}]}
        app._check_port_scan(server_id, data1)

        # Should alert once on initial discovery of dangerous port
        self.assertEqual(mock_alert.call_count, 1)
        alert_type_arg = mock_alert.call_args[0][1]
        self.assertEqual(alert_type_arg, "DANGEROUS_PORT_5432")

        # 2. Subsequent report with exact same ports (port 5432 is still listening)
        mock_alert.reset_mock()
        data2 = {"open_ports": [{"port": 5432, "process": "postgres"}, {"port": 22, "process": "sshd"}]}
        app._check_port_scan(server_id, data2)

        # MUST NOT alert again since port 5432 was NOT newly opened!
        mock_alert.assert_not_called()

        # 3. Third report: port 5432 closes
        data3 = {"open_ports": [{"port": 22, "process": "sshd"}]}
        app._check_port_scan(server_id, data3)
        mock_alert.assert_not_called()

        # 4. Fourth report: port 5432 is newly re-opened!
        data4 = {"open_ports": [{"port": 5432, "process": "postgres"}, {"port": 22, "process": "sshd"}]}
        app._check_port_scan(server_id, data4)

        # Should alert because port 5432 was newly opened!
        self.assertEqual(mock_alert.call_count, 1)

    @patch("app._create_alert_dedup")
    @patch("app._is_rule_enabled", return_value=True)
    def test_ephemeral_udp_skipped_and_bind_ip_captured_and_24h_port_dedup(self, mock_rule, mock_alert):
        """Ephemeral UDP >=32768 sockets (e.g. 60802/udp) are ignored; bind IPs are preserved; PORT_SCAN_ dedups 24h."""
        sample_ss = "\n".join([
            'udp   UNCONN 0 0 0.0.0.0:60802      0.0.0.0:* users:(("java",pid=111,fd=9))',
            'udp   UNCONN 0 0 127.0.0.53%lo:53   0.0.0.0:* users:(("systemd-resolve",pid=222,fd=13))',
            'tcp   LISTEN 0 128 127.0.0.1:6412   0.0.0.0:* users:(("postgres",pid=333,fd=7))',
            'tcp   LISTEN 0 128 [::1]:8005       [::]:*    users:(("java",pid=444,fd=8))',
            'tcp   LISTEN 0 128 [::]:8482        [::]:*    users:(("java",pid=555,fd=10))',
        ]).encode("utf-8")
        with patch.object(agent_extracted.subprocess, "check_output", return_value=sample_ss):
            ports = agent_extracted.get_open_ports()
        by_port = {p["port"]: p for p in ports}
        self.assertNotIn(60802, by_port, "Ephemeral UDP client sockets >=32768 must be filtered out")
        self.assertEqual(by_port[53]["address"], "127.0.0.53")
        self.assertEqual(by_port[6412]["address"], "127.0.0.1")
        self.assertEqual(by_port[8005]["address"], "::1")
        self.assertEqual(by_port[8482]["address"], "0.0.0.0")

        # Server-side check ignores ephemeral UDP even from older agents
        app._known_server_ports[105] = {22}
        app._check_port_scan(105, {
            "open_ports": [
                {"port": 22, "proto": "tcp", "address": "0.0.0.0", "process": "sshd"},
                {"port": 60802, "proto": "udp", "address": "0.0.0.0", "process": "java"},
                {"port": 8005, "proto": "tcp", "address": "::1", "process": "java"},
            ]
        })
        self.assertEqual(mock_alert.call_count, 1)
        self.assertEqual(mock_alert.call_args[0][1], "PORT_SCAN_8005")
        self.assertEqual(mock_alert.call_args[0][2], "info")

    def test_port_scan_24h_dedup_window_in_create_alert_dedup(self):
        """PORT_SCAN_ alerts use 86400s dedup window in _create_alert_dedup (prevents restart flapping floods)."""
        with patch("app.db.is_server_in_maintenance", return_value=False), \
             patch("app._is_suppressed", return_value=False), \
             patch("app.db.should_downgrade_session_or_temp", return_value=False), \
             patch("app.db.log_alert") as mock_log, \
             patch("app.time.time", side_effect=[1700000000.0, 1700000100.0, 1700086401.0]):
            app._create_alert_dedup(106, "PORT_SCAN_8482", "warning", "Unexpected Port Opened (8482)", "msg")
            app._create_alert_dedup(106, "PORT_SCAN_8482", "warning", "Unexpected Port Opened (8482)", "msg")
            self.assertEqual(mock_log.call_count, 1, "Repeat within 24h must be suppressed (was 15s previously)")
            app._create_alert_dedup(106, "PORT_SCAN_8482", "warning", "Unexpected Port Opened (8482)", "msg")
            self.assertEqual(mock_log.call_count, 2, "Must alert again once 24h window elapses")

if __name__ == '__main__':
    unittest.main()
