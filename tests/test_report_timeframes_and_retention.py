import unittest
from datetime import datetime, timezone, timedelta
import os
import sys

# Set test environment credentials for app imports
os.environ["SECRET_KEY"] = "test-secret-key-32-chars-long-security-validation"
os.environ["DB_PASSWORD"] = "test-db-password"
os.environ["POSTGRES_PASSWORD"] = "test-db-password"

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

class TestReportTimeframesAndRetention(unittest.TestCase):
    def test_parse_timeframe_range(self):
        """Verify parse_timeframe_range correctly resolves 1m, 2m, 3m, 15d, etc."""
        import app

        now = datetime.now(timezone.utc)

        # Test 1 Month (30 days)
        start, end, label = app.parse_timeframe_range("1m")
        self.assertEqual(label, "Last 1 Month")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(days=30).total_seconds(), delta=5)

        # Test 2 Months (60 days)
        start, end, label = app.parse_timeframe_range("2m")
        self.assertEqual(label, "Last 2 Months")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(days=60).total_seconds(), delta=5)

        # Test 3 Months (90 days)
        start, end, label = app.parse_timeframe_range("3m")
        self.assertEqual(label, "Last 3 Months")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(days=90).total_seconds(), delta=5)

        # Test 15 Days
        start, end, label = app.parse_timeframe_range("15d")
        self.assertEqual(label, "Last 15 Days")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(days=15).total_seconds(), delta=5)

        # Test 5 Hours
        start, end, label = app.parse_timeframe_range("5h")
        self.assertEqual(label, "Last 5 Hours")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(hours=5).total_seconds(), delta=5)

        # Test 10 Hours
        start, end, label = app.parse_timeframe_range("10h")
        self.assertEqual(label, "Last 10 Hours")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(hours=10).total_seconds(), delta=5)

        # Test 2 Days
        start, end, label = app.parse_timeframe_range("2d")
        self.assertEqual(label, "Last 2 Days")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(days=2).total_seconds(), delta=5)

        # Test 3 Days
        start, end, label = app.parse_timeframe_range("3d")
        self.assertEqual(label, "Last 3 Days")
        self.assertAlmostEqual((end - start).total_seconds(), timedelta(days=3).total_seconds(), delta=5)

    def test_default_retention_parameters(self):
        """Verify default retention in app_siem_db is 90 days (3 months)."""
        import inspect
        import app_siem_db

        # purge_expired_app_events_partitions default retention_days
        sig_purge = inspect.signature(app_siem_db.purge_expired_app_events_partitions)
        self.assertEqual(sig_purge.parameters["retention_days"].default, 90)

        # delete_old_app_events default retention_days
        sig_delete = inspect.signature(app_siem_db.delete_old_app_events)
        self.assertEqual(sig_delete.parameters["retention_days"].default, 90)

    def test_reports_html_options_and_rename(self):
        """Verify templates/reports.html has 1m, 2m, 3m in both dropdowns and uses Website Level Report."""
        reports_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'templates', 'reports.html'))
        with open(reports_path, 'r', encoding='utf-8') as f:
            content = f.read()

        # Check options in srv-timeframe
        self.assertIn('<select id="srv-timeframe"', content)
        self.assertIn('<option value="1m">Last 1 Month</option>', content)
        self.assertIn('<option value="2m">Last 2 Months</option>', content)
        self.assertIn('<option value="3m">Last 3 Months</option>', content)

        # Check options in app-timeframe
        self.assertIn('<select id="app-timeframe"', content)
        self.assertIn('<option value="1m">Last 1 Month</option>', content)
        self.assertIn('<option value="2m">Last 2 Months</option>', content)
        self.assertIn('<option value="3m">Last 3 Months</option>', content)

        # Check Website Level Report naming
        self.assertIn("Website Level Report", content)
        self.assertNotIn("App Level Report", content)
        self.assertIn("Search Website (Name, URL, or ID)", content)
        self.assertNotIn("Search Application (Name, URL, or ID)", content)
        self.assertIn("Enter Website Name or URL e.g. hp-1", content)
        self.assertNotIn("Enter App Name or URL e.g. hp-1", content)
        self.assertIn("Website Security Posture & Metrics", content)
        self.assertNotIn("Application Security Posture & Metrics", content)

    def test_website_reports_full_request_path_and_single_selection(self):
        """
        Verify:
        1. Both reports.html and app_detail_modal.html wrap full Request Path in report tables
           instead of truncating with `text-overflow:ellipsis; white-space:nowrap`.
        2. app_detail_modal.html forwards checked `selectedTabRows` via `_buildTabReportPayload`,
           defaults `*-apply-filters` checkboxes to checked, and resets selection on modal open.
        3. `/api/apps/{app_id}/report` honors singular `severity` (e.g. `critical`) and `selected_ids`
           even when `type='events'`, never returning all unfiltered alerts.
        """
        from unittest.mock import patch
        import app as app_module

        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        with open(os.path.join(base_dir, 'templates', 'reports.html'), 'r', encoding='utf-8') as f:
            reports_html = f.read()
        with open(os.path.join(base_dir, 'templates', 'app_detail_modal.html'), 'r', encoding='utf-8') as f:
            modal_html = f.read()

        # 1. Full Request Path rendering (no ellipsis truncation on report table cells)
        self.assertIn('white-space:normal; word-break:break-all; overflow-wrap:anywhere', reports_html)
        self.assertNotIn('max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap">${escapeHtml(ev.method', reports_html)
        self.assertIn('white-space:normal; word-break:break-all; overflow-wrap:anywhere', modal_html)
        self.assertNotIn('max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap">${escapeHtml(ev.method', modal_html)
        self.assertIn('severities: getSelectedSeverities(\'app\')', reports_html)

        # 2. Selection & filter wiring in modal
        self.assertIn('id="events-apply-filters" checked', modal_html)
        self.assertIn('id="incidents-apply-filters" checked', modal_html)
        self.assertIn('id="users-apply-filters" checked', modal_html)
        self.assertIn('function _buildTabReportPayload(tab, format = \'json\')', modal_html)
        self.assertIn('payload.selected_ids = selectedIds;', modal_html)
        self.assertIn('Preview Selected', modal_html)

        # 3. Backend /api/apps/{app_id}/report single-severity and selected_ids SQL clauses
        executed_queries = []

        class MockCursor:
            def __init__(self):
                self._next = None

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                executed_queries.append((sql, params))
                s = sql.strip()
                if "FROM applications a" in s:
                    self._next = {"id": 9, "name": "JVVNL - Bhijliprabhand", "primary_url": "https://example.com", "project_id": 1, "environment": "production", "project_name": "P1"}
                elif "SELECT COUNT(*)" in s:
                    self._next = (1,)
                elif "FROM app_events" in s:
                    self._next = [{
                        "id": 42, "event_time": None, "node": "web-1", "source_type": "tomcat",
                        "event_type": "SQL_INJECTION", "client_ip": "157.50.206.39", "user_name": None,
                        "method": "GET", "url_path": "/login?test=$_&id=1%27%20UNION%20SELECT%201,2%20FROM%20dual--",
                        "status_code": 200, "severity": "critical", "status": "open",
                        "closed_by": None, "closed_at": None, "closed_note": None,
                    }]
                else:
                    self._next = []

            def fetchone(self):
                return self._next

            def fetchall(self):
                return self._next if isinstance(self._next, list) else []

        class MockConn:
            def cursor(self):
                return MockCursor()

            def close(self):
                pass

        class MockReq:
            client = type("C", (), {"host": "127.0.0.1"})()

        # Case A: type='events' with selected_ids=['42'] must scope to ONLY id = ANY([42])
        with patch.object(app_module, "get_session_user", return_value={"username": "admin", "role": "admin"}), \
             patch.object(app_module, "get_effective_project_id", return_value=None), \
             patch.object(app_module.db, "get_db_connection", return_value=MockConn()), \
             patch.object(app_module.db, "log_audit"):
            res = app_module.api_generate_app_report(MockReq(), 9, {
                "type": "events",
                "selected_ids": ["42"],
                "selected_type": "events",
                "timeframe": "7d",
                "format": "json",
            })
        self.assertEqual(len(res["events"]), 1)
        self.assertIn("1,2%20FROM%20dual--", res["events"][0]["url_path"])
        event_selects = [(q, p) for (q, p) in executed_queries if "FROM app_events" in q and "SELECT id," in q]
        self.assertTrue(any("id = ANY(%s::bigint[])" in q and [42] in (p or ()) for q, p in event_selects), event_selects)

        # Case B: type='events' with singular severity='critical' must NOT include low/medium/high
        executed_queries.clear()
        with patch.object(app_module, "get_session_user", return_value={"username": "admin", "role": "admin"}), \
             patch.object(app_module, "get_effective_project_id", return_value=None), \
             patch.object(app_module.db, "get_db_connection", return_value=MockConn()), \
             patch.object(app_module.db, "log_audit"):
            res_sev = app_module.api_generate_app_report(MockReq(), 9, {
                "type": "events",
                "severity": "critical",
                "apply_filters": True,
                "status_filter": "open",
                "timeframe": "7d",
                "format": "json",
            })
        self.assertEqual(res_sev["severity_levels"], ["critical"])
        sev_selects = [(q, p) for (q, p) in executed_queries if "LOWER(severity) = ANY(%s)" in q]
        self.assertTrue(any(["critical"] in (p or ()) for _, p in sev_selects), sev_selects)

if __name__ == '__main__':
    unittest.main()
