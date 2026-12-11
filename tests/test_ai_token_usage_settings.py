import asyncio
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from starlette.requests import Request

os.environ.setdefault("SECRET_KEY", "test-secret-key-32-chars-long-security-validation")
os.environ.setdefault("DB_PASSWORD", "test-db-password")
os.environ.setdefault("POSTGRES_PASSWORD", "test-db-password")

import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


def _run_async(coro):
    return asyncio.run(coro)


class _SQLiteWrap:
    def __init__(self, path: str):
        import database as db
        self._c = sqlite3.connect(path)
        self._c.row_factory = sqlite3.Row
        self._wrap = db.DictRowWrapper

    def cursor(self):
        return self._wrap(self._c)

    def commit(self):
        return self._c.commit()

    def rollback(self):
        return self._c.rollback()

    def close(self):
        return self._c.close()


def _make_req(path="/api/settings/ai-token-usage"):
    return Request({
        "type": "http",
        "method": "GET",
        "path": path,
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 50000),
        "session": {},
    })


class TestAiTokenUsageSettings(unittest.TestCase):
    def test_gemini_client_extracts_and_pops_usage_metadata(self):
        """gemini_client.generate_content records exact prompt/candidates/thoughts tokens and clears TLS after pop."""
        import gemini_client

        fake_usage = SimpleNamespace(
            prompt_token_count=320,
            candidates_token_count=140,
            thoughts_token_count=40,
            total_token_count=500,
        )
        fake_resp = SimpleNamespace(text='{"summary": "ok"}', usage_metadata=fake_usage)
        fake_models = MagicMock()
        fake_models.generate_content.return_value = fake_resp
        fake_client = SimpleNamespace(models=fake_models)

        with patch.object(gemini_client, "get_gemini_client", return_value=(fake_client, "new")), \
             patch.dict(os.environ, {"GEMINI_MODEL": "gemini-2.5-flash"}):
            out = gemini_client.generate_content("Analyze test alert")

        self.assertEqual(out, '{"summary": "ok"}')
        usage = gemini_client.pop_last_usage()
        self.assertEqual(usage["model_name"], "gemini-2.5-flash")
        self.assertEqual(usage["prompt_tokens"], 320)
        self.assertEqual(usage["completion_tokens"], 180)
        self.assertEqual(usage["total_tokens"], 500)
        # Pop clears state so subsequent calls cannot read stale counts
        self.assertEqual(gemini_client.pop_last_usage(), {})

    def test_ses_mailer_and_llm_analyzer_log_tokens_from_gemini_calls(self):
        """Both email triage and log analyzer log real prompt and completion tokens via database.log_ai_call."""
        import database as db
        import gemini_client
        import llm_analyzer
        import ses_mailer

        fake_resp = SimpleNamespace(
            text=json.dumps({
                "summary": "SSH brute force blocked.",
                "likely_cause": "Password spray",
                "risk_impact": "Low",
                "assessed_risk": "low",
                "recommendations": "Keep key auth enabled",
                "possible_fp": "None",
                "confidence": "High",
            }),
            usage_metadata=SimpleNamespace(
                prompt_token_count=210,
                candidates_token_count=90,
                thoughts_token_count=0,
                total_token_count=300,
            ),
        )
        fake_client = SimpleNamespace(models=SimpleNamespace(generate_content=MagicMock(return_value=fake_resp)))

        logged_calls = []

        def _capture_log(**kwargs):
            logged_calls.append(kwargs)
            return True

        with patch.object(gemini_client, "get_gemini_client", return_value=(fake_client, "new")), \
             patch.dict(os.environ, {"GEMINI_API_KEY": "test-key", "GEMINI_MODEL": "gemini-2.5-flash"}), \
             patch.object(db, "log_ai_call", side_effect=_capture_log):
            ses_mailer.generate_alert_analysis("Brute Force", "warning", "Failed password", "10.0.0.5", "root")

            fake_resp_logs = SimpleNamespace(
                text="<div>ok</div>",
                usage_metadata=SimpleNamespace(
                    prompt_token_count=450,
                    candidates_token_count=150,
                    thoughts_token_count=0,
                    total_token_count=600,
                ),
            )
            fake_client.models.generate_content.return_value = fake_resp_logs
            with patch.object(llm_analyzer, "fetch_logs_from_db", return_value=[{"msg": "ERROR connection reset", "level": "ERROR", "time": "2026-12-11 10:00:00"}]), \
                 patch.object(llm_analyzer, "fetch_logs_from_s3", return_value=[]):
                res_logs = llm_analyzer.analyze_logs(1, "10.0.0.5", "os", "1hr")

        self.assertEqual(len(logged_calls), 2)
        self.assertEqual(logged_calls[0]["prompt_tokens"], 210)
        self.assertEqual(logged_calls[0]["completion_tokens"], 90)
        self.assertEqual(logged_calls[1]["prompt_tokens"], 450)
        self.assertEqual(logged_calls[1]["completion_tokens"], 150)
        self.assertEqual(res_logs["token_usage"]["total_tokens"], 600)

    def test_monthly_ai_token_usage_aggregates_this_month_last_month_and_models(self):
        """get_monthly_ai_token_usage returns accurate monthly totals for this month, last month, and model breakdown."""
        import database as db

        now_utc = datetime.now(timezone.utc)
        this_m = now_utc.strftime("%Y-%m")
        prev_y, prev_m = (now_utc.year - 1, 12) if now_utc.month == 1 else (now_utc.year, now_utc.month - 1)
        last_m = f"{prev_y:04d}-{prev_m:02d}"

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "ai_usage.db")
            c = sqlite3.connect(db_path)
            c.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE ai_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER,
                    incident_id INTEGER,
                    model_name TEXT,
                    prompt_tokens INTEGER DEFAULT 0,
                    completion_tokens INTEGER DEFAULT 0,
                    status TEXT NOT NULL,
                    error_message TEXT,
                    duration_ms INTEGER,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO settings (key, value) VALUES ('ai_daily_cap', '250');
                """
            )
            c.executemany(
                "INSERT INTO ai_log (model_name, prompt_tokens, completion_tokens, status, created_at) VALUES (?, ?, ?, ?, ?);",
                [
                    ("gemini-2.5-flash", 1000, 400, "success", f"{this_m}-02 10:00:00"),
                    ("gemini-2.5-pro", 500, 300, "success", f"{this_m}-05 12:00:00"),
                    ("gemini-2.5-flash", 0, 0, "error", f"{this_m}-06 08:00:00"),
                    ("gemini-2.5-flash", 800, 200, "success", f"{last_m}-15 09:00:00"),
                    ("gemini-2.5-flash", 0, 0, "success", f"{last_m}-18 11:00:00"),
                ],
            )
            c.commit()
            c.close()

            with patch.object(db, "get_db_connection", side_effect=lambda: _SQLiteWrap(db_path)):
                usage = db.get_monthly_ai_token_usage(months=6)

        self.assertTrue(usage["ok"])
        self.assertEqual(usage["months_window"], 6)
        self.assertEqual(usage["this_month"]["month"], this_m)
        self.assertEqual(usage["this_month"]["prompt_tokens"], 1500)
        self.assertEqual(usage["this_month"]["completion_tokens"], 700)
        self.assertEqual(usage["this_month"]["total_tokens"], 2200)
        self.assertEqual(usage["this_month"]["calls_success"], 2)
        self.assertEqual(usage["this_month"]["calls_error"], 1)
        self.assertEqual(usage["this_month"]["delta_pct"], 120.0)

        self.assertEqual(usage["last_month"]["month"], last_m)
        self.assertEqual(usage["last_month"]["total_tokens"], 1000)
        self.assertEqual(usage["totals"]["total_tokens"], 3200)
        self.assertEqual(usage["totals"]["legacy_unmetered_calls"], 1)
        self.assertEqual(usage["daily"]["daily_cap"], 250)
        self.assertEqual(len(usage["monthly_breakdown"]), 6)

    def test_settings_ai_token_endpoint_and_template_strictly_superuser_only(self):
        """Only role=='superuser' may access /api/settings/ai-token-usage or see the UI card; admin/operator/normal get 403."""
        import app
        import database as db

        # 1. Unauthenticated -> 401
        with patch.object(app, "get_session_user", return_value=None):
            res_unauth = _run_async(app.api_get_ai_token_usage(_make_req(), months=6))
        self.assertEqual(res_unauth.status_code, 401)

        # 2. Normal user, Operator, and regular Admin -> 403
        for non_super in (
            {"id": 2, "username": "viewer", "role": "normal", "is_admin": False},
            {"id": 3, "username": "ops", "role": "operator", "is_admin": False},
            {"id": 4, "username": "org_admin", "role": "admin", "is_admin": True},
        ):
            with patch.object(app, "get_session_user", return_value=non_super):
                res_forb = _run_async(app.api_get_ai_token_usage(_make_req(), months=6))
            self.assertEqual(res_forb.status_code, 403, f"Expected 403 for role={non_super['role']}")

        # 3. Super User -> 200 with usage payload
        sample_usage = {"ok": True, "months_window": 6, "this_month": {"total_tokens": 500}, "last_month": {"total_tokens": 100}}
        super_user = {"id": 1, "username": "admin", "role": "superuser", "is_admin": True}
        with patch.object(app, "get_session_user", return_value=super_user), \
             patch.object(db, "get_monthly_ai_token_usage", return_value=sample_usage) as mock_get_usage:
            res_ok = _run_async(app.api_get_ai_token_usage(_make_req(), months=12))
        self.assertEqual(res_ok["ok"], True)
        mock_get_usage.assert_called_once_with(12)

        # 4. Settings HTML renders card ONLY for superuser, hidden for regular admin
        req_page = _make_req("/settings")
        with patch.object(app, "get_session_user", return_value=super_user):
            html_super = app.settings_page(req_page).body.decode("utf-8")
        self.assertIn("ai-token-usage-card", html_super)
        self.assertIn("AI Token Usage (My SOC)", html_super)

        reg_admin = {"id": 4, "username": "org_admin", "role": "admin", "is_admin": True}
        with patch.object(app, "get_session_user", return_value=reg_admin):
            html_admin = app.settings_page(req_page).body.decode("utf-8")
        self.assertNotIn("ai-token-usage-card", html_admin)
        self.assertNotIn("loadAiTokenUsage", html_admin)
        self.assertNotIn("/api/settings/ai-token-usage", html_admin)
        self.assertIn("Autonomous Agent Auto-Update", html_admin)


if __name__ == "__main__":
    unittest.main()
