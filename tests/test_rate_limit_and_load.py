"""
Rate Limiting, Proxy-IP Isolation & Concurrency Load-Shedding Tests
for BSMART SOC / App SIEM (RawAgentFloodMiddleware, /api/app/events, AI Analysis).
"""

import json
import os
import sys
import time
import types
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key-32-chars-long-abc")
os.environ.setdefault("DB_PASSWORD", "testpassword")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from starlette.requests import Request
import app as app_module
import database as db


def _run_coroutine_sync(coro):
    """Executes an async coroutine synchronously without Windows Proactor socketpair overhead."""
    def step(c, val=None, exc=None):
        while True:
            try:
                fut = c.throw(exc) if exc else c.send(val)
                val, exc = None, None
                if isinstance(fut, types.GeneratorType) or hasattr(fut, "__await__"):
                    sub = fut.__await__() if hasattr(fut, "__await__") else fut
                    val = step(sub)
                else:
                    val = None
            except StopIteration as e:
                return e.value
    return step(coro)


class _PauseGate:
    """Awaitable checkpoint that yields control cleanly so concurrency saturation is deterministic."""

    def __await__(self):
        yield self
        return None


def _build_scope(path, body_bytes=b"{}", headers=None, client=("127.0.0.1", 51000), method="POST"):
    raw_headers = [(b"content-type", b"application/json")]
    if headers:
        raw_headers.extend(headers)
    if body_bytes is not None and not any(k.lower() == b"content-length" for k, _ in raw_headers):
        raw_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": client,
        "server": ("127.0.0.1", 8001),
    }


def _make_asgi_io(body_bytes=b"{}"):
    body_sent = False

    async def receive():
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body_bytes or b"", "more_body": False}
        return {"type": "http.disconnect"}

    resp = {"status": None, "headers": {}, "body": bytearray()}

    async def send(message):
        if message["type"] == "http.response.start":
            resp["status"] = message["status"]
            resp["headers"] = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            resp["body"].extend(message.get("body", b""))

    return receive, send, resp


def _call_asgi(asgi_callable, path, body_bytes=b"{}", headers=None, client=("127.0.0.1", 51000), method="POST"):
    scope = _build_scope(path, body_bytes=body_bytes, headers=headers, client=client, method=method)
    receive, send, resp = _make_asgi_io(body_bytes=body_bytes)
    _run_coroutine_sync(asgi_callable(scope, receive, send))
    return resp["status"], resp["headers"], bytes(resp["body"])


def _reset_limiter_state():
    app_module._rate_limit_buckets.clear()
    app_module._quarantined_agent_ips.clear()
    app_module._agent_ip_failures.clear()
    app_module._last_throttled_log.clear()
    app_module._rejected_token_cache.clear()
    app_module._token_cache.clear()
    app_module._active_event_ingestion_count = 0
    with app_module._AI_TIMESTAMPS_LOCK:
        app_module._AI_CALL_TIMESTAMPS.clear()
    with app_module._AI_LOCK_MUTEX:
        app_module._AI_IN_FLIGHT_CALLS.clear()


class TestRateLimitingAndLoadShedding(unittest.TestCase):
    def setUp(self):
        _reset_limiter_state()

    def tearDown(self):
        _reset_limiter_state()

    def _make_ok_downstream(self, gate=None, raise_exc=False):
        calls = {"count": 0}

        async def downstream(scope, receive, send):
            calls["count"] += 1
            if gate is not None:
                await gate
            if raise_exc:
                raise RuntimeError("simulated downstream error")
            body = b'{"status":"ok"}'
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            })
            await send({"type": "http.response.body", "body": body, "more_body": False})

        return downstream, calls

    def test_app_events_rate_limit_429_and_quarantine(self):
        downstream, calls = self._make_ok_downstream()
        mw = app_module.RawAgentFloodMiddleware(downstream)
        hdrs = [(b"x-forwarded-for", b"192.168.150.11")]

        for idx in range(50):
            status, _, _ = _call_asgi(mw, "/api/app/events", headers=hdrs)
            self.assertEqual(status, 200, f"Request {idx + 1} within 50/5s window should pass")

        # 51st request exceeds sliding threshold (>50 reqs/5s) -> HTTP 429 + 15s quarantine
        status51, r_hdrs51, body51 = _call_asgi(mw, "/api/app/events", headers=hdrs)
        self.assertEqual(status51, 429)
        self.assertEqual(r_hdrs51.get("retry-after"), "15")
        self.assertEqual(json.loads(body51).get("code"), 429)

        # Subsequent call during quarantine stays blocked before reaching downstream
        status52, r_hdrs52, body52 = _call_asgi(mw, "/api/app/heartbeat", headers=hdrs)
        self.assertEqual(status52, 429)
        self.assertTrue(int(r_hdrs52.get("retry-after", "0")) >= 1)
        self.assertIn("quarantined", json.loads(body52).get("reason", "").lower())
        self.assertEqual(calls["count"], 50)

    def test_proxy_xff_and_xrealip_isolation_no_cross_quarantine(self):
        """Behind HAProxy (single peer 127.0.0.1), flooding Agent A must NOT quarantine Agent B or C."""
        downstream, calls = self._make_ok_downstream()
        mw = app_module.RawAgentFloodMiddleware(downstream)
        proxy_peer = ("127.0.0.1", 44123)

        # Flood Agent A over threshold
        for _ in range(52):
            _call_asgi(
                mw,
                "/api/app/events",
                headers=[(b"x-forwarded-for", b"192.168.150.11, 127.0.0.1")],
                client=proxy_peer,
            )

        st_a, _, _ = _call_asgi(
            mw,
            "/api/app/events",
            headers=[(b"x-forwarded-for", b"192.168.150.11, 127.0.0.1")],
            client=proxy_peer,
        )
        self.assertEqual(st_a, 429)

        # Agent B behind same proxy must remain unaffected
        st_b, _, _ = _call_asgi(
            mw,
            "/api/app/events",
            headers=[(b"x-forwarded-for", b"192.168.150.12")],
            client=proxy_peer,
        )
        self.assertEqual(st_b, 200)

        # Agent C using X-Real-IP with non-IP noise in XFF safely resolves X-Real-IP
        st_c, _, _ = _call_asgi(
            mw,
            "/api/app/heartbeat",
            headers=[
                (b"x-forwarded-for", b"unknown"),
                (b"x-real-ip", b"192.168.150.13"),
            ],
            client=proxy_peer,
        )
        self.assertEqual(st_c, 200)
        self.assertEqual(calls["count"], 52)  # 50 from A + 1 from B + 1 from C
        self.assertEqual(
            app_module._resolve_client_ip("not-an-ip", "invalid", "10.0.0.9"),
            "10.0.0.9",
        )

    def test_repeated_401_triggers_60s_quarantine_with_proxy_isolation(self):
        """5 invalid-token POST /api/app/events calls quarantine only that proxy-resolved client IP for 60s."""
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = None
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        bad_payload_dict = {
            "token": "sp-bad-token-xyz",
            "events": [{"line": "1.2.3.4 - - GET /login HTTP/1.1 200"}],
        }
        bad_payload = json.dumps(bad_payload_dict).encode("utf-8")

        async def api_events_asgi(scope, receive, send):
            req = Request(scope, receive)
            res = app_module.api_app_events(req, payload=bad_payload_dict)
            if isinstance(res, dict):
                body = json.dumps(res).encode("utf-8")
                status = 200
                hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))]
            else:
                body = res.body
                status = res.status_code
                hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in res.headers.items()]
            await send({"type": "http.response.start", "status": status, "headers": hdrs})
            await send({"type": "http.response.body", "body": body, "more_body": False})

        mw = app_module.RawAgentFloodMiddleware(api_events_asgi)
        proxy_peer = ("127.0.0.1", 55001)
        bad_hdrs = [(b"x-forwarded-for", b"192.168.150.21")]
        other_hdrs = [(b"x-forwarded-for", b"192.168.150.22")]

        with patch.object(db, "get_db_connection", return_value=mock_conn), \
             patch.object(db, "log_audit", return_value=True):
            for i in range(5):
                status, r_hdrs, _ = _call_asgi(
                    mw, "/api/app/events", body_bytes=bad_payload, headers=bad_hdrs, client=proxy_peer
                )
                self.assertEqual(status, 401, f"Expected 401 on bad-token attempt #{i + 1}")
                self.assertEqual(r_hdrs.get("retry-after"), "60")

            # 6th request from quarantined IP is dropped early with 429 before handler execution
            status6, r_hdrs6, body6 = _call_asgi(
                mw, "/api/app/events", body_bytes=bad_payload, headers=bad_hdrs, client=proxy_peer
            )
            self.assertEqual(status6, 429)
            self.assertTrue(int(r_hdrs6.get("retry-after", "0")) >= 1)
            self.assertIn("quarantined", json.loads(body6).get("reason", "").lower())

            # Different client IP behind the same HAProxy gets normal 401 (not quarantined 429)
            status_other, _, _ = _call_asgi(
                mw, "/api/app/events", body_bytes=bad_payload, headers=other_hdrs, client=proxy_peer
            )
            self.assertEqual(status_other, 401)

    def test_payload_and_batch_size_guards_return_413(self):
        downstream, calls = self._make_ok_downstream()
        mw = app_module.RawAgentFloodMiddleware(downstream)

        # 1. Middleware rejects Content-Length > 2MB immediately with 413
        oversized_len = str(2 * 1024 * 1024 + 1).encode("ascii")
        st_cl, _, body_cl = _call_asgi(
            mw,
            "/api/app/events",
            body_bytes=b"{}",
            headers=[(b"content-length", oversized_len), (b"x-forwarded-for", b"10.1.1.1")],
        )
        self.assertEqual(st_cl, 413)
        self.assertIn("2mb", json.loads(body_cl).get("reason", "").lower())
        self.assertEqual(calls["count"], 0)

        # 2. Handler rejects event batches > 500 events with 413
        big_payload = {"token": "tok", "events": [{"line": f"line {i}"} for i in range(501)]}
        scope = _build_scope("/api/app/events", headers=[(b"x-forwarded-for", b"10.1.1.2")])
        receive, _, _ = _make_asgi_io()
        req = Request(scope, receive)
        res_batch = app_module.api_app_events(req, payload=big_payload)
        self.assertEqual(res_batch.status_code, 413)
        self.assertIn("500", json.loads(res_batch.body).get("reason", ""))

    def test_concurrency_cap_sheds_excess_with_503_and_recovers_slots(self):
        gate = _PauseGate()
        downstream, calls = self._make_ok_downstream(gate=gate)
        mw = app_module.RawAgentFloodMiddleware(downstream)
        cap = app_module.MAX_CONCURRENT_EVENT_INGESTIONS

        # 1. Start `cap` concurrent in-flight requests and suspend each at `await gate`
        paused = []
        for i in range(cap):
            scope = _build_scope("/api/app/events", headers=[(b"x-forwarded-for", f"10.10.0.{i + 1}".encode("ascii"))])
            receive, send, resp = _make_asgi_io()
            coro = mw(scope, receive, send)
            yielded = coro.send(None)
            self.assertIs(yielded, gate)
            paused.append((coro, resp))

        self.assertEqual(app_module._active_event_ingestion_count, cap)
        self.assertEqual(calls["count"], cap)

        # 2. Fire 5 excess concurrent requests while all `cap` slots are held -> immediate 503
        for i in range(5):
            st, hdrs, body = _call_asgi(
                mw,
                "/api/app/events",
                headers=[(b"x-forwarded-for", f"10.10.1.{i + 1}".encode("ascii"))],
            )
            self.assertEqual(st, 503)
            self.assertEqual(hdrs.get("retry-after"), "3")
            self.assertEqual(json.loads(body).get("code"), 503)

        # 3. Resume the `cap` held coroutines cleanly and confirm slot counter drops back to 0
        for coro, resp in paused:
            with self.assertRaises(StopIteration):
                coro.send(None)
            self.assertEqual(resp["status"], 200)
        self.assertEqual(app_module._active_event_ingestion_count, 0)

        # 4. Confirm slot counter also resets when downstream raises an exception
        failing_downstream, _ = self._make_ok_downstream(raise_exc=True)
        mw_fail = app_module.RawAgentFloodMiddleware(failing_downstream)
        with self.assertRaises(RuntimeError):
            _call_asgi(mw_fail, "/api/app/events", headers=[(b"x-forwarded-for", b"10.10.0.99")])
        self.assertEqual(app_module._active_event_ingestion_count, 0)

    def test_ai_analysis_rate_limit_daily_cap_and_inflight_lock(self):
        req = MagicMock()
        req.query_params = {"type": "incident"}
        req.url.path = "/api/incidents/909/ai-analysis"
        mock_admin = {"id": 1, "username": "admin", "role": "admin", "is_admin": True}
        mock_incident = {
            "id": 909,
            "title": "Test Incident",
            "severity": "high",
            "description": "SQLi alert",
            "status": "open",
            "server_id": 1,
            "hostname": "srv-1",
            "ip_address": "10.0.0.5",
            "project_id": 1,
            "evidence_data": {},
        }
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = mock_incident
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        with patch.object(app_module, "get_session_user", return_value=mock_admin), \
             patch.object(app_module, "is_admin_user", return_value=True), \
             patch.object(db, "get_db_connection", return_value=mock_conn), \
             patch.object(db, "get_setting", side_effect=lambda k, d=None: "200" if k == "ai_daily_cap" else "true"), \
             patch.object(db, "log_ai_call", return_value=True):

            # 1. Global 30 req/min sliding window limit -> 429
            now = time.time()
            with app_module._AI_TIMESTAMPS_LOCK:
                app_module._AI_CALL_TIMESTAMPS.extend([now] * 30)
            res_global = app_module.api_alert_ai_analysis(909, req)
            self.assertEqual(res_global.status_code, 429)

            # 2. Daily quota cap -> 429
            with app_module._AI_TIMESTAMPS_LOCK:
                app_module._AI_CALL_TIMESTAMPS.clear()
            with patch.object(db, "get_ai_daily_call_count", return_value=200):
                res_daily = app_module.api_alert_ai_analysis(909, req)
                self.assertEqual(res_daily.status_code, 429)

            # 3. Duplicate concurrent in-flight lock -> 429
            with app_module._AI_LOCK_MUTEX:
                app_module._AI_IN_FLIGHT_CALLS.add("incident:909")
            with patch.object(db, "get_ai_daily_call_count", return_value=0), \
                 patch.object(db, "get_ai_analysis_cache", return_value=None):
                res_dup = app_module.api_alert_ai_analysis(909, req)
                self.assertEqual(res_dup.status_code, 429)


if __name__ == "__main__":
    unittest.main()
