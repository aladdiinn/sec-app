import inspect
import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from fastapi import HTTPException
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Match

os.environ["TESTING"] = "1"
os.environ["REQUIRE_POSTGRES"] = "false"

import database as db
import app as app_mod


class _ASGIResp:
    def __init__(self, status_code: int, body: bytes, headers: dict = None):
        self.status_code = status_code
        self.content = body
        self.text = body.decode("utf-8", errors="replace")
        self.headers = headers or {}

    def json(self):
        return json.loads(self.text)


def _run_zero_io_coro(coro):
    """Drive an async FastAPI endpoint that awaits in-memory Request.json() without opening a ProactorEventLoop socketpair."""
    try:
        coro.send(None)
    except StopIteration as stop:
        return stop.value
    raise RuntimeError("Unexpected pending I/O await inside synchronous test harness")


def _call_asgi(asgi_app, method: str, path: str, query_params: dict = None, json_body: dict = None) -> _ASGIResp:
    """Dispatch request through FastAPI's real router and endpoints without Proactor socketpair."""
    raw_path = path
    qs = ""
    if "?" in path:
        raw_path, qs = path.split("?", 1)
    if query_params:
        extra_qs = urlencode(query_params)
        qs = f"{qs}&{extra_qs}" if qs else extra_qs

    parsed_qs = {k: v[-1] for k, v in parse_qs(qs).items()}
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"testserver")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body_bytes)).encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": raw_path,
        "raw_path": raw_path.encode("latin-1"),
        "query_string": qs.encode("latin-1"),
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
        "session": {},
    }

    req_sent = False

    async def receive():
        nonlocal req_sent
        if not req_sent:
            req_sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    matched_route = None
    path_params = {}
    for route in asgi_app.routes:
        m, child = route.matches(scope)
        if m == Match.FULL:
            matched_route = route
            path_params = child.get("path_params", {})
            break
    if not matched_route:
        return _ASGIResp(404, b'{"detail":"Not Found"}')

    request = Request(scope, receive=receive)
    sig = inspect.signature(matched_route.endpoint)
    kwargs = {}
    for pname, param in sig.parameters.items():
        if pname == "request" or param.annotation is Request:
            kwargs[pname] = request
        elif pname in path_params:
            val = path_params[pname]
            kwargs[pname] = int(val) if param.annotation is int else val
        elif pname in parsed_qs:
            val = parsed_qs[pname]
            kwargs[pname] = int(val) if param.annotation is int else val

    try:
        res = matched_route.endpoint(**kwargs)
        if inspect.iscoroutine(res):
            res = _run_zero_io_coro(res)
    except HTTPException as exc:
        return _ASGIResp(exc.status_code, json.dumps({"detail": exc.detail}).encode("utf-8"))

    if isinstance(res, Response):
        hdrs = {k.lower(): v for k, v in res.headers.items()}
        return _ASGIResp(res.status_code, res.body, hdrs)
    return _ASGIResp(200, json.dumps(res, default=str).encode("utf-8"))


class TestUserAuditFeature(unittest.TestCase):
    """Acceptance Tests T1-T7 for User Audit tab (Part A) and User Audit Report (Part B)."""

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp(prefix="ua_test_"))
        self.db_file = self.tmpdir / "test_user_audit.db"
        self._orig_db_conn = db.get_db_connection
        self._orig_app_db_conn = app_mod.db.get_db_connection
        self._orig_get_session = app_mod.get_session_user
        self._orig_is_admin = app_mod.is_admin_user
        self._orig_auth_pids = app_mod.get_authorized_project_ids

        db_path_str = str(self.db_file)

        def _get_conn():
            conn = sqlite3.connect(db_path_str, timeout=15.0)
            conn.row_factory = sqlite3.Row
            return db.SQLiteConnectionWrapper(conn)

        self._get_conn = _get_conn
        db.get_db_connection = _get_conn
        app_mod.db.get_db_connection = _get_conn
        db.init_db(run_heavy_migrations=False)

        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO projects (id, name) VALUES (101, 'Project X'), (102, 'Project Y');")
                cur.execute(
                    "INSERT INTO servers (id, name, hostname, ip, ip_address, project_id, status) VALUES "
                    "(10, 'soc-srv-x', 'soc-srv-x', '10.0.1.10', '10.0.1.10', 101, 'online'), "
                    "(11, 'soc-srv-x2', 'soc-srv-x2', '10.0.1.11', '10.0.1.11', 101, 'online'), "
                    "(20, 'soc-srv-y', 'soc-srv-y', '10.0.2.20', '10.0.2.20', 102, 'online');"
                )
                cur.execute(
                    "INSERT INTO users (id, username, email, hashed_password, role, is_admin, is_active) VALUES "
                    "(100, 'admin_user', 'a@local', 'x', 'admin', 1, 1), "
                    "(101, 'projx_user', 'px@local', 'x', 'viewer', 0, 1);"
                )
                cur.execute("INSERT INTO groups (id, name, description) VALUES (10, 'Group X', 'Project X team');")
                cur.execute("INSERT INTO group_projects (group_id, project_id) VALUES (10, 101);")
                cur.execute("INSERT INTO user_groups (user_id, group_id) VALUES (101, 10);")
                conn.commit()
        self._set_user(uid=100, username="admin_user", role="admin", is_admin=True, allowed_projects=None)

    def tearDown(self):
        db.get_db_connection = self._orig_db_conn
        app_mod.db.get_db_connection = self._orig_app_db_conn
        app_mod.get_session_user = self._orig_get_session
        app_mod.is_admin_user = self._orig_is_admin
        app_mod.get_authorized_project_ids = self._orig_auth_pids
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _set_user(self, uid=100, username="admin_user", role="admin", is_admin=True, allowed_projects=None):
        user_obj = {"id": uid, "username": username, "role": role, "is_admin": is_admin}
        app_mod.get_session_user = lambda req: user_obj
        app_mod.is_admin_user = lambda req: is_admin
        app_mod.get_authorized_project_ids = lambda req: allowed_projects

    def test_t1_online_first_and_accurate_times(self):
        now = datetime.now(timezone.utc)
        ep_marry_in = (now - timedelta(days=1, hours=2)).timestamp()
        ep_marry_out = (now - timedelta(days=1, hours=1)).timestamp()
        ep_john_in = (now - timedelta(hours=1)).timestamp()

        db.record_user_audit_sessions(10, audit_events=[
            {"record_type": "USER_START", "auid": "1001", "username": "marry", "ses": "10", "epoch": ep_marry_in, "serial": "1", "addr": "1.1.1.1", "line": "type=USER_START msg='op=PAM:session_open acct=\"marry\" addr=1.1.1.1'"},
            {"record_type": "USER_END", "auid": "1001", "username": "marry", "ses": "10", "epoch": ep_marry_out, "serial": "2", "line": "type=USER_END msg='op=PAM:session_close acct=\"marry\"'"},
            {"record_type": "USER_START", "auid": "1002", "username": "john", "ses": "11", "epoch": ep_john_in, "serial": "3", "addr": "2.2.2.2", "line": "type=USER_START msg='op=PAM:session_open acct=\"john\" addr=2.2.2.2'"},
        ])

        r = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d")
        self.assertEqual(r.status_code, 200)
        users = r.json()["users"]
        self.assertEqual([u["username"] for u in users], ["john", "marry"])
        self.assertEqual(users[0]["status"], "online")
        self.assertIsNone(users[0]["summary_logout_time"])
        self.assertEqual(users[0]["sessions"][0]["duration_display"], "still active")
        self.assertEqual(users[1]["status"], "offline")
        self.assertIsNotNone(users[1]["summary_logout_time"])
        self.assertEqual(users[1]["sessions"][0]["duration_seconds"], 3600)

    def test_t2_fifteen_logins_scrollable(self):
        now = datetime.now(timezone.utc)
        evs = []
        for i in range(15):
            t_in = (now - timedelta(hours=30 - i * 2)).timestamp()
            t_out = t_in + 600
            evs.append({"record_type": "USER_START", "auid": "1003", "username": "burstuser", "ses": str(100 + i), "epoch": t_in, "serial": f"20{i}a", "line": f"type=USER_START ses={100+i} op=PAM:session_open"})
            evs.append({"record_type": "USER_END", "auid": "1003", "username": "burstuser", "ses": str(100 + i), "epoch": t_out, "serial": f"20{i}b", "line": f"type=USER_END ses={100+i} op=PAM:session_close"})
        db.record_user_audit_sessions(10, audit_events=evs)

        r = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.json()["users"][0]["sessions"]), 15)
        js_text = Path("static/js/user_audit_modal.js").read_text(encoding="utf-8")
        self.assertIn("max-height:240px; overflow-y:auto;", js_text)

    def test_t3_range_queries_database_beyond_3d(self):
        now = datetime.now(timezone.utc)
        old_in = (now - timedelta(days=12)).timestamp()
        old_out = old_in + 1200
        db.record_user_audit_sessions(10, audit_events=[
            {"record_type": "USER_START", "auid": "1004", "username": "olduser", "ses": "55", "epoch": old_in, "serial": "55a", "line": "type=USER_START op=PAM:session_open"},
            {"record_type": "USER_END", "auid": "1004", "username": "olduser", "ses": "55", "epoch": old_out, "serial": "55b", "line": "type=USER_END op=PAM:session_close"},
        ])
        r3 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertEqual(r3["total_sessions"], 0)
        r30 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=30d").json()
        self.assertEqual(r30["total_sessions"], 1)
        self.assertEqual(r30["users"][0]["username"], "olduser")

    def test_t4_missing_close_and_heartbeat_never_fabricate_logout(self):
        now = datetime.now(timezone.utc)
        db.record_user_audit_sessions(10, audit_events=[
            {"record_type": "USER_START", "auid": "1099", "username": "", "ses": "77", "epoch": (now - timedelta(hours=5)).timestamp(), "serial": "77a", "line": "type=USER_START auid=1099 ses=77 op=PAM:session_open"},
        ])
        # Simulate heartbeat/last_seen update without close event; must NOT fabricate logout_time
        db.update_server_heartbeat(10, cpu=22.0, memory=40.0, disk=15.0)
        sess = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        self.assertEqual(sess["username"], "attribution unknown (AUID 1099)")
        self.assertIsNone(sess["summary_logout_time"])
        self.assertTrue(sess["sessions"][0]["is_active"])
        self.assertIsNone(sess["sessions"][0]["logout_time"])

    def test_t5_report_single_user_one_project_90d(self):
        now = datetime.now(timezone.utc)
        db.record_user_audit_sessions(10, audit_events=[
            {"record_type": "USER_START", "auid": "1001", "username": "alice", "ses": "1", "epoch": (now - timedelta(days=40)).timestamp(), "serial": "a1", "line": "type=USER_START op=PAM:session_open"},
            {"record_type": "USER_END", "auid": "1001", "username": "alice", "ses": "1", "epoch": (now - timedelta(days=40) + timedelta(minutes=30)).timestamp(), "serial": "a2", "line": "type=USER_END op=PAM:session_close"},
        ])
        db.record_user_audit_sessions(11, audit_events=[
            {"record_type": "USER_START", "auid": "1001", "username": "alice", "ses": "2", "epoch": (now - timedelta(days=2)).timestamp(), "serial": "a3", "line": "type=USER_START op=PAM:session_open"},
        ])
        db.record_user_audit_sessions(20, audit_events=[
            {"record_type": "USER_START", "auid": "1001", "username": "alice", "ses": "3", "epoch": (now - timedelta(days=2)).timestamp(), "serial": "a4", "line": "type=USER_START op=PAM:session_open"},
        ])

        r = _call_asgi(app_mod.app, "GET", "/api/reports/user-audit/data?project_id=101&server_id=all&username=alice&timeframe=90d")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["total_rows"], 2)
        self.assertEqual({row["server_id"] for row in body["sessions"]}, {10, 11})

        cutoff = (now - timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S.%f")
        end_ts = (now + timedelta(seconds=5)).strftime("%Y-%m-%d %H:%M:%S.%f")
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT s.server_id, s.login_time, s.logout_time FROM user_audit_sessions s "
                    "JOIN servers srv ON s.server_id = srv.id "
                    "WHERE COALESCE(s.logout_time, s.login_time) >= %s AND s.login_time <= %s "
                    "AND srv.project_id = %s AND LOWER(s.username) = LOWER(%s) "
                    "ORDER BY s.login_time DESC, s.id DESC;",
                    (cutoff, end_ts, 101, "alice"),
                )
                sql_rows = cur.fetchall()
        self.assertEqual(len(sql_rows), body["total_rows"])

    def test_t6_async_all_users_all_projects_90d(self):
        now = datetime.now(timezone.utc)
        # Also verify PAM sshd auth log session pairing alongside auditd events
        t1 = (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        t2 = (now - timedelta(days=1) + timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{t1} srv sshd[510]: Accepted publickey for alice from 203.0.113.9 port 2222 ssh2"},
            {"line": f"{t1} srv sshd[510]: pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)"},
            {"line": f"{t2} srv sshd[510]: pam_unix(sshd:session): session closed for user alice"},
        ])
        db.record_user_audit_sessions(20, audit_events=[
            {"record_type": "USER_START", "auid": "1002", "username": "bob", "ses": "2", "epoch": (now - timedelta(days=5)).timestamp(), "serial": "j3", "line": "type=USER_START op=PAM:session_open"},
        ])

        start = _call_asgi(
            app_mod.app, "POST", "/api/reports/user-audit/jobs",
            json_body={"project_id": "all", "server_id": "all", "username": "all", "timeframe": "90d"}
        )
        self.assertEqual(start.status_code, 202)
        job_id = start.json()["job_id"]

        status_json = None
        for _ in range(40):
            poll = _call_asgi(app_mod.app, "GET", f"/api/reports/user-audit/jobs/{job_id}").json()
            if poll["status"] == "completed":
                status_json = poll
                break
            time.sleep(0.05)
        self.assertIsNotNone(status_json)
        self.assertEqual(status_json["progress_pct"], 100)
        report_payload = _call_asgi(app_mod.app, "GET", status_json["download_json_url"]).json()
        self.assertTrue(report_payload["grouped"])
        by_user = {g["username"]: g for g in report_payload["grouped_by_user"]}
        self.assertEqual(by_user["alice"]["total_online_seconds"], 1200)
        self.assertEqual(by_user["alice"]["sessions"][0]["source_ip"], "203.0.113.9")
        self.assertEqual(by_user["bob"]["active_sessions"], 1)

        csv_resp = _call_asgi(app_mod.app, "GET", status_json["download_csv_url"])
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("still active", csv_resp.text)

    def test_t7_project_x_cannot_access_project_y(self):
        # Verify real DB project scoping via groups/group_projects/user_groups as well as endpoint checks
        self.assertEqual(db.get_user_allowed_project_ids(101), [101])
        self._set_user(uid=101, username="projx_user", role="viewer", is_admin=False, allowed_projects=[101])
        now = datetime.now(timezone.utc)
        db.record_user_audit_sessions(20, audit_events=[
            {"record_type": "USER_START", "auid": "2001", "username": "secret_y", "ses": "9", "epoch": now.timestamp(), "serial": "y1", "line": "type=USER_START op=PAM:session_open"},
        ])
        self.assertEqual(_call_asgi(app_mod.app, "GET", "/api/servers/20/user-audit?range=3d").status_code, 403)
        self.assertEqual(_call_asgi(app_mod.app, "GET", "/api/reports/user-audit/users?project_id=102").status_code, 403)
        self.assertEqual(_call_asgi(app_mod.app, "GET", "/api/reports/user-audit/data?project_id=102").status_code, 403)
        self.assertEqual(_call_asgi(app_mod.app, "GET", "/api/reports/user-audit/export-csv?server_id=20").status_code, 403)
        self.assertEqual(
            _call_asgi(app_mod.app, "POST", "/api/reports/user-audit/jobs", json_body={"project_id": "102", "server_id": "all", "username": "all", "timeframe": "90d"}).status_code,
            403,
        )
        r_all = _call_asgi(app_mod.app, "GET", "/api/reports/user-audit/data?project_id=all&timeframe=90d")
        self.assertEqual(r_all.status_code, 200)
        self.assertEqual(r_all.json()["total_rows"], 0)
        users_scoped = _call_asgi(app_mod.app, "GET", "/api/reports/user-audit/users?project_id=all").json()["users"]
        self.assertEqual([u["username"] for u in users_scoped], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
