import inspect
import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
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
        db._WHO_OFFLINE_STATE.clear()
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

    def test_t8_excludes_root_sudo_systemd_user_and_dedups_same_time(self):
        now = datetime.now(timezone.utc)
        t_iso = (now - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
        t_iso_plus1 = (now - timedelta(minutes=15) + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")
        ep_in = (now - timedelta(minutes=15) + timedelta(seconds=1)).timestamp()

        db.record_user_audit_sessions(
            10,
            log_lines=[
                # Real human login arriving duplicated from auth.log and syslog + systemd-user + sudo noise
                {"line": f"{t_iso} soc-server sshd[4100]: Accepted password for mannan from 192.168.10.179 port 51234 ssh2"},
                {"line": f"{t_iso} soc-server sshd[4100]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
                {"line": f"{t_iso_plus1} soc-server sshd[4100]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
                {"line": f"{t_iso} soc-server systemd[4105]: pam_unix(systemd-user:session): session opened for user mannan(uid=1000) by (uid=0)"},
                {"line": f"{t_iso} soc-server sudo: mannan : TTY=pts/0 ; PWD=/home/mannan ; USER=root ; COMMAND=/bin/bash"},
                {"line": f"{t_iso} soc-server sudo: pam_unix(sudo:session): session opened for user root(uid=0) by mannan(uid=1000)"},
                {"line": f"{t_iso} soc-server sudo: pam_unix(sudo-i:session): session opened for user root(uid=0) by mannan(uid=1000)"},
                {"line": f"{t_iso} soc-server su[4120]: pam_unix(su:session): session opened for user root(uid=0) by mannan(uid=1000)"},
                {"line": f"{t_iso} soc-server CRON[4130]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"},
                {"line": f"{t_iso} soc-server sshd[4140]: pam_unix(sshd:session): session opened for user www-data(uid=33) by (uid=0)"},
            ],
            audit_events=[
                # Auditd companion USER_LOGIN + USER_START for same human session + blocked sudo/systemd events
                {"record_type": "USER_START", "auid": "1000", "username": "mannan", "ses": "88", "epoch": ep_in, "serial": "901", "exe": "/usr/sbin/sshd", "terminal": "ssh", "line": "type=USER_START auid=1000 ses=88 acct=\"mannan\" exe=\"/usr/sbin/sshd\" terminal=ssh op=PAM:session_open"},
                {"record_type": "USER_START", "auid": "1000", "username": "root", "ses": "89", "epoch": ep_in + 2, "serial": "902", "exe": "/usr/bin/sudo", "terminal": "/dev/pts/0", "line": "type=USER_START auid=1000 ses=89 acct=\"root\" exe=\"/usr/bin/sudo\" op=PAM:session_open"},
                {"record_type": "USER_START", "auid": "1000", "username": "mannan", "ses": "90", "epoch": ep_in + 2, "serial": "903", "exe": "/usr/lib/systemd/systemd", "line": "type=USER_START auid=1000 ses=90 acct=\"mannan\" exe=\"/usr/lib/systemd/systemd\" op=PAM:session_open"},
            ],
        )

        r = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual([u["username"] for u in body["users"]], ["mannan"])
        self.assertEqual(body["total_sessions"], 1)
        sess = body["users"][0]["sessions"][0]
        self.assertEqual(sess["source_ip"], "192.168.10.179")
        self.assertEqual(sess["auth_method"], "sshd/password")
        self.assertTrue(sess["is_active"])

        # Same syslog timestamp line arriving twice 1s apart without ISO prefix must still collapse to 1 row
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": "Dec  8 13:01:33 soc-server sshd[5100]: pam_unix(sshd:session): session opened for user bob(uid=1005) by (uid=0)"},
            ],
        )
        time.sleep(0.05)
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": "Dec  8 13:01:33 soc-server sshd[5100]: pam_unix(sshd:session): session opened for user bob(uid=1005) by (uid=0)"},
            ],
        )
        r_bob = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        bob_rec = next(u for u in r_bob["users"] if u["username"] == "bob")
        self.assertEqual(bob_rec["session_count"], 1)

    def test_t9_linked_alias_close_and_sshd_disconnect_and_v2_backfill(self):
        now = datetime.now(timezone.utc)
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                # Create alias server record sharing IP with server 10
                cur.execute(
                    "INSERT INTO servers (id, name, hostname, ip, ip_address, project_id, status) VALUES "
                    "(30, 'soc-srv-x-old', 'soc-srv-x', '10.0.1.10', '10.0.1.10', 101, 'offline');"
                )
                conn.commit()

        # Terminal 1 opened on alias server_id 30 (T-2h), Terminal 2 opened on primary server_id 10 (T-1h)
        t1_in = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
        t2_in = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        t2_out = (now - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")
        t1_out = (now - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")

        db.record_user_audit_sessions(30, log_lines=[
            {"line": f"{t1_in} soc-srv-x sshd[6101]: Accepted password for mannan from 192.168.10.179 port 50001 ssh2"},
            {"line": f"{t1_in} soc-srv-x sshd[6101]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
        ])
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{t2_in} soc-srv-x sshd[6102]: Accepted password for mannan from 192.168.10.179 port 50002 ssh2"},
            {"line": f"{t2_in} soc-srv-x sshd[6102]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
            # Terminal 2 logs out emitting BOTH pam session closed AND sshd Disconnected
            {"line": f"{t2_out} soc-srv-x sshd[6102]: pam_unix(sshd:session): session closed for user mannan"},
            {"line": f"{t2_out} soc-srv-x sshd[6102]: Disconnected from user mannan 192.168.10.179 port 50002"},
        ])

        mid = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        # Terminal 2 must be offline, Terminal 1 must STILL be online
        self.assertEqual(mid["status"], "online")
        self.assertEqual(len(mid["sessions"]), 2)
        self.assertEqual(sum(1 for s in mid["sessions"] if s["is_active"]), 1)

        # Now Terminal 1 disconnects via sshd Disconnected on primary server 10 across linked alias 30
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{t1_out} soc-srv-x sshd[6101]: Disconnected from user mannan 192.168.10.179 port 50001"},
            # Pre-auth invalid user disconnect must be ignored
            {"line": f"{t1_out} soc-srv-x sshd[6999]: Disconnected from invalid user attacker 203.0.113.55 port 9999"},
        ])
        after = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        self.assertEqual(after["status"], "offline")
        self.assertEqual(sum(1 for s in after["sessions"] if s["is_active"]), 0)

        # Verify v4 heavy migration wipes legacy root/systemd rows & chronologically correlates evicted + recent logs
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM user_audit_sessions;")
                cur.execute("DELETE FROM schema_migrations WHERE version = %s;", ("20261208_user_audit_sessions_human_clean_v4",))
                # Insert legacy polluted row directly to confirm v2 wipes it
                cur.execute(
                    "INSERT INTO user_audit_sessions (server_id, username, terminal, login_time, status) "
                    "VALUES (10, 'root', 'sudo', %s, 'online');",
                    ((now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S"),),
                )
                # Put SSH open in logs_eviction_queue and close in pushed_logs
                cur.execute(
                    "INSERT INTO logs_eviction_queue (id, server_id, log_type, message, created_at) VALUES "
                    "(9001, 30, 'os', %s, %s);",
                    (
                        f"{t1_in} soc-srv-x sshd[7100]: pam_unix(sshd:session): session opened for user evictuser(uid=1006) by (uid=0)",
                        t1_in,
                    ),
                )
                cur.execute(
                    "INSERT INTO pushed_logs (server_id, log_type, message, created_at) VALUES "
                    "(10, 'os', %s, %s), "
                    "(10, 'os', %s, %s);",
                    (
                        f"{t1_in} soc-srv-x sudo: pam_unix(sudo:session): session opened for user root(uid=0) by evictuser(uid=1006)",
                        t1_in,
                        f"{t1_out} soc-srv-x sshd[7100]: pam_unix(sshd:session): session closed for user evictuser",
                        t1_out,
                    ),
                )
                conn.commit()

        db.init_db(run_heavy_migrations=True)
        bf_res = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertEqual([u["username"] for u in bf_res["users"]], ["evictuser"])
        self.assertEqual(bf_res["users"][0]["status"], "offline")
        self.assertIsNotNone(bf_res["users"][0]["sessions"][0]["logout_time"])

        # Re-running init_db(run_heavy_migrations=True) must NOT wipe already-migrated live sessions
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{t2_in} soc-srv-x sshd[7200]: pam_unix(sshd:session): session opened for user liveuser(uid=1007) by (uid=0)"},
        ])
        db.init_db(run_heavy_migrations=True)
        bf_res2 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertIn("liveuser", [u["username"] for u in bf_res2["users"]])

        # Confirm log push route invokes user audit session recording
        self.assertIn("db.record_user_audit_sessions", Path("app.py").read_text(encoding="utf-8"))

    def test_t10_raw_audit_log_lines_naive_tz_web_high_alerts_and_tab_order(self):
        now = datetime.now(timezone.utc)
        t_closed_in = (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")
        t_closed_out = (now - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")
        # 1. User logs out cleanly, then logs back in and ONLY raw audit.log lines fit in cat_lines['os'][-50:]
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{t_closed_in} soc-srv-x sshd[8100]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
            {"line": f"{t_closed_out} soc-srv-x sshd[8100]: pam_unix(sshd:session): session closed for user mannan"},
        ])
        ep_relogin = (now - timedelta(minutes=2)).timestamp()
        db.record_user_audit_sessions(10, log_lines=[
            {
                "line": f"type=USER_LOGIN msg=audit({ep_relogin:.3f}:9101): pid=8200 uid=0 auid=1000 ses=152 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=192.168.10.179 addr=192.168.10.179 terminal=ssh res=success'",
                "source": "/var/log/audit/audit.log",
                "log_type": "os",
            },
            {
                "line": f"type=USER_START msg=audit({ep_relogin + 0.01:.3f}:9102): pid=8200 uid=0 auid=1000 ses=152 msg='op=PAM:session_open acct=\"mannan\" exe=\"/usr/sbin/sshd\" addr=192.168.10.179 terminal=ssh res=success'",
                "source": "/var/log/audit/audit.log",
                "log_type": "os",
            },
        ])
        ua = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        mannan = ua["users"][0]
        self.assertEqual(mannan["username"], "mannan")
        self.assertEqual(mannan["status"], "online")
        self.assertEqual(mannan["session_count"], 2)
        self.assertEqual(mannan["sessions"][0]["source_ip"], "192.168.10.179")

        # Naive local-time ISO timestamp shifted +5h into future must not be hidden past end_dt
        naive_future = (now + timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%S")
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{naive_future} soc-srv-x sshd[8300]: pam_unix(sshd:session): session opened for user tzuser(uid=1008) by (uid=0)"},
        ])
        ua2 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertIn("tzuser", [u["username"] for u in ua2["users"]])

        # 2. Verify /api/incidents?severity=high&include_web=1 surfaces Website High alerts & enforces project scope
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO applications (id, name, primary_url, project_id, status) VALUES "
                    "(51, 'Jvvnl-Mitra', 'https://mitra.example', 101, 'active'), "
                    "(52, 'Hidden-Site-Y', 'https://y.example', 102, 'active');"
                )
                cur.execute(
                    "INSERT INTO app_incidents (id, application_id, title, attacker_key, client_ip, severity, status, first_event_at, last_event_at, events_count) VALUES "
                    "(801, 51, 'SQLi Probe on Login', '198.51.100.4', '198.51.100.4', 'high', 'Open', %s, %s, 4), "
                    "(802, 52, 'Secret Site High Alert', '198.51.100.9', '198.51.100.9', 'high', 'Open', %s, %s, 2);",
                    (t_closed_in, t_closed_out, t_closed_in, t_closed_out),
                )
                conn.commit()

        r_high = _call_asgi(app_mod.app, "GET", "/api/incidents?status=open&severity=high&include_web=1&project_id=all")
        self.assertEqual(r_high.status_code, 200)
        high_body = r_high.json()
        self.assertEqual(high_body["total"], 2)
        self.assertEqual(high_body["items"][0]["source_category"], "web")

        # Scoped non-admin user (Project 101 only) sees only Jvvnl-Mitra alert, never Project 102 site
        self._set_user(uid=101, username="projx_user", role="viewer", is_admin=False, allowed_projects=[101])
        r_scoped_high = _call_asgi(app_mod.app, "GET", "/api/incidents?status=open&severity=high&include_web=1&project_id=all").json()
        self.assertEqual([it["hostname"] for it in r_scoped_high["items"]], ["Jvvnl-Mitra"])

        # 3. Verify Alerts dropdown High option & modal tab ordering + reduced heading font size
        alerts_html = Path("templates/alerts.html").read_text(encoding="utf-8")
        self.assertIn('<option value="high">High</option>', alerts_html)
        for tmpl_path, css_check in [
            ("templates/dashboard.html", "font-size: 11.5px;"),
            ("templates/servers.html", "font-size:11.5px;"),
        ]:
            txt = Path(tmpl_path).read_text(encoding="utf-8")
            self.assertIn(css_check, txt)
            ua_pos = txt.find("switchI3Tab('user-audit'")
            set_pos = txt.find("switchI3Tab('settings'")
            self.assertTrue(0 < ua_pos < set_pos, f"Expected User Audit before Settings in {tmpl_path}")

    def test_t11_multi_session_concurrent_close_abrupt_disconnect_and_logind(self):
        now = datetime.now(timezone.utc)
        t1_in = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
        t2_in = (now - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        t_out1 = (now - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
        t_out2 = (now - timedelta(minutes=2) + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")

        # Session 1 opened via audit.log (ses=152), Session 2 opened via auth.log (pid:9001) then enriched by auditd (ses=153, pid=9001)
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"type=USER_START msg=audit({(now - timedelta(hours=2)).timestamp():.3f}:9201): pid=8100 uid=0 auid=1000 ses=152 msg='op=PAM:session_open acct=\"mannan\" exe=\"/usr/sbin/sshd\" addr=192.168.10.179 terminal=ssh res=success'"},
                {"line": f"{t2_in} soc-srv-x sshd[9001]: Accepted password for mannan from 192.168.10.179 port 51234 ssh2"},
                {"line": f"{t2_in} soc-srv-x sshd[9001]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
                {"line": f"type=USER_START msg=audit({(now - timedelta(minutes=10) + timedelta(seconds=1)).timestamp():.3f}:9202): pid=9001 uid=0 auid=1000 ses=153 msg='op=PAM:session_open acct=\"mannan\" exe=\"/usr/sbin/sshd\" addr=192.168.10.179 terminal=ssh res=success'"},
            ],
        )

        # Now user closes BOTH terminals 1 second apart:
        # - Terminal 2 closes abruptly (Connection closed by user) with pid=9001
        # - Terminal 1 closes via systemd-logind Removed session 152 (plus redundant pam_unix for pid=9001 must not block!)
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_out1} soc-srv-x sshd[9001]: Connection closed by user mannan 192.168.10.179 port 51234"},
                {"line": f"{t_out1} soc-srv-x sshd[9001]: pam_unix(sshd:session): session closed for user mannan"},
                {"line": f"{t_out2} soc-srv-x systemd-logind[812]: Removed session 152."},
            ],
        )
        res = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        mannan = res["users"][0]
        self.assertEqual(mannan["status"], "offline")
        self.assertEqual(mannan["session_count"], 2)
        self.assertEqual(sum(1 for s in mannan["sessions"] if s["is_active"]), 0)

        # Verify two distinct fallback closes within 5s (different PIDs) both close cleanly
        t3_in = (now - timedelta(minutes=8)).strftime("%Y-%m-%d %H:%M:%S")
        t4_in = (now - timedelta(minutes=6)).strftime("%Y-%m-%d %H:%M:%S")
        db.record_user_audit_sessions(10, log_lines=[
            {"line": f"{t3_in} soc-srv-x sshd[9301]: pam_unix(sshd:session): session opened for user dualuser(uid=1009) by (uid=0)"},
            {"line": f"{t4_in} soc-srv-x sshd[9302]: pam_unix(sshd:session): session opened for user dualuser(uid=1009) by (uid=0)"},
            # Close events arrive under child PIDs within 1 second of each other
            {"line": f"{t_out1} soc-srv-x sshd[9391]: pam_unix(sshd:session): session closed for user dualuser"},
            {"line": f"{t_out2} soc-srv-x sshd[9392]: pam_unix(sshd:session): session closed for user dualuser"},
        ])
        res2 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        dual = next(u for u in res2["users"] if u["username"] == "dualuser")
        self.assertEqual(dual["status"], "offline")
        self.assertEqual(sum(1 for s in dual["sessions"] if s["is_active"]), 0)

        # Confirm embedded /setup_node.sh agent Python code compiles cleanly & preserves auth/USER_END
        class _Req:
            method = "GET"
            base_url = "https://soc.example.com/"
            query_params = {"node_name": "soc-test", "ip": "10.0.1.10"}

        setup_resp = _run_zero_io_coro(app_mod.setup_script(_Req()))
        body_txt = setup_resp.body.decode("utf-8")
        py_start = body_txt.find("cat << PY_EOF >")
        py_body_start = body_txt.find("\n", py_start) + 1
        py_body_end = body_txt.find("\nPY_EOF", py_body_start)
        compile(body_txt[py_body_start:py_body_end], "embedded_agent.py", "exec")
        self.assertIn('cat_lines["auth"]', body_txt)
        self.assertIn("type=USER_END", body_txt)

    def test_t12_utmp_auditd_and_who_offline_reconciliation(self):
        """Reconcile dropped auth.log closes using real wtmp/utmp auditd close events + who -u confirmation without fabricating timestamps."""
        db._WHO_OFFLINE_STATE.clear()
        now = datetime.now(timezone.utc)
        t_login1 = now - timedelta(hours=18)
        t_login2 = now - timedelta(hours=17)
        t_logout1 = now - timedelta(hours=16)
        t_stray_utmp = now - timedelta(hours=15, minutes=30)
        t_logout2 = now - timedelta(hours=15)

        # Open 2 human sessions via auth.log (with Accepted line only on #2), plus login-time utmp/wtmp writes
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_login1.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[1001]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
                {"line": f"{t_login2.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[2002]: Accepted password for mannan from 192.168.10.179 port 51200 ssh2"},
                {"line": f"{t_login2.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[2002]: pam_unix(sshd:session): session opened for user mannan(uid=1000) by (uid=0)"},
            ],
            active_sessions=[{"user": "mannan", "tty": "pts/0", "ip": "192.168.10.179"}],
        )

        # Seed login-time AND real logout-time wtmp/utmp key=session audit events (PAM close lines dropped by legacy agent slice)
        db.record_raw_audit_events(
            10,
            [
                {
                    "serial": "9001",
                    "epoch": f"{t_login1.timestamp() + 1.0:.3f}",
                    "key": "session",
                    "auid": "4294967295",
                    "login_user": "unset",
                    "process": "sshd",
                    "exe": "/usr/sbin/sshd",
                    "target_path": "/var/log/wtmp",
                    "raw_payload": f"type=SYSCALL msg=audit({t_login1.timestamp() + 1.0:.3f}:9001): auid=4294967295 pid=1001 exe=\"/usr/sbin/sshd\" name=\"/var/log/wtmp\"",
                },
                {
                    "serial": "9002",
                    "epoch": f"{t_login2.timestamp() + 1.0:.3f}",
                    "key": "session",
                    "auid": "4294967295",
                    "login_user": "unset",
                    "process": "sshd",
                    "exe": "/usr/sbin/sshd",
                    "target_path": "/var/log/wtmp",
                    "raw_payload": f"type=SYSCALL msg=audit({t_login2.timestamp() + 1.0:.3f}:9002): auid=4294967295 pid=2002 exe=\"/usr/sbin/sshd\" name=\"/var/log/wtmp\"",
                },
                {
                    "serial": "9003",
                    "epoch": f"{t_logout1.timestamp():.3f}",
                    "key": "session",
                    "auid": "1000",
                    "login_user": "mannan",
                    "process": "sshd",
                    "exe": "/usr/sbin/sshd",
                    "target_path": "/var/run/utmp",
                    "raw_payload": f"type=SYSCALL msg=audit({t_logout1.timestamp():.3f}:9003): auid=1000 pid=1001 exe=\"/usr/sbin/sshd\" name=\"/var/run/utmp\"",
                },
                {
                    "serial": "9004",
                    "epoch": f"{t_logout1.timestamp() + 0.05:.3f}",
                    "key": "session",
                    "auid": "1000",
                    "login_user": "mannan",
                    "process": "sshd",
                    "exe": "/usr/sbin/sshd",
                    "target_path": "/var/log/wtmp",
                    "raw_payload": f"type=SYSCALL msg=audit({t_logout1.timestamp() + 0.05:.3f}:9004): auid=1000 pid=1001 exe=\"/usr/sbin/sshd\" name=\"/var/log/wtmp\"",
                },
                {
                    "serial": "9005",
                    "epoch": f"{t_stray_utmp.timestamp():.3f}",
                    "key": "session",
                    "auid": "4294967295",
                    "login_user": "unset",
                    "process": "utempter",
                    "exe": "/usr/libexec/utempter/utempter",
                    "target_path": "/var/run/utmp",
                    "raw_payload": f"type=SYSCALL msg=audit({t_stray_utmp.timestamp():.3f}:9005): auid=4294967295 pid=9999 exe=\"/usr/libexec/utempter/utempter\" name=\"/var/run/utmp\"",
                },
                {
                    "serial": "9006",
                    "epoch": f"{t_logout2.timestamp():.3f}",
                    "key": "session",
                    "auid": "4294967295",
                    "login_user": "unset",
                    "process": "systemd-update-utmp",
                    "exe": "/lib/systemd/systemd-update-utmp",
                    "target_path": "/var/log/wtmp",
                    "raw_payload": f"type=SYSCALL msg=audit({t_logout2.timestamp():.3f}:9006): auid=4294967295 pid=8888 exe=\"/lib/systemd/systemd-update-utmp\" name=\"/var/log/wtmp\"",
                },
            ],
        )

        # Push 1 with empty who -u -> zero_streak=1 -> MUST stay active until confirmed by 2nd push
        db.record_user_audit_sessions(10, audit_events=[], log_lines=[], active_sessions=[])
        mid = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        self.assertEqual(mid["status"], "online")
        self.assertEqual(sum(1 for s in mid["sessions"] if s["is_active"]), 2)

        # Push 2 with empty who -u -> zero_streak=2 -> closes BOTH sessions with real wtmp epochs (not fabricated now)
        db.record_user_audit_sessions(10, audit_events=[], log_lines=[], active_sessions=[])
        after = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        self.assertEqual(after["username"], "mannan")
        self.assertEqual(after["status"], "offline")
        self.assertEqual(after["session_count"], 2)
        self.assertEqual(sum(1 for s in after["sessions"] if s["is_active"]), 0)

        # Verify timestamps match real recorded wtmp close epochs (~T-15h and ~T-16h), not login2 (T-17h) or now
        sess_by_login = sorted(after["sessions"], key=lambda s: s["login_time"])
        out1 = db._parse_db_dt(sess_by_login[0]["logout_time"])
        out2 = db._parse_db_dt(sess_by_login[1]["logout_time"])
        self.assertIsNotNone(out1)
        self.assertIsNotNone(out2)
        self.assertLess(abs((out1 - t_logout1).total_seconds()), 2.0)
        self.assertLess(abs((out2 - t_logout2).total_seconds()), 2.0)

        # Verify open session with NO wtmp/utmp close event stays "still active" even after 3 empty who -u pushes
        t_ghost = now - timedelta(hours=2)
        db.record_user_audit_sessions(
            10,
            log_lines=[{"line": f"{t_ghost.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[3333]: pam_unix(sshd:session): session opened for user ghostuser(uid=1002) by (uid=0)"}],
            active_sessions=[{"user": "ghostuser", "tty": "pts/2", "ip": "10.0.0.5"}],
        )
        for _ in range(3):
            db.record_user_audit_sessions(10, audit_events=[], log_lines=[], active_sessions=[])
        res_ghost = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"]
        ghost = next(u for u in res_ghost if u["username"] == "ghostuser")
        self.assertEqual(ghost["status"], "online")
        self.assertIsNone(ghost["sessions"][0]["logout_time"])
        self.assertTrue(ghost["sessions"][0]["is_active"])

        # Verify very fresh login (<45s) is not prematurely checked even if who -u is empty
        t_fresh = now - timedelta(seconds=10)
        db.record_user_audit_sessions(
            10,
            log_lines=[{"line": f"{t_fresh.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[4444]: pam_unix(sshd:session): session opened for user freshuser(uid=1003) by (uid=0)"}],
            active_sessions=[],
        )
        db.record_user_audit_sessions(
            10,
            audit_events=[
                {
                    "serial": "9010",
                    "epoch": f"{t_fresh.timestamp() + 4.0:.3f}",
                    "key": "session",
                    "auid": "4294967295",
                    "login_user": "unset",
                    "exe": "/usr/sbin/sshd",
                    "target_path": "/var/log/wtmp",
                }
            ],
            log_lines=[],
            active_sessions=[],
        )
        res_fresh = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"]
        fresh = next(u for u in res_fresh if u["username"] == "freshuser")
        self.assertEqual(fresh["status"], "online")
        self.assertIsNone(fresh["sessions"][0]["logout_time"])

    def test_t13_sssd_domain_uids_raw_path_and_non_destructive_backfill(self):
        """Accept AD/SSSD human UIDs (>= 65534), reject nobody(65534), capture raw_audit path, and isolate reconcile errors."""
        now = datetime.now(timezone.utc)
        t_open = now - timedelta(minutes=20)
        t_close = now - timedelta(minutes=5)

        # 1. Exact production format from server 58 (`sangamanath.b`, uid=1742601114) must open & close cleanly
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_open.strftime('%Y-%m-%dT%H:%M:%SZ')} jaidcplapisrv01 sshd[3939173]: Accepted password for sangamanath.b from 10.10.10.30 port 50528 ssh2"},
                {"line": f"{t_open.strftime('%Y-%m-%dT%H:%M:%SZ')} jaidcplapisrv01 sshd[3939173]: pam_unix(sshd:session): session opened for user sangamanath.b(uid=1742601114) by (uid=0)"},
            ],
        )
        res1 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        sang = next((u for u in res1["users"] if u["username"] == "sangamanath.b"), None)
        self.assertIsNotNone(sang)
        self.assertEqual(sang["status"], "online")
        self.assertEqual(sang["auid"], "1742601114")
        self.assertEqual(sang["sessions"][0]["source_ip"], "10.10.10.30")

        # Close via auditd USER_END with acct="(unknown)" fallback to username + SSSD auid=1742601114
        db.record_user_audit_sessions(
            10,
            audit_events=[
                {
                    "serial": "9101",
                    "epoch": f"{t_close.timestamp():.3f}",
                    "record_type": "USER_END",
                    "auid": "1742601114",
                    "acct": "(unknown)",
                    "username": "sangamanath.b",
                    "exe": "/usr/sbin/sshd",
                    "terminal": "sshd",
                    "pid": "3939173",
                    "line": f'type=USER_END msg=audit({t_close.timestamp():.3f}:9101): pid=3939173 auid=1742601114 msg=\'op=PAM:session_close acct="(unknown)" exe="/usr/sbin/sshd" terminal=sshd res=success\'',
                }
            ],
        )
        res2 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        sang2 = next(u for u in res2["users"] if u["username"] == "sangamanath.b")
        self.assertEqual(sang2["status"], "offline")
        self.assertIsNotNone(sang2["summary_logout_time"])

        # 2. nobody (65534) & unset (4294967295) must STILL remain rejected
        self.assertFalse(db._is_human_login_identity("nobody", "65534"))
        self.assertFalse(db._is_human_login_identity("someuser", "65534"))
        self.assertFalse(db._is_human_login_identity("someuser", "4294967295"))
        self.assertTrue(db._is_human_login_identity("vinay.s", "1742601324"))

        # 3. record_raw_audit_events must persist agent's "path" field into target_path
        db.record_raw_audit_events(
            10,
            [
                {
                    "serial": "9102",
                    "epoch": f"{now.timestamp():.3f}",
                    "key": "session",
                    "auid": "1742601114",
                    "username": "sangamanath.b",
                    "exe": "/usr/sbin/sshd",
                    "path": "/var/log/wtmp",
                    "line": f'type=SYSCALL msg=audit({now.timestamp():.3f}:9102): auid=1742601114 exe="/usr/sbin/sshd" key="session"',
                }
            ],
        )
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT target_path FROM raw_audit_events WHERE server_id = 10 AND audit_serial = '9102';")
                tp = cur.fetchone()
                self.assertEqual(tp["target_path"] if isinstance(tp, dict) else tp[0], "/var/log/wtmp")

        # 4. Non-destructive v5 migration must preserve existing rows and backfill SSSD logs from pushed_logs
        t_push = now - timedelta(minutes=12)
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO pushed_logs (server_id, source, log_type, message, created_at) VALUES (10, 'systemd/journal', 'os', %s, %s);",
                    (
                        f"{t_push.strftime('%Y-%m-%dT%H:%M:%SZ')} jaidcplapisrv01 sshd[881122]: pam_unix(sshd:session): session opened for user sujit.p(uid=1742601257) by (uid=0)",
                        t_push.strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )
                cur.execute("INSERT OR IGNORE INTO schema_migrations (version) VALUES ('20261208_user_audit_sessions_human_clean_v4');")
                cur.execute("DELETE FROM schema_migrations WHERE version = '20261209_user_audit_sessions_sssd_uid_backfill_v5';")
            conn.commit()
        db.init_db(run_heavy_migrations=True)
        res3 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        unames = {u["username"] for u in res3["users"]}
        self.assertIn("sangamanath.b", unames)
        self.assertIn("sujit.p", unames)

        # 5. Failure in _reconcile_utmp_closes_with_who must NOT lose an open session INSERT
        with patch.object(db, "_reconcile_utmp_closes_with_who", side_effect=RuntimeError("reconcile transient error")):
            db.record_user_audit_sessions(
                10,
                log_lines=[
                    {"line": f"{(now - timedelta(minutes=1)).strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[776655]: pam_unix(sshd:session): session opened for user vinay.s(uid=1742601324) by (uid=0)"}
                ],
                active_sessions=[],
            )
        res4 = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertIn("vinay.s", {u["username"] for u in res4["users"]})

    def test_t14_syslog_replay_prevention_v6_repair_and_actor_correlation(self):
        """Old syslog auth lines keep real dates, v6 cleans duplicate replays, unrelated bash/Accepted never blame vinay, and agent seeks to EOF."""
        import importlib.util

        now = datetime.now(timezone.utc)
        t_old = now - timedelta(days=6)
        sys_old = f"{t_old:%b} {t_old.day:2d} {t_old:%H:%M:%S}"

        # 1. Old syslog line replayed today with sibling +0530 offset must retain its historical calendar day (not appear in 3d view)
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{sys_old} ubuntu-DEV sshd[2921294]: pam_unix(sshd:session): session opened for user vinay(uid=1004) by (uid=0)"},
                {"line": f"{now.strftime('%Y-%m-%dT%H:%M:%S')}+0530 ubuntu-DEV cron[111]: pam_unix(cron:session): session closed for user root"},
            ],
        )
        res_3d = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertNotIn("vinay", {u["username"] for u in res_3d["users"]})
        res_30d = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=30d").json()
        self.assertIn("vinay", {u["username"] for u in res_30d["users"]})

        # 2. v6 repair migration removes bogus today-stamped duplicate syslog replay while preserving valid sessions
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO user_audit_sessions (server_id, username, audit_session_id, event_source, login_time, status, raw_open_event) "
                    "VALUES (10, 'vinay', 'pid:2921294', 'pam_auth_log', %s, 'online', %s);",
                    (
                        now.strftime("%Y-%m-%d %H:%M:%S"),
                        f"{sys_old} ubuntu-DEV sshd[2921294]: pam_unix(sshd:session): session opened for user vinay(uid=1004) by (uid=0)",
                    ),
                )
                cur.execute("INSERT OR IGNORE INTO schema_migrations (version) VALUES ('20261208_user_audit_sessions_human_clean_v4');")
                cur.execute("INSERT OR IGNORE INTO schema_migrations (version) VALUES ('20261209_user_audit_sessions_sssd_uid_backfill_v5');")
                cur.execute("DELETE FROM schema_migrations WHERE version = '20261209_user_audit_sessions_syslog_ts_fix_v6';")
            conn.commit()
        db.init_db(run_heavy_migrations=True)
        res_3d_after = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()
        self.assertNotIn("vinay", {u["username"] for u in res_3d_after["users"]})
        res_30d_after = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=30d").json()
        self.assertEqual(len([u for u in res_30d_after["users"] if u["username"] == "vinay"][0]["sessions"]), 1)

        # 3. Unrelated /home/vinay/.bash_history and historical Accepted line must NEVER misattribute useradd/passwd to vinay
        app_mod._last_known_server_user.clear()
        alerts_caught = []
        t_cur = f"{now:%b} {now.day:2d} {now:%H:%M:%S}"
        with patch.object(app_mod, "_create_alert_dedup", side_effect=lambda s, at, sev, ti, msg: alerts_caught.append((at, ti, msg))), \
             patch.object(app_mod, "_is_rule_enabled", return_value=True):
            app_mod._check_sudo_misuse(10, {
                "log_lines": [
                    f"{sys_old} ubuntu-DEV sshd[2921294]: Accepted password for vinay from 192.168.10.179 port 50001 ssh2",
                    f"{t_cur} ubuntu-DEV useradd[4014150]: new group: name=sarvesh, GID=1008",
                    f"{t_cur} ubuntu-DEV passwd[4014294]: pam_unix(passwd:chauthtok): password changed for sarvesh",
                ],
                "commands": [{"user": "vinay", "command": "ls -la /tmp"}],
                "sudo_events": [],
                "audit_events": [
                    {"serial": 5001, "epoch": now.timestamp(), "key": "identity", "auid": "1005", "username": "mannan", "pid": "4014150", "comm": "useradd", "exe": "/usr/sbin/useradd", "line": f'type=SYSCALL msg=audit({now.timestamp():.3f}:5001): pid=4014150 auid=1005 comm="useradd" exe="/usr/sbin/useradd" key="identity"'},
                ],
                "active_sessions": [
                    {"user": "mannan", "tty": "pts/0", "ip": "192.168.10.179"},
                    {"user": "sarvesh", "tty": "pts/2", "ip": "192.168.10.179"},
                ],
            })
        self.assertTrue(len(alerts_caught) >= 1)
        for _, ti, msg in alerts_caught:
            self.assertNotIn("vinay", f"{ti} {msg}".lower())
            self.assertIn("mannan", f"{ti} {msg}".lower())

        # 4. Stale (>15m old) syslog command lines on live HTTP push must be ignored cleanly
        app_mod._last_known_server_user.clear()
        alerts_stale = []
        t_stale_dt = now - timedelta(hours=2)
        t_stale_str = f"{t_stale_dt:%b} {t_stale_dt.day:2d} {t_stale_dt:%H:%M:%S}"
        with patch.object(app_mod, "_create_alert_dedup", side_effect=lambda s, at, sev, ti, msg: alerts_stale.append((at, ti, msg))), \
             patch.object(app_mod, "_is_rule_enabled", return_value=True):
            app_mod._check_sudo_misuse(10, {
                "_live_http_push": True,
                "tz_offset_seconds": 0,
                "log_lines": [
                    f"{t_stale_str} ubuntu-DEV useradd[4014150]: new group: name=sarvesh, GID=1008",
                    f"{t_stale_str} ubuntu-DEV passwd[4014294]: pam_unix(passwd:chauthtok): password changed for sarvesh",
                ],
                "commands": [],
                "sudo_events": [],
                "audit_events": [],
            })
        self.assertEqual(alerts_stale, [])

        # 5. Built agent-2.2.2 seeks to EOF on first run for bash_history & auth.log and deduplicates journalctl -n 35
        agent_path = Path("static/agents/agent-2.2.2.py")
        spec = importlib.util.spec_from_file_location("agent_222_mod", str(agent_path))
        ag_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ag_mod)

        hist_dir = self.tmpdir / "home" / "vinay"
        hist_dir.mkdir(parents=True)
        hist_file = hist_dir / ".bash_history"
        hist_file.write_text("old_cmd_1\nold_cmd_2\n", encoding="utf-8")
        auth_file = self.tmpdir / "auth.log"
        auth_file.write_text(f"{sys_old} host sshd[1]: session opened for user vinay(uid=1004)\n", encoding="utf-8")

        ag_mod.bash_positions.clear()
        ag_mod.log_positions.clear()
        ag_mod._journal_primed.clear()
        ag_mod._journal_seen.clear()
        ag_mod.discovered_paths = {str(auth_file): "os", "systemd/journal": "os"}

        _orig_exists = os.path.exists
        j_out_1 = "2026-12-09T11:00:00+0530 host sshd[10]: Accepted password for mannan from 10.0.0.1 port 1 ssh2\n"
        j_out_2 = j_out_1 + "2026-12-09T11:01:00+0530 host sshd[11]: session opened for user mannan(uid=1005) by (uid=0)\n"
        with patch.object(ag_mod.glob, "glob", return_value=[str(hist_file)]), \
             patch.object(ag_mod.os.path, "exists", side_effect=lambda p: (False if str(p) == "/root/.bash_history" else _orig_exists(p))), \
             patch.object(ag_mod.subprocess, "check_output", return_value=j_out_1.encode("utf-8")):
            self.assertEqual(ag_mod.get_bash_commands(), [])
            self.assertEqual(ag_mod.get_new_log_lines(), [])

            # Append real new lines; only new lines must be collected
            with open(auth_file, "a", encoding="utf-8") as af:
                af.write(f"{t_cur} host sshd[22]: session opened for user mannan(uid=1005) by (uid=0)\n")
            new_logs = ag_mod.get_new_log_lines()
            self.assertEqual(len(new_logs), 1)
            self.assertIn("mannan", new_logs[0]["line"])

        with patch.object(ag_mod.subprocess, "check_output", return_value=j_out_2.encode("utf-8")):
            new_j = ag_mod.get_new_log_lines()
            self.assertEqual(len(new_j), 1)
            self.assertIn("uid=1005", new_j[0]["line"])

    def test_t15_timeout_disconnect_logind_and_who_absent_fallback(self):
        """Close timed-out/PID-only SSH drops, enrich systemd-logind IDs, and fall back to who -u absence after >=90s."""
        now = datetime.now(timezone.utc)
        t_in1 = (now - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_in2 = (now - timedelta(minutes=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_in3 = (now - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_out1 = (now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_out2 = (now - timedelta(minutes=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_out3 = (now - timedelta(minutes=6)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. Three SSH sessions:
        # - pid 5001 closed via Timeout, client not responding from user
        # - pid 5002 closed via PID-only Connection reset (preauth must be ignored!)
        # - pid 5003 enriched via systemd-logind New session 37181 and closed via Session 37181 logged out
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_in1} jaidcplapisrv01 sshd[5001]: Accepted password for mannan.shariff from 10.10.10.29 port 51001 ssh2"},
                {"line": f"{t_in1} jaidcplapisrv01 sshd[5001]: pam_unix(sshd:session): session opened for user mannan.shariff(uid=1742601308) by (uid=0)"},
                {"line": f"{t_in2} jaidcplapisrv01 sshd[5002]: Accepted password for mannan.shariff from 10.10.10.30 port 51002 ssh2"},
                {"line": f"{t_in2} jaidcplapisrv01 sshd[5002]: pam_unix(sshd:session): session opened for user mannan.shariff(uid=1742601308) by (uid=0)"},
                {"line": f"{t_in3} jaidcplapisrv01 sshd[5003]: Accepted password for mannan.shariff from 10.10.10.24 port 51003 ssh2"},
                {"line": f"{t_in3} jaidcplapisrv01 sshd[5003]: pam_unix(sshd:session): session opened for user mannan.shariff(uid=1742601308) by (uid=0)"},
                {"line": f"{t_in3} jaidcplapisrv01 systemd-logind[1220]: New session 37181 of user mannan.shariff."},
            ],
        )

        # Pre-auth drop with unrelated PID must NOT close anything
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_out1} jaidcplapisrv01 sshd[5002]: Connection closed by authenticating user admin 203.0.113.5 port 9999 [preauth]"},
                {"line": f"{t_out1} jaidcplapisrv01 sshd[5999]: Connection reset by 203.0.113.9 port 2222 [preauth]"},
            ],
        )
        mid = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        self.assertEqual(sum(1 for s in mid["sessions"] if s["is_active"]), 3)

        # Apply Timeout + PID-only reset + logind logged out
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_out1} jaidcplapisrv01 sshd[5001]: Timeout, client not responding from user mannan.shariff 10.10.10.29 port 51001"},
                {"line": f"{t_out2} jaidcplapisrv01 sshd[5002]: Connection reset by 10.10.10.30 port 51002"},
                {"line": f"{t_out3} jaidcplapisrv01 systemd-logind[1220]: Session 37181 logged out. Waiting for processes to exit."},
            ],
        )
        after_logs = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"][0]
        self.assertEqual(after_logs["status"], "offline")
        self.assertEqual(sum(1 for s in after_logs["sessions"] if s["is_active"]), 0)

        # 2. Per-IP and whole-user `who -u` absent fallback after >=3 pushes across >=90s when close event was missed
        db._WHO_OFFLINE_STATE.clear()
        t_ip1 = (now - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_ip2 = (now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        db.record_user_audit_sessions(
            10,
            log_lines=[
                {"line": f"{t_ip1} host sshd[6101]: Accepted password for prajwal from 10.10.10.29 port 4001 ssh2"},
                {"line": f"{t_ip1} host sshd[6101]: pam_unix(sshd:session): session opened for user prajwal(uid=1010) by (uid=0)"},
                {"line": f"{t_ip2} host sshd[6102]: Accepted password for prajwal from 10.10.10.24 port 4002 ssh2"},
                {"line": f"{t_ip2} host sshd[6102]: pam_unix(sshd:session): session opened for user prajwal(uid=1010) by (uid=0)"},
            ],
            active_sessions=[
                {"user": "prajwal", "tty": "pts/0", "ip": "10.10.10.29"},
                {"user": "prajwal", "tty": "pts/1", "ip": "10.10.10.24"},
            ],
        )

        # 10.10.10.29 vanishes from who -u while 10.10.10.24 stays online across t=0s, +40s, +95s
        t0 = time.time()
        with patch.object(db.time, "time", side_effect=[t0, t0 + 40.0, t0 + 95.0]):
            for _ in range(3):
                db.record_user_audit_sessions(
                    10, audit_events=[], log_lines=[],
                    active_sessions=[{"user": "prajwal", "tty": "pts/1", "ip": "10.10.10.24"}],
                )
        res_ip = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"]
        prajwal = next(u for u in res_ip if u["username"] == "prajwal")
        self.assertEqual(prajwal["status"], "online")
        by_ip = {s["source_ip"]: s for s in prajwal["sessions"]}
        self.assertFalse(by_ip["10.10.10.29"]["is_active"])
        self.assertTrue(by_ip["10.10.10.24"]["is_active"])

        # Now 10.10.10.24 also vanishes from who -u across >=90s -> prajwal flips completely OFFLINE
        t1 = t0 + 200.0
        with patch.object(db.time, "time", side_effect=[t1, t1 + 45.0, t1 + 95.0]):
            for _ in range(3):
                db.record_user_audit_sessions(10, audit_events=[], log_lines=[], active_sessions=[])
        res_off = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"]
        prajwal_off = next(u for u in res_off if u["username"] == "prajwal")
        self.assertEqual(prajwal_off["status"], "offline")
        self.assertEqual(sum(1 for s in prajwal_off["sessions"] if s["is_active"]), 0)

        # 3. Missed pushed_logs close recovery closes with real syslog time instead of who_absent time
        db._WHO_OFFLINE_STATE.clear()
        t_rec_in = (now - timedelta(minutes=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
        t_rec_out = now - timedelta(minutes=12)
        db.record_user_audit_sessions(
            10,
            log_lines=[{"line": f"{t_rec_in} host sshd[7788]: pam_unix(sshd:session): session opened for user recoveruser(uid=1011) by (uid=0)"}],
        )
        with self._get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO pushed_logs (server_id, source, log_type, message, created_at) VALUES (10, '/var/log/auth.log', 'os', %s, %s);",
                    (
                        f"{t_rec_out.strftime('%Y-%m-%dT%H:%M:%SZ')} host sshd[7788]: Timeout, client not responding from user recoveruser 10.10.10.50 port 51234",
                        t_rec_out.strftime("%Y-%m-%d %H:%M:%S"),
                    ),
                )
                conn.commit()
        for _ in range(2):
            db.record_user_audit_sessions(10, audit_events=[], log_lines=[], active_sessions=[])
        res_rec = _call_asgi(app_mod.app, "GET", "/api/servers/10/user-audit?range=3d").json()["users"]
        rec_u = next(u for u in res_rec if u["username"] == "recoveruser")
        self.assertEqual(rec_u["status"], "offline")
        rec_out_dt = db._parse_db_dt(rec_u["sessions"][0]["logout_time"])
        self.assertLess(abs((rec_out_dt - t_rec_out).total_seconds()), 2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
