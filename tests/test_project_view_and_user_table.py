import asyncio
import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch
from starlette.requests import Request

os.environ["TESTING"] = "1"
os.environ["SECRET_KEY"] = "test-secret-key-32-chars-long-abc"
os.environ["DB_PASSWORD"] = "testpassword"

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import app as app_module
import database as db


def _run_async(coro):
    if hasattr(coro, "__await__") or hasattr(coro, "send"):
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
    return coro


def _make_request(path="/", method="GET", session=None, query_string=b""):
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": query_string,
        "headers": [(b"host", b"localhost:8001")],
        "client": ("127.0.0.1", 50000),
        "session": session if session is not None else {},
    }
    return Request(scope)


class TestProjectViewAndUserTable(unittest.TestCase):
    SAMPLE_PROJECTS = [
        {"id": 1, "name": "Unassigned", "is_default": True, "server_count": 1, "app_count": 0},
        {"id": 2, "name": "JVVNL", "is_default": False, "server_count": 15, "app_count": 6},
        {"id": 3, "name": "JDVVNL", "is_default": False, "server_count": 4, "app_count": 1},
    ]

    def test_select_project_redirects_to_assets_for_authorized_users(self):
        admin_user = {"id": 1, "username": "admin", "role": "superuser", "is_admin": True}
        req_admin = _make_request("/api/projects/select/2", "POST", session={"user_id": 1, "username": "admin"})
        with patch.object(app_module, "get_session_user", return_value=admin_user), \
             patch.object(app_module, "is_admin_user", return_value=True), \
             patch.object(db, "get_project_by_id", return_value={"id": 2, "name": "JVVNL"}), \
             patch.object(db, "log_audit"):
            res = _run_async(app_module.api_select_project(2, req_admin))
        self.assertTrue(res["ok"])
        self.assertEqual(res["redirect"], "/assets")
        self.assertEqual(req_admin.session["project_id"], 2)

        scoped_user = {"id": 12, "username": "vinay", "role": "normal", "is_admin": False}
        req_scoped = _make_request("/api/projects/select/2", "POST", session={"user_id": 12, "username": "vinay"})
        with patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]), \
             patch.object(db, "get_project_by_id", return_value={"id": 2, "name": "JVVNL"}), \
             patch.object(db, "log_audit"):
            res_ok = _run_async(app_module.api_select_project(2, req_scoped))
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["redirect"], "/assets")

    def test_scoped_user_blocked_from_selecting_or_seeing_unassigned_project(self):
        scoped_user = {"id": 12, "username": "vinay", "role": "normal", "is_admin": False}

        def _fake_get_projects(allowed_project_ids=None):
            if allowed_project_ids is None:
                return list(self.SAMPLE_PROJECTS)
            allowed = {allowed_project_ids} if isinstance(allowed_project_ids, int) else set(allowed_project_ids)
            return [p for p in self.SAMPLE_PROJECTS if p["id"] in allowed]

        # 1. /api/projects filters strictly to [2] (Unassigned=1 & JDVVNL=3 never appear)
        req_api = _make_request("/api/projects", "GET", session={"user_id": 12, "project_id": 2})
        with patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]), \
             patch.object(db, "get_projects", side_effect=_fake_get_projects):
            res_list = _run_async(app_module.api_get_projects(req_api))
        self.assertEqual([p["name"] for p in res_list], ["JVVNL"])

        # 2. /projects/select and /projects HTML views pass ONLY authorized projects
        for path, fn in (("/projects/select", app_module.view_projects_select), ("/projects", app_module.projects_page)):
            req_page = _make_request(path, "GET", session={"user_id": 12})
            with patch.object(app_module, "get_session_user", return_value=scoped_user), \
                 patch.object(app_module, "is_admin_user", return_value=False), \
                 patch.object(db, "get_user_allowed_project_ids", return_value=[2]), \
                 patch.object(db, "get_projects", side_effect=_fake_get_projects):
                resp = _run_async(fn(req_page))
            body = resp.body.decode("utf-8")
            self.assertIn("JVVNL", body)
            self.assertNotIn('"Unassigned"', body)
            self.assertNotIn('"JDVVNL"', body)

        # 3. Direct POST to select Unassigned (id=1) returns 403 and does not overwrite session
        req_deny = _make_request("/api/projects/select/1", "POST", session={"user_id": 12, "project_id": 2})
        with patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]):
            res_deny = _run_async(app_module.api_select_project(1, req_deny))
        self.assertEqual(res_deny.status_code, 403)
        self.assertEqual(req_deny.session["project_id"], 2)

        # 4. Direct GET /projects/1 redirects with access_denied instead of opening Unassigned
        req_detail_deny = _make_request("/projects/1", "GET", session={"user_id": 12})
        with patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]):
            res_redir = _run_async(app_module.project_detail_page(req_detail_deny, 1))
        self.assertEqual(res_redir.status_code, 302)
        self.assertEqual(res_redir.headers["location"], "/assets?error=access_denied")

        # 5. Direct GET /projects/2 redirects authorized user to /assets?project_id=2
        req_detail_ok = _make_request("/projects/2", "GET", session={"user_id": 12})
        with patch.object(app_module, "get_session_user", return_value=scoped_user), \
             patch.object(app_module, "is_admin_user", return_value=False), \
             patch.object(db, "get_user_allowed_project_ids", return_value=[2]):
            res_ok = _run_async(app_module.project_detail_page(req_detail_ok, 2))
        self.assertEqual(res_ok.status_code, 302)
        self.assertEqual(res_ok.headers["location"], "/assets?project_id=2")

    def test_templates_redirect_to_assets_and_show_username(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        with open(os.path.join(root, "templates", "project_select.html"), "r", encoding="utf-8") as f:
            ps_src = f.read()
        self.assertIn("res.redirect || '/assets'", ps_src)
        self.assertIn("window.location.href = `/assets?project_id=${projectId}`", ps_src)

        with open(os.path.join(root, "templates", "projects.html"), "r", encoding="utf-8") as f:
            pr_src = f.read()
        self.assertIn("res.redirect || '/assets'", pr_src)
        self.assertIn("window.location.href = `/assets?project_id=${projectId}`", pr_src)
        self.assertIn("IS_ADMIN", pr_src)

        with open(os.path.join(root, "templates", "base.html"), "r", encoding="utf-8") as f:
            base_src = f.read()
        self.assertIn("active in ('assets', 'servers')", base_src)
        self.assertIn("res.redirect || '/assets'", base_src)

        with open(os.path.join(root, "templates", "user_management.html"), "r", encoding="utf-8") as f:
            um_src = f.read()
        self.assertIn("USER / USERNAME / EMAIL", um_src)
        self.assertIn("@${safeUsername}", um_src)

    def test_apps_strict_project_isolation_in_project_mode(self):
        admin_user = {"id": 1, "username": "admin", "role": "superuser", "is_admin": True}
        sample_apps = [
            {"id": 10, "name": "BESCOM-HES WEB", "project_id": 1, "status": "UP"},
            {"id": 20, "name": "BESCOM-MDM-WEB", "project_id": 2, "status": "UP"},
            {"id": 30, "name": "JVVNL-NCMS", "project_id": 3, "status": "TROUBLE"},
        ]
        seen_calls = []

        def _fake_get_apps(project_id=None, status_filter=None):
            seen_calls.append((project_id, status_filter))
            if project_id is None:
                return list(sample_apps)
            allowed = {project_id} if isinstance(project_id, int) else set(project_id)
            return [a for a in sample_apps if a["project_id"] in allowed]

        app_module._apps_cache.clear()
        try:
            # 1. Admin in Project Mode requesting /api/apps?status=all gets ONLY project 2 apps
            req_pm = _make_request("/api/apps", "GET", session={"user_id": 1, "project_id": 2}, query_string=b"status=all")
            with patch.object(app_module, "get_session_user", return_value=admin_user), \
                 patch.object(app_module, "is_admin_user", return_value=True), \
                 patch.object(db, "get_applications", side_effect=_fake_get_apps):
                res_pm = asyncio.run(app_module.api_get_apps(req_pm, status="all"))
            self.assertEqual([a["name"] for a in res_pm], ["BESCOM-MDM-WEB"])
            self.assertEqual(seen_calls[-1], (2, "all"))

            # 2. Explicit ?all=true still bypasses project scope for admins (projects overview)
            req_all = _make_request("/api/apps", "GET", session={"user_id": 1, "project_id": 2}, query_string=b"all=true&status=all")
            with patch.object(app_module, "get_session_user", return_value=admin_user), \
                 patch.object(app_module, "is_admin_user", return_value=True), \
                 patch.object(db, "get_applications", side_effect=_fake_get_apps):
                res_all = asyncio.run(app_module.api_get_apps(req_all, status="all"))
            self.assertEqual(len(res_all), 3)
            self.assertEqual(seen_calls[-1], (None, "all"))

            # 3. status=all_including_pending still returns all for admins
            req_pend = _make_request("/api/apps", "GET", session={"user_id": 1, "project_id": 2}, query_string=b"status=all_including_pending")
            with patch.object(app_module, "get_session_user", return_value=admin_user), \
                 patch.object(app_module, "is_admin_user", return_value=True), \
                 patch.object(db, "get_applications", side_effect=_fake_get_apps):
                res_pend = asyncio.run(app_module.api_get_apps(req_pend, status="all_including_pending"))
            self.assertEqual(len(res_pend), 3)
            self.assertEqual(seen_calls[-1], (None, "all_including_pending"))

            # 4. Switching / exiting projects invalidates _apps_cache
            self.assertTrue(len(app_module._apps_cache) > 0)
            req_exit = _make_request("/api/projects/exit", "POST", session={"user_id": 1, "project_id": 2})
            with patch.object(db, "log_audit"):
                _run_async(app_module.api_exit_project(req_exit))
            self.assertEqual(len(app_module._apps_cache), 0)
        finally:
            app_module._apps_cache.clear()

    def test_servers_and_counts_strict_project_isolation(self):
        sample_servers = [
            {"id": 1, "name": "mdm-web", "project_id": 2, "status": "online", "is_maintenance": False},
            {"id": 2, "name": "mdm-db", "project_id": 2, "status": "offline", "is_maintenance": False},
            {"id": 3, "name": "mdm-maint", "project_id": 2, "status": "online", "is_maintenance": True},
        ]
        app_module._servers_cache.clear()
        try:
            req = _make_request("/api/servers", "GET", session={"user_id": 1, "project_id": 2})
            with patch.object(app_module, "get_effective_project_id", return_value=2), \
                 patch.object(db, "get_servers", return_value=list(sample_servers)) as mock_get_servers, \
                 patch.object(db, "get_server_counts", return_value={"total": 3, "secure": 1, "warning": 1, "critical": 1}) as mock_counts:
                res = app_module.api_get_servers(req)
            mock_get_servers.assert_called_once_with(project_id=2)
            mock_counts.assert_called_once_with(project_id=2)
            self.assertEqual(len(res["servers"]), 3)
            self.assertEqual(res["counts"]["total"], 3)

            with patch.object(app_module, "get_effective_project_id", return_value=2), \
                 patch.object(db, "get_servers", return_value=list(sample_servers)), \
                 patch.object(db, "get_server_counts", return_value={"total": 3, "secure": 1, "warning": 1, "critical": 1}):
                res_off = app_module.api_get_servers(req, status="offline")
                res_on = app_module.api_get_servers(req, status="online")
                res_maint = app_module.api_get_servers(req, status="maintenance")
            self.assertEqual([s["name"] for s in res_off["servers"]], ["mdm-db"])
            self.assertEqual([s["name"] for s in res_on["servers"]], ["mdm-web"])
            self.assertEqual([s["name"] for s in res_maint["servers"]], ["mdm-maint"])
        finally:
            app_module._servers_cache.clear()

        # Verify db.get_server_counts(project_id=2) applies project filter SQL
        executed = []
        fake_cur = MagicMock()
        fake_cur.fetchone.side_effect = [{"total": 3}, {"critical": 1}, {"warning": 1}]
        fake_cur.execute.side_effect = lambda sql, params=None: executed.append((sql, params))
        fake_conn = MagicMock()
        fake_conn.cursor.return_value.__enter__.return_value = fake_cur
        with patch.object(db, "get_db_connection", return_value=fake_conn), \
             patch.object(db, "is_unassigned_project", return_value=False):
            counts = db.get_server_counts(project_id=2)
        self.assertEqual(counts, {"total": 3, "secure": 1, "warning": 1, "critical": 1})
        self.assertEqual(len(executed), 3)
        for sql, params in executed:
            self.assertIn("project_id = %s", sql)
            self.assertEqual(params, [2])

        # Verify db.get_dashboard_counts(project_id=2) scopes application_components and skips legacy_apps fallback
        dash_executed = []
        dash_cur = MagicMock()
        dash_cur.execute.side_effect = lambda sql, params=None: dash_executed.append((sql, params))
        dash_cur.fetchone.side_effect = [
            {"total_servers": 4, "down_servers": 1, "maint_servers": 0, "total_db": 1, "legacy_apps": 2},
            {"cnt": 1},
            {"cnt": 1},
            {"cnt": 0},
            {"total_alerts": 5, "unresolved_alerts": 2},
        ]
        dash_cur.fetchall.return_value = []
        dash_conn = MagicMock()
        dash_conn.cursor.return_value.__enter__.return_value = dash_cur
        with patch.object(db, "get_db_connection", return_value=dash_conn), \
             patch.object(db, "is_unassigned_project", return_value=False):
            dash_counts = db.get_dashboard_counts(project_id=2)
        self.assertEqual(dash_counts["total_apps"], 0)
        self.assertTrue(any("JOIN applications a ON a.id = ac.application_id" in sql and "a.project_id = %s" in sql for sql, _ in dash_executed))
        self.assertTrue(any("FROM applications WHERE status != 'PENDING_APPROVAL' AND project_id = %s" in sql for sql, _ in dash_executed))

    def test_templates_scope_dash_cache_and_pass_project_id(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "templates", "dashboard.html"), "r", encoding="utf-8") as f:
            dash_src = f.read()
        self.assertIn("const _dashScope = (typeof PROJECT_ID !== 'undefined' && PROJECT_ID !== null) ? `p_${PROJECT_ID}` : 'all';", dash_src)
        self.assertIn("soc_dash_counts_${_dashScope}", dash_src)
        self.assertIn("soc_dash_servers_${_dashScope}", dash_src)
        self.assertIn("soc_dash_apps_${_dashScope}", dash_src)
        self.assertIn("`/api/dashboard/counts${pidQuery}`", dash_src)
        self.assertIn("`/api/servers${pidQuery}`", dash_src)
        self.assertIn("`/api/apps${pidQuery}`", dash_src)

        with open(os.path.join(root, "templates", "apps.html"), "r", encoding="utf-8") as f:
            apps_src = f.read()
        self.assertIn("`&project_id=${encodeURIComponent(PROJECT_ID)}`", apps_src)
        self.assertIn("/api/apps?status=${encodeURIComponent(filter)}${pidParam}", apps_src)

        with open(os.path.join(root, "templates", "servers.html"), "r", encoding="utf-8") as f:
            srv_src = f.read()
        self.assertIn("params.set('project_id', PROJECT_ID);", srv_src)
        self.assertIn("const url = qs ? `/api/servers?${qs}` : `/api/servers`;", srv_src)


if __name__ == "__main__":
    unittest.main()
