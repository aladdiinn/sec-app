import json
import os
import sys
import types
import unittest
from unittest.mock import patch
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


if __name__ == "__main__":
    unittest.main()
