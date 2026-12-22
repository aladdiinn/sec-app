"""
Headless Browser UI Smoke Tests (Playwright) for BSMART SOC.

Starts an isolated local Uvicorn instance backed by a disposable SQLite DB (`TESTING=1`),
logs in via the real `/login` form, navigates core pages, verifies key UI assertions,
and asserts zero uncaught JS exceptions (`pageerror`) and zero HTTP >= 500 responses.
"""

import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key-32-chars-long-abc")
os.environ.setdefault("DB_PASSWORD", "testpassword")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import version

try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _launch_browser(p):
    """Launch Playwright Chromium cleanly (falls back to system Chrome/Edge on dev boxes)."""
    errors = []
    for kwargs in (
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ):
        try:
            return p.chromium.launch(**kwargs)
        except Exception as exc:
            errors.append(f"{kwargs}: {exc}")
    raise RuntimeError("No Chromium browser could be launched by Playwright: " + " | ".join(errors))


class _JsonAgg:
    """Minimal SQLite aggregate shim matching PostgreSQL json_agg for TESTING=1 UI smoke."""

    def __init__(self):
        self.items = []

    def step(self, val):
        if val is not None:
            try:
                self.items.append(json.loads(val) if isinstance(val, str) else val)
            except Exception:
                self.items.append(val)

    def finalize(self):
        return json.dumps(self.items) if self.items else None


def _json_build_object(*args):
    obj = {}
    for i in range(0, len(args) - 1, 2):
        obj[str(args[i])] = args[i + 1]
    return json.dumps(obj)


def _serve_test_app():
    """Child process entry point serving isolated app + disposable seeded SQLite DB."""
    db_file = os.environ["UI_SMOKE_DB_PATH"]
    port = int(os.environ["UI_SMOKE_PORT"])
    test_user = os.environ["UI_SMOKE_USER"]
    test_pass = os.environ["UI_SMOKE_PASS"]

    orig_connect = sqlite3.connect

    def _redirected_sqlite_connect(path, *args, **kwargs):
        kwargs.setdefault("check_same_thread", False)
        target = db_file if (isinstance(path, str) and os.path.basename(path) == "securepulse.db") else path
        conn = orig_connect(target, *args, **kwargs)
        conn.create_function("json_build_object", -1, _json_build_object)
        conn.create_aggregate("json_agg", 1, _JsonAgg)
        return conn

    sqlite3.connect = _redirected_sqlite_connect

    import bcrypt
    import uvicorn
    import database as db
    import app_siem_db
    import app as app_module

    # Provide SQLite-safe compatibility for app_siem_db queries using Postgres FILTER syntax
    def _sqlite_get_applications(conn, project_id=None, status_filter=None):
        with conn.cursor() as cur:
            cur.execute("SELECT id, name, primary_url, environment, description, status, project_id, created_by FROM applications;")
            rows = cur.fetchall() or []
            out = []
            for r in rows:
                d = dict(r)
                d.update({
                    "project_name": "Unassigned",
                    "total_components": 1,
                    "reporting_components": 1,
                    "components_ratio": "1/1",
                    "computed_status": "NORMAL",
                    "events_per_min": 1,
                    "open_incidents": 0,
                    "critical_incidents": 0,
                    "high_incidents": 0,
                    "medium_incidents": 0,
                    "low_incidents": 0,
                    "last_event_formatted": "just now",
                    "is_read": False,
                })
                out.append(d)
            return out

    app_siem_db.get_applications = _sqlite_get_applications

    db.init_db()
    conn = db.get_db_connection()
    try:
        app_siem_db.init_app_siem_schema(conn)
        with conn.cursor() as cur:
            pw_hash = bcrypt.hashpw(test_pass.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
            cur.execute(
                """
                INSERT OR IGNORE INTO users (username, email, hashed_password, role, full_name, is_admin, is_active, must_change_password)
                VALUES (?, ?, ?, 'superuser', 'UI Smoke Admin', 1, 1, 0);
                """,
                (test_user, f"{test_user}@smoke.local", pw_hash),
            )
            cur.execute("DELETE FROM servers;")
            cur.execute(
                """
                INSERT INTO servers (id, name, hostname, ip, ip_address, os_info, agent_token, status, severity, agent_version, update_status, exclude_from_autoupdate, approved_by, approved_at, last_seen)
                VALUES (1, 'smoke-srv-01', 'smoke-srv-01', '192.168.150.11', '192.168.150.11', 'Ubuntu 22.04 LTS', 'sp-smoke-tok', 'online', 'critical', '2.1.9', 'up_to_date', 0, 'ui_smoke_admin', datetime('now'), datetime('now'));
                """
            )
            cur.execute("DELETE FROM alerts;")
            cur.execute(
                """
                INSERT INTO alerts (server_id, alert_type, severity, title, message, status, is_resolved)
                VALUES (1, 'TEST_ALERT', 'critical', 'Smoke Critical Alert', 'Test incident for smoke UI', 'open', 0);
                """
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO applications (id, name, primary_url, environment, status, created_by)
                VALUES (1, 'Smoke Portal', 'https://portal.example.local/login', 'Production', 'RECEIVING', 'smoke');
                """
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO application_components (id, application_id, role, node_name, node_ip, token_hash, enrollment_token, status)
                VALUES (1, 1, 'web', 'smoke-web-1', '192.168.150.11', 'smoke-hash-1', 'smoke-tok-1', 'RECEIVING');
                """
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO application_components (id, application_id, role, node_name, node_ip, token_hash, enrollment_token, status)
                VALUES (2, 1, 'api', 'smoke-api-1', '192.168.150.12', 'smoke-hash-2', 'smoke-tok-2', 'RECEIVING');
                """
            )
        conn.commit()
    finally:
        conn.close()

    uvicorn.run(app_module.app, host="127.0.0.1", port=port, log_level="warning", server_header=False)


@unittest.skipUnless(
    HAS_PLAYWRIGHT or os.environ.get("PLAYWRIGHT_REQUIRED") == "1",
    "Playwright not installed (set PLAYWRIGHT_REQUIRED=1 in CI to enforce).",
)
class TestPlaywrightUISmoke(unittest.TestCase):
    server_proc = None
    server_log_fh = None
    server_log_path = None
    temp_dir = None
    base_url = None
    storage_state = None
    smoke_user = "ui_smoke_admin"
    smoke_pass = "SmokeTest!Pass2026"

    @classmethod
    def setUpClass(cls):
        if not HAS_PLAYWRIGHT:
            raise RuntimeError("PLAYWRIGHT_REQUIRED=1 is set, but `playwright` package is not installed.")
        cls.temp_dir = tempfile.mkdtemp(prefix="bsmart_ui_smoke_")
        db_path = os.path.join(cls.temp_dir, "smoke.db")
        port = _pick_free_port()
        cls.base_url = f"http://127.0.0.1:{port}"

        env = os.environ.copy()
        env["TESTING"] = "1"
        env["SECURE_COOKIES"] = "false"
        env["SECRET_KEY"] = "test-secret-key-32-chars-long-abc"
        env["DB_PASSWORD"] = "testpassword"
        env["UI_SMOKE_DB_PATH"] = db_path
        env["UI_SMOKE_PORT"] = str(port)
        env["UI_SMOKE_USER"] = cls.smoke_user
        env["UI_SMOKE_PASS"] = cls.smoke_pass

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cls.server_log_path = os.path.join(cls.temp_dir, "smoke_server.log")
        cls.server_log_fh = open(cls.server_log_path, "w", encoding="utf-8", errors="replace")
        cls.server_proc = subprocess.Popen(
            [sys.executable, "-c", "from tests.test_ui_smoke_playwright import _serve_test_app; _serve_test_app()"],
            cwd=repo_root,
            env=env,
            stdout=cls.server_log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )

        deadline = time.time() + 25.0
        ready = False
        last_err = None
        while time.time() < deadline:
            if cls.server_proc.poll() is not None:
                try:
                    cls.server_log_fh.flush()
                    with open(cls.server_log_path, "r", encoding="utf-8", errors="replace") as lf:
                        log_tail = lf.read()[-4000:]
                except Exception:
                    log_tail = ""
                raise RuntimeError(f"Smoke server exited early ({cls.server_proc.returncode}):\n{log_tail}")
            try:
                with urllib.request.urlopen(f"{cls.base_url}/api/version", timeout=1.5) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception as exc:
                last_err = exc
                time.sleep(0.25)

        if not ready:
            cls.tearDownClass()
            raise RuntimeError(f"Smoke server did not become ready in time: {last_err}")

        cls._pw = sync_playwright().start()
        cls.browser = _launch_browser(cls._pw)

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "browser", None):
            try:
                cls.browser.close()
            except Exception:
                pass
        if getattr(cls, "_pw", None):
            try:
                cls._pw.stop()
            except Exception:
                pass
        if cls.server_proc and cls.server_proc.poll() is None:
            cls.server_proc.terminate()
            try:
                cls.server_proc.wait(timeout=5)
            except Exception:
                cls.server_proc.kill()
        if getattr(cls, "server_log_fh", None):
            try:
                cls.server_log_fh.close()
            except Exception:
                pass
            cls.server_log_fh = None
        if cls.temp_dir and os.path.exists(cls.temp_dir):
            shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def _new_tracked_page(self, authenticated=True):
        ctx_kwargs = {"viewport": {"width": 1366, "height": 900}}
        if authenticated and self.__class__.storage_state:
            ctx_kwargs["storage_state"] = self.__class__.storage_state
        ctx = self.browser.new_context(**ctx_kwargs)
        page = ctx.new_page()
        page_errors = []
        server_500s = []
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on(
            "response",
            lambda r: server_500s.append(f"{r.status} {r.url}") if r.status >= 500 else None,
        )
        # Abort external CDNs cleanly so offline runners never stall page load
        page.route(
            "**/*",
            lambda route: route.continue_() if route.request.url.startswith(self.base_url) else route.abort(),
        )
        self.addCleanup(lambda: ctx.close())
        return ctx, page, page_errors, server_500s

    def _assert_clean_page(self, ctx, page, page_errors, server_500s, route_label):
        self.assertEqual(page_errors, [], f"Uncaught JS errors on {route_label}: {page_errors}")
        self.assertEqual(server_500s, [], f"HTTP >=500 API/asset errors on {route_label}: {server_500s}")
        ctx.close()

    def test_01_login_error_and_authenticated_dashboard(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=False)
        page.goto(f"{self.base_url}/login", wait_until="domcontentloaded", timeout=10000)
        page.locator("#username").wait_for(state="visible", timeout=5000)
        self.assertTrue(page.locator("#username").is_visible())
        self.assertTrue(page.locator("#password").is_visible())
        self.assertTrue(page.locator("#login-btn").is_visible())
        self.assertGreaterEqual(page.locator(".corp-app-badge animateTransform").count(), 1)
        fav_href = page.locator("head link[rel='icon']").first.get_attribute("href") or ""
        self.assertIn("favicon.svg", fav_href)
        fav_status = page.evaluate("async (u) => (await fetch(u)).status", fav_href)
        self.assertEqual(fav_status, 200)

        # Forgot? Sign-In & Account Help modal opens, copies support email, and closes cleanly
        page.click("#forgot-link")
        page.locator("#forgot-modal-backdrop.open").wait_for(state="visible", timeout=3000)
        modal_text = page.inner_text("#forgot-modal-backdrop")
        self.assertIn("team_cloudl1support@bcits.co.in", modal_text)
        self.assertIn("15 minutes after 5 failed login attempts", modal_text)
        page.click("#forgot-copy-btn")
        page.wait_for_function("() => document.getElementById('forgot-copy-txt')?.innerText.trim() === 'Copied'", timeout=2000)
        page.click("#forgot-close-btn")
        page.wait_for_function("() => !document.getElementById('forgot-modal-backdrop')?.classList.contains('open')", timeout=2000)

        # Invalid login displays inline error cleanly
        page.fill("#username", self.smoke_user)
        page.fill("#password", "WrongPass999!")
        page.click("#login-btn")
        page.locator("#login-error").wait_for(state="visible", timeout=5000)

        # Valid login authenticates and navigates to dashboard ('/' or '/dashboard')
        page.fill("#password", self.smoke_pass)
        page.click("#login-btn")
        page.wait_for_url(
            lambda u: u.rstrip("/") == self.base_url or "/dashboard" in u,
            wait_until="domcontentloaded",
            timeout=10000,
        )

        # Persist session cookies + localStorage for subsequent tests
        self.__class__.storage_state = ctx.storage_state()

        # Confirm seeded outdated agent renders 'Update avail' (not stale 'Up to date')
        page.wait_for_function("() => document.body.innerText.includes('smoke-srv-01')", timeout=10000)
        body_text = page.inner_text("body")
        self.assertIn("v2.1.9", body_text)
        self.assertIn("Update avail", body_text)
        self._assert_clean_page(ctx, page, errs, s500, "/login -> /dashboard")

    def test_02_assets_and_websites_pages_render_cleanly(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/servers", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.body.innerText.includes('smoke-srv-01')", timeout=10000)
        self.assertIn("Update avail", page.inner_text("body"))
        ctx3, page3, errs3, s500_3 = self._new_tracked_page(authenticated=True)
        page3.goto(f"{self.base_url}/servers/1", wait_until="domcontentloaded", timeout=10000)
        page3.wait_for_function("() => document.querySelectorAll('.stats-grid > .stat-card').length === 4", timeout=8000)
        srv_kpis = page3.evaluate(
            """() => Array.from(document.querySelectorAll('.stats-grid > .stat-card')).map(el => {
                const r = el.getBoundingClientRect();
                return { x: r.x, y: r.y, h: r.height };
            })"""
        )
        self.assertEqual(len(srv_kpis), 4)
        for box in srv_kpis[1:]:
            self.assertLess(abs(box["y"] - srv_kpis[0]["y"]), 4)
        self.assertTrue(srv_kpis[0]["x"] < srv_kpis[1]["x"] < srv_kpis[2]["x"] < srv_kpis[3]["x"])
        self.assertLessEqual(srv_kpis[0]["h"], 115)
        self._assert_clean_page(ctx3, page3, errs3, s500_3, "/servers/1")

        self._assert_clean_page(ctx, page, errs, s500, "/servers")

        ctx2, page2, errs2, s500_2 = self._new_tracked_page(authenticated=True)
        page2.goto(f"{self.base_url}/apps", wait_until="domcontentloaded", timeout=10000)
        page2.wait_for_function("() => document.body.innerText.includes('Smoke Portal')", timeout=10000)
        self._assert_clean_page(ctx2, page2, errs2, s500_2, "/apps")

    def test_03_reports_page_and_full_request_path_wrapping(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/reports", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.body.innerText.length > 50", timeout=8000)

        html_src = page.content()
        self.assertIn("overflow-wrap:anywhere", html_src)
        self.assertIn("word-break:break-all", html_src)

        rep_kpis = page.evaluate(
            """() => Array.from(document.querySelectorAll('#kpi-row > div')).map(el => {
                const r = el.getBoundingClientRect();
                return { x: r.x, y: r.y, h: r.height };
            })"""
        )
        self.assertEqual(len(rep_kpis), 4)
        for box in rep_kpis[1:]:
            self.assertLess(abs(box["y"] - rep_kpis[0]["y"]), 4)
        self.assertTrue(rep_kpis[0]["x"] < rep_kpis[1]["x"] < rep_kpis[2]["x"] < rep_kpis[3]["x"])

        apps_res = page.evaluate(
            """async () => {
                const res = await fetch('/api/applications');
                return { status: res.status, data: await res.json() };
            }"""
        )
        self.assertEqual(apps_res["status"], 200)
        self._assert_clean_page(ctx, page, errs, s500, "/reports")

    def test_04_settings_autoupdate_target_pending_and_save(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/settings", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function(
            "() => (document.getElementById('fleet-stat-total')?.innerText || '') !== '--'",
            timeout=10000,
        )

        badge_text = page.inner_text("#autoupdate-target-badge")
        self.assertIn(version.AGENT_VERSION, badge_text)
        self.assertEqual(page.inner_text("#fleet-stat-total").strip(), "1")
        self.assertEqual(page.inner_text("#fleet-stat-pending").strip(), "1")
        self.assertEqual(page.locator("#autoupdate_stage").count(), 0)
        self.assertEqual(page.locator("#autoupdate_window_start").count(), 0)

        with page.expect_response(lambda r: "/api/settings/autoupdate" in r.url and r.request.method == "POST") as resp_info:
            page.click("#btn-save-autoupdate")
        self.assertEqual(resp_info.value.status, 200)
        self._assert_clean_page(ctx, page, errs, s500, "/settings")

    def test_05_secondary_security_pages_load_without_errors(self):
        for route in ("/alerts", "/vulnerabilities", "/malware", "/rules", "/events", "/audit-log"):
            ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
            resp = page.goto(f"{self.base_url}{route}", wait_until="domcontentloaded", timeout=10000)
            self.assertIsNotNone(resp, f"No response for {route}")
            self.assertEqual(resp.status, 200, f"Expected 200 on {route}, got {resp.status}")
            page.wait_for_function("() => document.body && document.body.innerText.trim().length > 20", timeout=8000)
            if route == "/rules":
                light_bg = page.evaluate(
                    """() => {
                        document.documentElement.setAttribute('data-theme', 'light');
                        const box = document.querySelector('.det-panel-box');
                        return box ? getComputedStyle(box).backgroundColor : '';
                    }"""
                )
                self.assertNotEqual(light_bg, "rgb(15, 23, 42)")
                m = re.match(r"rgba?\((\d+),\s*(\d+),\s*(\d+)", light_bg)
                self.assertIsNotNone(m, f"Unexpected color: {light_bg}")
                self.assertGreaterEqual(int(m.group(1)), 230)
            self._assert_clean_page(ctx, page, errs, s500, route)

    def test_06_project_view_lands_on_assets_and_users_show_username(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)

        # 1. Selecting a project from Project View (/projects/select) navigates to Total Assets (/assets)
        page.goto(f"{self.base_url}/projects/select", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.querySelectorAll('.card[id^=\"proj-\"]').length >= 1", timeout=8000)
        page.locator(".card[id^='proj-']").first.click()
        page.wait_for_url(lambda u: "/assets" in u, wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.body.innerText.includes('smoke-srv-01')", timeout=10000)

        # 2. User Management directory displays @username alongside full_name and email
        page.goto(f"{self.base_url}/user-management", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function(
            f"() => document.body.innerText.includes('@{self.smoke_user}') && document.body.innerText.includes('UI Smoke Admin')",
            timeout=10000,
        )

        # 3. Threat Map splits Websites vs Assets, renders ONLY active open critical alert, zooms on click, and shows Location + detail panel
        page.goto(f"{self.base_url}/threat-map", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function(
            "() => document.getElementById('feed-section-websites') && document.getElementById('feed-section-assets') && document.body.innerText.includes('Smoke Critical Alert') && !document.body.innerText.includes('PROTECTED NODE')",
            timeout=10000,
        )
        page.locator(".threat-feed-item").first.click()
        page.wait_for_function(
            "() => { const p = document.getElementById('critical-alert-detail-panel'); return p && p.textContent.includes('Smoke Critical Alert') && p.textContent.includes('Location:') && p.textContent.includes('Evidence / Payload / Message:'); }",
            timeout=8000,
        )
        self._assert_clean_page(ctx, page, errs, s500, "/projects/select -> /assets & /user-management & /threat-map")

    def test_07_malware_monthly_schedule_and_log_monitor_paused_by_default(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)

        # 1. Malware Defense displays Once-a-Month (1st at 03:00 AM) schedule and select-all bulk close controls
        page.goto(f"{self.base_url}/malware", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function(
            "() => document.body && document.body.textContent.includes('Once a Month (1st at 03:00 AM)') && document.getElementById('chk-select-all-findings') && document.getElementById('btn-bulk-close-findings')",
            timeout=10000,
        )

        # 2. Log Monitor defaults to PAUSED live streaming so auto-polling does not consume resources unnecessarily
        page.goto(f"{self.base_url}/log-monitor", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function(
            "() => { const b = document.getElementById('btn-toggle-auto'); return b && !b.classList.contains('active') && b.textContent.includes('PAUSED'); }",
            timeout=10000,
        )
        self._assert_clean_page(ctx, page, errs, s500, "/malware & /log-monitor")

    def test_08_dashboard_layout_website_count_and_clicks(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/dashboard", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function(
            "() => document.body.innerText.includes('smoke-srv-01') && document.getElementById('sum-apps')?.innerText.trim() === '1'",
            timeout=10000,
        )

        # 1. Website count tracks applications (1), NOT application_components (2), and extra APPLICATIONS box is removed
        self.assertEqual(page.locator("#sum-app-nodes").count(), 0)
        self.assertEqual(page.inner_text("#sum-servers").strip(), "1")
        self.assertEqual(page.inner_text("#sum-apps").strip(), "1")
        self.assertEqual(page.inner_text("#sum-monitored").strip(), "2")
        header_text = page.inner_text(".noc-header-grid")
        self.assertIn("ASSETS", header_text)
        self.assertNotIn("SERVERS", header_text)
        self.assertIn("WEBSITES", header_text)
        self.assertNotIn("APPLICATIONS", header_text)
        self.assertEqual(page.inner_text("#sum-servers-sub").strip(), "1 online")

        # 2. All 3 panels sit on ONE horizontal row and Monitor Status takes the most space
        boxes = page.evaluate(
            """() => Array.from(document.querySelectorAll('.noc-header-grid > .noc-panel')).map(el => {
                const r = el.getBoundingClientRect();
                return { x: r.x, y: r.y, w: r.width, h: r.height };
            })"""
        )
        self.assertEqual(len(boxes), 3)
        self.assertLess(abs(boxes[0]["y"] - boxes[1]["y"]), 5)
        self.assertLess(abs(boxes[1]["y"] - boxes[2]["y"]), 5)
        self.assertGreater(boxes[0]["w"], boxes[1]["w"])
        self.assertGreater(boxes[1]["w"], boxes[2]["w"])

        # 2b. Healthy % ring is enlarged and pushed right; version status tag is smaller and right-aligned
        layout_checks = page.evaluate(
            """() => {
                const ring = document.querySelector('.noc-ring-healthy');
                const ringRect = ring ? ring.getBoundingClientRect() : null;
                const healthyLbl = document.querySelector('.noc-healthy-stack');
                const lblRect = healthyLbl ? healthyLbl.getBoundingClientRect() : null;
                const verTag = document.querySelector('.sp-asset-card .sp-sub-ver span:last-child');
                const verRect = verTag ? verTag.getBoundingClientRect() : null;
                const subRow = document.querySelector('.sp-asset-card .sp-card-sub');
                const subRect = subRow ? subRow.getBoundingClientRect() : null;
                return {
                    ringW: ringRect ? ringRect.width : 0,
                    ringX: ringRect ? ringRect.x : 0,
                    lblRight: lblRect ? lblRect.right : 0,
                    verFontPx: verTag ? parseFloat(getComputedStyle(verTag).fontSize) : 99,
                    verRightGap: (verRect && subRect) ? Math.abs(subRect.right - verRect.right) : 999,
                };
            }"""
        )
        self.assertGreaterEqual(layout_checks["ringW"], 48)
        self.assertGreater(layout_checks["ringX"], layout_checks["lblRight"])
        self.assertLess(layout_checks["verFontPx"], 10.0)
        self.assertLess(layout_checks["verRightGap"], 6.0)

        # 3. Interactive UI clicks: filter items, select 'all', toggle list/grid, kebab menu, asset modal, and theme toggle
        page.locator(".noc-circle-item").first.click()
        self.assertEqual(page.locator("#srv-filter-select").input_value(), "down")
        page.select_option("#srv-filter-select", "all")
        page.wait_for_function("() => document.body.innerText.includes('Smoke Portal')", timeout=5000)

        page.click("#btn-view-list")
        self.assertTrue(page.locator("#services-cards-grid.view-is-list").count() == 1)
        page.click("#btn-view-grid")
        self.assertTrue(page.locator("#services-cards-grid.view-is-list").count() == 0)

        page.locator(".sp-kebab-btn").first.click()
        self.assertGreaterEqual(page.locator(".sp-kebab-menu.open").count(), 1)
        page.click(".noc-panel-title")

        page.locator(".sp-asset-card .sp-card-title").first.click()
        page.locator("#i3-modal").wait_for(state="visible", timeout=5000)
        page.evaluate("() => closeImage3Modal()")

        page.click("#theme-toggle-btn")
        self.assertEqual(page.evaluate("() => document.documentElement.getAttribute('data-theme')"), "light")
        page.click("#theme-toggle-btn")
        self.assertEqual(page.evaluate("() => document.documentElement.getAttribute('data-theme')"), "dark")

        self._assert_clean_page(ctx, page, errs, s500, "/dashboard interactive UI")

    def test_09_maintenance_mode_filter_and_online_count(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        # Seed a critical alert on smoke-srv-01 (id=1) so it stays Critical until Maintenance takes priority
        db_file = os.path.join(self.temp_dir, "smoke.db")
        conn = sqlite3.connect(db_file)
        try:
            conn.execute(
                """INSERT INTO alerts (server_id, alert_type, title, message, severity, status, is_resolved)
                   VALUES (1, 'TEST_CRIT', 'Critical Auth Anomaly', 'Simulated critical alert', 'critical', 'open', 0);"""
            )
            conn.commit()
        finally:
            conn.close()

        page.goto(f"{self.base_url}/dashboard", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.getElementById('sum-servers-sub')?.innerText.includes('1 online')", timeout=10000)
        # Online asset count stays 1 online (100%) even when server has open critical alert
        self.assertEqual(page.inner_text("#sum-servers-sub").strip(), "1 online")
        self.assertEqual(page.inner_text("#sum-servers-pct").strip(), "100%")

        # Enable maintenance via /maintenance UI endpoint (Indefinite) and verify dashboard Maint + filter
        patch_res = page.evaluate(
            """async () => {
                const r = await fetch('/api/servers/1', {
                    method: 'PATCH',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({is_maintenance: true})
                });
                return r.json();
            }"""
        )
        self.assertTrue(patch_res["ok"])
        self.assertTrue(bool(patch_res["server"]["is_maintenance"]))

        page.reload(wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.getElementById('noc-c-maint')?.innerText.trim() === '1'", timeout=10000)
        page.select_option("#srv-filter-select", "maint")
        page.wait_for_function("() => document.body.innerText.includes('smoke-srv-01')", timeout=5000)

        # Verify /maintenance lists it, and stop maintenance works even with maintenance_hours: 0 legacy payload
        page.goto(f"{self.base_url}/maintenance", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.body.innerText.includes('smoke-srv-01')", timeout=5000)
        stop_res = page.evaluate(
            """async () => {
                const r = await fetch('/api/servers/1', {
                    method: 'PATCH',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({is_maintenance: false, maintenance_hours: 0})
                });
                return r.json();
            }"""
        )
        self.assertFalse(bool(stop_res["server"]["is_maintenance"]))

        # Clean up seeded test alert
        conn = sqlite3.connect(db_file)
        try:
            conn.execute("DELETE FROM alerts WHERE alert_type = 'TEST_CRIT';")
            conn.commit()
        finally:
            conn.close()

        self._assert_clean_page(ctx, page, errs, s500, "/maintenance and maint filter")

    def test_10_security_headers_and_zero_csp_violations(self):
        # 1. Verify HTTP and proxied-HTTPS security headers directly on live FastAPI server
        with urllib.request.urlopen(f"{self.base_url}/login", timeout=5) as r_http:
            hdrs_http = {k.lower(): v for k, v in r_http.headers.items()}
        self.assertNotIn("server", hdrs_http)
        self.assertEqual(hdrs_http.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs_http.get("x-frame-options"), "SAMEORIGIN")
        self.assertEqual(hdrs_http.get("referrer-policy"), "strict-origin-when-cross-origin")
        self.assertIn("content-security-policy", hdrs_http)
        self.assertNotIn("strict-transport-security", hdrs_http)

        req_https = urllib.request.Request(f"{self.base_url}/login", headers={"X-Forwarded-Proto": "https"})
        with urllib.request.urlopen(req_https, timeout=5) as r_https:
            hdrs_https = {k.lower(): v for k, v in r_https.headers.items()}
        self.assertEqual(hdrs_https.get("strict-transport-security"), "max-age=31536000; includeSubDomains")

        # 2. Verify all major interactive pages + charts + maps + scanner render with 0 CSP violations
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.add_init_script(
            """
            window.__cspViolations = [];
            document.addEventListener('securitypolicyviolation', (e) => {
                window.__cspViolations.push({
                    directive: e.violatedDirective || e.effectiveDirective || '',
                    blockedURI: e.blockedURI || ''
                });
            });
            """
        )
        for route in ("/dashboard", "/assets", "/apps", "/incidents", "/reports", "/threat-map", "/scanner", "/db-siem", "/vulnerabilities"):
            resp = page.goto(f"{self.base_url}{route}", wait_until="domcontentloaded", timeout=10000)
            self.assertEqual(resp.status, 200, f"Unexpected status {resp.status} on {route}")
            page.wait_for_function("() => document.body && document.body.innerText.trim().length > 20", timeout=8000)
            violations = page.evaluate("() => window.__cspViolations || []")
            self.assertEqual(violations, [], f"CSP violations detected on {route}: {violations}")
            if route == "/threat-map":
                has_tm_ui = page.evaluate("""() => !!(
                    document.getElementById('threat-feed-filter') &&
                    document.getElementById('threat-suggest-dropdown') &&
                    document.getElementById('sev-btn-critical') &&
                    document.getElementById('sev-btn-high')
                )""")
                self.assertTrue(has_tm_ui, "Website suggestions dropdown or severity pills missing on /threat-map")
            if route == "/db-siem":
                has_order = page.evaluate("""() => {
                    const dbNav = document.querySelector('a[data-nav="db-siem"]');
                    const vNav = document.querySelector('a[data-nav="vulnerabilities"]');
                    return !!(dbNav && vNav && (dbNav.compareDocumentPosition(vNav) & Node.DOCUMENT_POSITION_FOLLOWING));
                }""")
                self.assertTrue(has_order, "DATABASE SIEM must appear immediately before VULNERABILITIES in sidebar")
            if route == "/reports":
                has_db_reports = page.evaluate("""() => !!(
                    document.getElementById('db-siem-report-form') &&
                    document.getElementById('db-siem-report-port') &&
                    document.getElementById('db-sess-report-form') &&
                    document.getElementById('db-sess-report-user-search')
                )""")
                self.assertTrue(has_db_reports, "DB SIEM and DB Session report forms missing on /reports")
        self._assert_clean_page(ctx, page, errs, s500, "Phase-1 CSP header enforcement across pages")

    def test_11_light_theme_contrast_and_modal_tabs_layout(self):
        # Seed DB SIEM cluster + sessions so all Light-theme DB panels render and can be measured
        db_file = os.path.join(self.temp_dir, "smoke.db")
        conn = sqlite3.connect(db_file)
        try:
            insts = [{
                "db_engine": "postgresql", "instance_id": "pg:6413", "version": "12",
                "port": 6413, "pid": 521494, "user": "postgres",
                "data_dir": "/data/pgsql/14/main", "active_log_file": "/data/pgsql/14/main/log/pg.log",
                "log_statement": "none", "log_connections": "off", "log_disconnections": "off",
                "log_collector": "on", "ssl": "off", "password_encryption": "default",
                "audit_ready": False, "parser_status": "active",
                "readiness_issues": ["log_connections is off"],
                "hba_risks": ["hba_open_cidr", "hba_trust_auth"],
                "hba_risk_details": [],
            }]
            conn.execute("UPDATE servers SET db_instances = ? WHERE id = 1;", (json.dumps(insts),))
            for idx in range(4):
                conn.execute(
                    """INSERT INTO db_audit_sessions
                       (server_id, instance_id, db_engine, port, db_user, db_name, client_ip, pid, status, duration_seconds, login_time, logout_time)
                       VALUES (1, 'pg:6413', 'postgresql', 6413, 'mdm_deployment', 'prod', '10.0.0.27', ?, 'closed', 61, datetime('now', '-5 minutes'), datetime('now', '-4 minutes'));""",
                    (9200 + idx,),
                )
            conn.commit()
        finally:
            conn.close()

        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/servers", wait_until="domcontentloaded", timeout=10000)
        page.evaluate("localStorage.setItem('bsmart-theme', 'light'); localStorage.setItem('sp_theme', 'light'); document.documentElement.setAttribute('data-theme', 'light');")
        page.wait_for_function("() => typeof openImage3Modal === 'function' && document.body.innerText.includes('smoke-srv-01')", timeout=10000)
        page.evaluate("openImage3Modal(1, { initialTab: 'databases' })")
        page.wait_for_function("() => document.getElementById('i3t-databases-list')?.innerText.includes('PORT 6413')", timeout=10000)

        modal_metrics = page.evaluate("""() => {
            const tabs = document.querySelector('#i3-modal .i3-nav-tabs');
            const hba = document.querySelector('.sp-db-hba-pill');
            const warn = document.querySelector('#i3t-databases-list .sp-db-audit-warn-box');
            const alBtn = document.querySelector('#i3t-databases-list .sp-db-alerts-btn');
            return {
                tabsSw: tabs ? tabs.scrollWidth : 9999,
                tabsCw: tabs ? tabs.clientWidth : 0,
                hbaBg: hba ? getComputedStyle(hba).backgroundColor : '',
                hbaColor: hba ? getComputedStyle(hba).color : '',
                warnColor: warn ? getComputedStyle(warn).color : '',
                alBtnColor: alBtn ? getComputedStyle(alBtn).color : '',
            };
        }""")
        self.assertLessEqual(modal_metrics["tabsSw"], modal_metrics["tabsCw"] + 2, f"Modal tabs overflowed: {modal_metrics}")
        self.assertEqual(modal_metrics["hbaColor"], "rgb(153, 27, 27)")
        self.assertEqual(modal_metrics["warnColor"], "rgb(120, 53, 15)")
        self.assertEqual(modal_metrics["alBtnColor"], "rgb(107, 33, 168)")

        page.goto(f"{self.base_url}/db-siem", wait_until="domcontentloaded", timeout=10000)
        page.evaluate("localStorage.setItem('bsmart-theme', 'light'); localStorage.setItem('sp_theme', 'light'); document.documentElement.setAttribute('data-theme', 'light');")
        page.wait_for_function("() => !!document.querySelector('#dbs-sess-insights .dbs-chip')", timeout=10000)

        dbs_metrics = page.evaluate("""() => {
            const ins = document.getElementById('dbs-sess-insights');
            const chip = document.querySelector('#dbs-top-users-row .dbs-chip:not(.active)');
            const focusBtn = document.getElementById('dbs-sess-focus-btn');
            const sqlBtn = document.querySelector('#dbs-unconfigured-banner .sp-db-sql-btn');
            const actCnt = document.querySelector('.tab-btn.active .tab-count');
            return {
                insBg: ins ? getComputedStyle(ins).backgroundColor : '',
                chipColor: chip ? getComputedStyle(chip).color : '',
                focusBtnColor: focusBtn ? getComputedStyle(focusBtn).color : '',
                focusBtnBg: focusBtn ? getComputedStyle(focusBtn).backgroundColor : '',
                sqlBtnColor: sqlBtn ? getComputedStyle(sqlBtn).color : '',
                actCntColor: actCnt ? getComputedStyle(actCnt).color : '',
            };
        }""")
        self.assertNotEqual(dbs_metrics["insBg"], "rgba(15, 23, 42, 0.45)")
        self.assertEqual(dbs_metrics["chipColor"], "rgb(76, 29, 149)")
        self.assertEqual(dbs_metrics["focusBtnColor"], "rgb(255, 255, 255)")
        self.assertEqual(dbs_metrics["sqlBtnColor"], "rgb(120, 53, 15)")
        self.assertEqual(dbs_metrics["actCntColor"], "rgb(255, 255, 255)")

        # Verify "Show Automated" toolbar checkbox reveals automated pool rows and syncs Focus bar button
        page.click("#dbs-sess-show-auto")
        page.wait_for_function("() => document.getElementById('dbs-sessions-tbody')?.innerText.includes('mdm_deployment')", timeout=8000)
        self.assertTrue(page.is_checked("#dbs-sess-show-auto"))
        self.assertIn("DBA/human", page.inner_text("#dbs-kpi-active-sess"))

        self._assert_clean_page(ctx, page, errs, s500, "Light theme contrast and modal tab layout")

    def test_12_standard_dmy_date_format(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/dashboard", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => typeof window.formatSocDateTime === 'function' && typeof formatAppDateTime === 'function'", timeout=10000)

        res = page.evaluate("""() => {
            const d1 = new Date(2026, 11, 22, 10, 31, 57);
            const d2 = new Date(2026, 11, 11, 18, 31, 6);
            const dMid = new Date(2026, 11, 22, 0, 15, 30);
            return {
                loc1: d1.toLocaleString(),
                loc2: d2.toLocaleString(),
                locMid: dMid.toLocaleString(),
                time2: d2.toLocaleTimeString(),
                timeShort2: d2.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
                date1: d1.toLocaleDateString(),
                date2: d2.toLocaleDateString(),
                socDt2: window.formatSocDateTime(d2),
                socD2: window.formatSocDate('2026-12-11'),
                appDt2: formatAppDateTime(d2),
                numStr: (12345).toLocaleString('en-US'),
            };
        }""")
        self.assertEqual(res["loc1"], "22/12/2026, 10:31:57", res)
        self.assertEqual(res["loc2"], "11/12/2026, 18:31:06", res)
        self.assertEqual(res["locMid"], "22/12/2026, 00:15:30", res)
        self.assertEqual(res["time2"], "18:31:06", res)
        self.assertEqual(res["timeShort2"], "18:31", res)
        self.assertNotIn("AM", res["loc1"])
        self.assertNotIn("PM", res["loc2"])
        self.assertEqual(res["date1"], "22/12/2026")
        self.assertEqual(res["date2"], "11/12/2026")
        self.assertEqual(res["socD2"], "11/12/2026")
        self.assertEqual(res["socDt2"], "11/12/2026, 18:31:06")
        self.assertEqual(res["appDt2"], "11/12/2026, 18:31:06")
        self.assertEqual(res["numStr"], "12,345")

        page.goto(f"{self.base_url}/db-siem", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.getElementById('dbs-sess-show-auto') !== null", timeout=10000)
        page.click("#dbs-sess-show-auto")
        page.wait_for_function("() => document.getElementById('dbs-sessions-tbody')?.innerText.includes('mdm_deployment')", timeout=8000)
        tbody_text = page.inner_text("#dbs-sessions-tbody")
        self.assertRegex(tbody_text, r"\b\d{2}/\d{2}/20\d{2},\s+\d{2}:\d{2}:\d{2}\b")
        self.assertNotRegex(tbody_text, r"\b(?:AM|PM)\b")
        self._assert_clean_page(ctx, page, errs, s500, "Standard DD/MM/YYYY 24-hour date formatting")

    def test_13_report_previews_show_host_ip_project_and_website_scope(self):
        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/reports", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => typeof generateDbSessionReport === 'function' && typeof renderReportScopeCard === 'function'", timeout=10000)

        api_meta = page.evaluate("""async () => {
            const r = await apiFetch('/api/reports/db-sessions/data?server_id=1');
            return r;
        }""")
        self.assertEqual((api_meta.get("server") or {}).get("hostname"), "smoke-srv-01")
        self.assertEqual((api_meta.get("server") or {}).get("ip"), "192.168.150.11")

        page.evaluate("""async () => {
            const el = document.getElementById('db-sess-report-server-id');
            if (el) el.value = '1';
            await generateDbSessionReport({ preventDefault() {} }, true);
        }""")
        page.wait_for_function("() => document.getElementById('preview-modal')?.style.display === 'block'", timeout=10000)
        prev_txt = page.inner_text("#preview-content")
        self.assertIn("smoke-srv-01", prev_txt)
        self.assertIn("192.168.150.11", prev_txt)
        self.assertIn("DB SESSION AUDIT TARGET & SCOPE", prev_txt.upper())
        self.assertNotIn("Server: 1 |", prev_txt)
        self.assertRegex(prev_txt, r"Generated:\s*\d{2}/\d{2}/20\d{2},\s")

        page.evaluate("""() => { document.getElementById('preview-modal').style.display = 'none'; }""")
        self._assert_clean_page(ctx, page, errs, s500, "Report previews host/IP/project scope")

    def test_14_asset_card_clean_and_modal_agent_footprint(self):
        """Front asset card omits agent RAM/CPU badges while Asset Detail modal shows Agent+Auditd CPU and RAM."""
        db_file = os.path.join(self.temp_dir, "smoke.db")
        conn = sqlite3.connect(db_file)
        try:
            conn.execute(
                "UPDATE servers SET agent_rss_mb = 36.6, agent_cgroup_mb = 48.2, agent_cpu_pct = 0.42, auditd_cpu_pct = 0.18 WHERE id = 1;"
            )
            conn.commit()
        finally:
            conn.close()

        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        page.goto(f"{self.base_url}/dashboard", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.querySelector('#services-cards-grid .sp-asset-card') !== null", timeout=10000)

        card_sub = page.inner_text("#services-cards-grid .sp-asset-card .sp-card-sub")
        self.assertNotIn("37MB", card_sub)
        self.assertNotIn("36.6", card_sub)
        self.assertNotIn("MB", card_sub)

        page.evaluate("openImage3Modal(1)")
        page.wait_for_function("() => document.getElementById('i3-af-ram')?.innerText.includes('36.6 MB')", timeout=10000)
        self.assertEqual(page.inner_text("#i3-af-cpu").strip(), "0.60%")
        self.assertIn("Agent: 0.42%", page.inner_text("#i3-af-cpu-detail"))
        self.assertIn("Auditd: 0.18%", page.inner_text("#i3-af-cpu-detail"))
        self.assertEqual(page.inner_text("#i3-af-ram").strip(), "36.6 MB")
        self.assertIn("Cgroup: 48.2 MB / 256 MB cap", page.inner_text("#i3-af-ram-detail"))
        self.assertIn("Guarded", page.inner_text("#i3-af-status"))

        page.goto(f"{self.base_url}/servers", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => document.querySelector('.sp-asset-card .sp-card-sub') !== null && typeof openImage3Modal === 'function'", timeout=10000)
        srv_sub = page.inner_text(".sp-asset-card .sp-card-sub")
        self.assertNotIn("MB", srv_sub)

        page.evaluate("openImage3Modal(1)")
        page.wait_for_function("() => document.getElementById('i3-af-ram')?.innerText.includes('36.6 MB')", timeout=10000)
        self.assertEqual(page.inner_text("#i3-af-cpu").strip(), "0.60%")
        self.assertIn("Auditd: 0.18%", page.inner_text("#i3-af-cpu-detail"))
        self._assert_clean_page(ctx, page, errs, s500, "Asset card clean + modal Agent/Auditd footprint")

    def test_15_threat_map_website_and_asset_suggestions(self):
        """Threat Map shows scoped Website & Asset suggestions and loads selected target alerts accurately."""
        db_file = os.path.join(self.temp_dir, "smoke.db")
        conn = sqlite3.connect(db_file)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO applications (id, name, primary_url, environment, status, created_by)
                VALUES (1, 'Smoke Portal', 'https://portal.example.local/login', 'Production', 'RECEIVING', 'smoke'),
                       (2, 'Noise Flood Site', 'https://noise.example.local', 'Production', 'RECEIVING', 'smoke');
                """
            )
            # Push 105 newer open incidents onto app 2 so app 1 drops outside the unfiltered limit=100 window
            for idx in range(105):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO app_incidents
                    (id, application_id, title, attacker_key, client_ip, user_name, severity, status, events_count, stages_count, first_event_at, last_event_at)
                    VALUES (?, 2, ?, ?, '157.50.206.39', '', 'high', 'open', 5, 1, datetime('now'), datetime('now', '+' || ? || ' seconds'));
                    """,
                    (500 + idx, f"Noise Flood #{idx}", f"noise:{idx}", idx + 10),
                )
            conn.execute(
                """
                INSERT OR REPLACE INTO app_incidents
                (id, application_id, title, attacker_key, client_ip, user_name, severity, status, events_count, stages_count, first_event_at, last_event_at)
                VALUES (101, 1, 'Portal KNO Enumeration Alert', 'kno:1', '157.50.206.39', '', 'high', 'open', 12, 1, datetime('now', '-5 minutes'), datetime('now', '-5 minutes'));
                """
            )
            conn.commit()
        finally:
            conn.close()

        ctx, page, errs, s500 = self._new_tracked_page(authenticated=True)
        geoip_urls = []
        page.on("request", lambda req: geoip_urls.append(req.url) if "/api/dashboard/geoip" in req.url else None)
        page.goto(f"{self.base_url}/threat-map", wait_until="domcontentloaded", timeout=10000)
        page.wait_for_function("() => Array.isArray(allWebsitesCatalog) && Array.isArray(allAssetsCatalog) && allAssetsCatalog.length > 0", timeout=10000)
        self.assertTrue(any("include_catalogs=1" in u for u in geoip_urls), geoip_urls)

        # 1. On WEBSITES tab, clicking search shows Smoke Portal (High:1) and clicking it fetches app_id=1&include_catalogs=0 so >0 alerts render quickly
        page.click("#feed-tab-web")
        page.click("#threat-feed-filter")
        page.wait_for_function("() => document.getElementById('threat-suggest-dropdown')?.style.display === 'block'", timeout=5000)
        dd_web = page.inner_text("#threat-suggest-dropdown")
        self.assertIn("Smoke Portal", dd_web)
        self.assertNotIn("MONITORED ASSETS", dd_web.upper())

        page.click("#threat-suggest-dropdown .threat-suggest-item:has-text('Smoke Portal')")
        page.wait_for_function("() => document.getElementById('feed-section-websites')?.innerText.includes('Portal KNO Enumeration Alert')", timeout=10000)
        self.assertEqual(page.input_value("#threat-feed-filter"), "Smoke Portal")
        self.assertTrue(any("app_id=1" in u and "include_catalogs=0" in u for u in geoip_urls), geoip_urls)

        # 2. Switching to ASSETS tab clears website selection & clicking search immediately surfaces Monitored Assets (no websites hiding assets)
        page.click("#feed-tab-server")
        page.click("#threat-feed-filter")
        page.wait_for_function("() => document.getElementById('threat-suggest-dropdown')?.style.display === 'block' && (document.getElementById('threat-suggest-dropdown')?.textContent || '').includes('Monitored Assets')", timeout=5000)
        dd_srv = page.inner_text("#threat-suggest-dropdown")
        self.assertIn("smoke-srv-01", dd_srv)
        self.assertNotIn("MONITORED WEBSITES", dd_srv.upper())

        page.click("#threat-suggest-dropdown .threat-suggest-item:has-text('smoke-srv-01')")
        page.wait_for_function("() => document.getElementById('feed-section-assets')?.innerText.includes('Smoke Critical Alert')", timeout=10000)
        self.assertEqual(page.input_value("#threat-feed-filter"), "smoke-srv-01")
        self.assertTrue(any("server_id=1" in u and "include_catalogs=0" in u for u in geoip_urls), geoip_urls)
        self.assertGreaterEqual(page.evaluate("() => threatResponseCache.size"), 2)
        self._assert_clean_page(ctx, page, errs, s500, "Threat map website and asset suggestions")


if __name__ == "__main__":
    unittest.main()
