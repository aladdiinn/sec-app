#!/usr/bin/env python3
"""
SecurePulse Application-Level SIEM Collector (securepulse-app)
==============================================================
Production-grade, zero-dependency, read-only telemetry forwarder for:
- Web & API Applications (Apache Tomcat, Python Uvicorn/FastAPI/Gunicorn/Flask/Django, Nginx)
- PostgreSQL (Connection, statement, and DDL logs)

Safety & Governance:
- Strictly READ-ONLY. Never modifies or writes to application files or databases.
- Zero external pip dependencies (runs on standard Python 3.6+).
- Capped resource consumption (< 1% CPU, < 25MB RAM).
- Automatic log rotation handling (inode tracking).
- Intelligent backoff, Keep-Alive connection reuse, and bounded memory queue.
"""

import os
import sys
import time
import json
import socket
import re
import glob
import random
import http.client
import ssl
import ipaddress
import urllib.parse
import urllib.request
import threading
import subprocess
from collections import Counter, deque
from datetime import datetime, timezone

COLLECTOR_VERSION = "1.9.1"

# Configuration defaults (overridden by /etc/securepulse-app/collector.env)
CONFIG = {
    "SOC_URL": os.environ.get("SOC_URL", "http://127.0.0.1:8000"),
    "ENROLLMENT_TOKEN": os.environ.get("ENROLLMENT_TOKEN", ""),
    "APP_ID": int(os.environ.get("APP_ID", "0")),
    "COMPONENT_ROLE": os.environ.get("COMPONENT_ROLE", "web"),
    "NODE_NAME": os.environ.get("NODE_NAME", socket.gethostname()),
    "TARGET_PORT": os.environ.get("TARGET_PORT", ""),
    "TARGET_DB_NAME": os.environ.get("TARGET_DB_NAME", ""),
    "TOMCAT_LOG_DIR": os.environ.get("TOMCAT_LOG_DIR", ""),
    "WEB_LOG_DIR": os.environ.get("WEB_LOG_DIR", ""),
    "APP_LOG_PATH": os.environ.get("APP_LOG_PATH", ""),
    "PG_LOG_DIR": os.environ.get("PG_LOG_DIR", ""),
    "POLL_INTERVAL_SEC": float(os.environ.get("POLL_INTERVAL_SEC", "1.0")),
    "BATCH_MAX_LINES": int(os.environ.get("BATCH_MAX_LINES", "100")),
    "BATCH_MAX_WAIT_SEC": float(os.environ.get("BATCH_MAX_WAIT_SEC", "3.0")),
    "HEARTBEAT_INTERVAL_SEC": float(os.environ.get("HEARTBEAT_INTERVAL_SEC", "30.0")),
    "MAX_QUEUE_SIZE": int(os.environ.get("MAX_QUEUE_SIZE", "10000")),
    "AGGREGATE_ROUTINE_ACCESS": os.environ.get("AGGREGATE_ROUTINE_ACCESS", "true").lower() in ("true", "1", "yes"),
    "CA_BUNDLE": os.environ.get("SECUREPULSE_CA_BUNDLE") or os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE", ""),
    "ALLOW_INSECURE_TLS": os.environ.get("SECUREPULSE_ALLOW_INSECURE_TLS", "").lower() in ("true", "1", "yes"),
}

def load_env_file(filepath=None):
    """Loads configuration from environment file if present with strict type coercion."""
    if not filepath:
        filepath = os.environ.get("COLLECTOR_ENV_FILE") or "/etc/securepulse-app/collector.env"
    if not os.path.exists(filepath):
        return
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip('"').strip("'")
                    if k in CONFIG:
                        if k in ("APP_ID", "BATCH_MAX_LINES", "MAX_QUEUE_SIZE"):
                            try: CONFIG[k] = int(v)
                            except ValueError: pass
                        elif k in ("POLL_INTERVAL_SEC", "BATCH_MAX_WAIT_SEC", "HEARTBEAT_INTERVAL_SEC"):
                            try: CONFIG[k] = float(v)
                            except ValueError: pass
                        elif k in ("AGGREGATE_ROUTINE_ACCESS", "ALLOW_INSECURE_TLS"):
                            CONFIG[k] = v.lower() in ("true", "1", "yes")
                        else:
                            CONFIG[k] = v
    except Exception as e:
        print(f"[WARN] Error reading {filepath}: {e}")

# ── PERSISTENT HTTP SESSION (Keep-Alive, Retry-After Parsing, Auto-Reconnect) ──

def _build_ssl_context(cfg=None):
    eff = cfg if isinstance(cfg, dict) else CONFIG
    ca_bundle = (
        os.environ.get("SECUREPULSE_CA_BUNDLE")
        or os.environ.get("REQUESTS_CA_BUNDLE")
        or os.environ.get("SSL_CERT_FILE")
        or (str(eff.get("CA_BUNDLE") or "").strip() if isinstance(eff, dict) else "")
    )
    allow_insecure = (
        str(os.environ.get("SECUREPULSE_ALLOW_INSECURE_TLS", "")).strip().lower() in ("1", "true", "yes")
        or (bool(eff.get("ALLOW_INSECURE_TLS")) if isinstance(eff, dict) else False)
    )
    if allow_insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_bundle and os.path.isfile(ca_bundle):
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


class PersistentSession:
    """Maintains a persistent HTTP/HTTPS connection with keep-alive, Retry-After parsing, and auto-reconnect."""
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = parsed.scheme or "http"
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self._conn = None
        self._lock = threading.Lock()

    def _get_connection(self):
        if self._conn is None:
            if self.scheme == "https":
                ctx = _build_ssl_context(CONFIG)
                self._conn = http.client.HTTPSConnection(self.host, self.port, timeout=10.0, context=ctx)
            else:
                self._conn = http.client.HTTPConnection(self.host, self.port, timeout=10.0)
        return self._conn

    def post(self, endpoint: str, payload: dict, token: str) -> dict:
        with self._lock:
            data = json.dumps(payload).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "Connection": "keep-alive",
                "X-Enrollment-Token": token,
                "User-Agent": f"SecurePulse-App-Collector/{COLLECTOR_VERSION}"
            }
            for attempt in range(2):
                try:
                    conn = self._get_connection()
                    conn.request("POST", endpoint, body=data, headers=headers)
                    resp = conn.getresponse()
                    body = resp.read().decode("utf-8", errors="replace")
                    retry_after = resp.getheader("Retry-After")
                    res_json = {}
                    try:
                        res_json = json.loads(body) if body else {}
                    except Exception:
                        res_json = {"reason": body}

                    res_json["code"] = resp.status
                    if retry_after:
                        res_json["retry_after"] = retry_after

                    if resp.status in (200, 201):
                        res_json["status"] = "success"
                        return res_json
                    else:
                        res_json["status"] = "error"
                        return res_json
                except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError, http.client.CannotSendRequest, http.client.BadStatusLine):
                    if self._conn:
                        try: self._conn.close()
                        except Exception: pass
                    self._conn = None
                    if attempt == 1:
                        return {"status": "error", "code": 503, "reason": "Connection reset after reconnect attempt"}
                except Exception as e:
                    if self._conn:
                        try: self._conn.close()
                        except Exception: pass
                    self._conn = None
                    return {"status": "error", "code": 500, "reason": str(e)}
            return {"status": "error", "code": 500, "reason": "Connection failure"}

# ── LOG DISCOVERY ENGINE ──────────────────────────────────────────────────────

SKIP_FD_PREFIXES = ("socket:", "pipe:", "anon_inode:", "/dev/", "/proc/", "/sys/")
SKIP_FILE_EXTS = (
    ".gz", ".zip", ".bz2", ".xz", ".zst", ".tar",
    ".py", ".pyc", ".pyo", ".whl", ".so", ".jar", ".war", ".class",
    ".db", ".sqlite", ".sqlite3", ".mmdb", ".pid", ".lock", ".sock", ".sock0"
)
PYTHON_WEB_PROC_TOKENS = (
    "uvicorn", "gunicorn", "fastapi", "flask", "django",
    "waitress", "hypercorn", "daphne", "tornado", "aiohttp",
    "manage.py", "wsgi", "asgi", "werkzeug"
)
HTTP_ACCESS_CHECK_RE = re.compile(r'"([A-Z]+)\s+([^"\s]+)(?:\s+HTTP/[0-9\.]+)?"\s+(\d{3})\b')
TORNADO_ACCESS_CHECK_RE = re.compile(r'^(?:[A-Z]+:tornado\.access:\s*)?(\d{3})\s+([A-Z]+)\s+(\S+)\s+\([^)]+\)')
EDGE_SECRET_PATTERNS = (
    re.compile(r'((?:entered[_-]?mob[_-]?otp|otp|password|passwd|pass|secret|api_?key|access_?key|secret_?key|pgpassword|mysql_pwd|redis_password|mongo_initdb_root_password|token|jsessionid|session(?:_id)?|auth|authorization|(?:(?<![A-Za-z0-9_])pwd(?=\s*=\s*(?!/[^\s]*))))\s*=\s*)([^&\s\'"#,;]+)', re.IGNORECASE),
    re.compile(r'(authorization\s*:\s*(?:bearer|basic|token)\s+)([A-Za-z0-9._+/=-]+)', re.IGNORECASE),
    re.compile(r'((?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|rediss|amqp)://[^/\s:@]+:)([^@\s]+)(@)', re.IGNORECASE),
    re.compile(r'(\bBearer\s+)([A-Za-z0-9._-]{16,})', re.IGNORECASE),
    re.compile(r'(\bWITH\s+(?:(?:ENCRYPTED|UNENCRYPTED)\s+)?PASSWORD\s+\')([^\']*)(\')', re.IGNORECASE),
    re.compile(r'(\bIDENTIFIED\s+BY\s+[\'"])([^\'"]+)([\'"])', re.IGNORECASE),
    re.compile(r'(\bDETAIL:\s*Key\s*\([^)]*\)\s*=\s*\()([^)]*)(\))', re.IGNORECASE),
    re.compile(r'(\$\d+\s*=\s*\')([^\']*)(\')'),
)

def redact_edge_secrets(line: str) -> str:
    """Scrub plaintext credentials/authorization values before telemetry leaves the app host."""
    if not line:
        return ""
    masked = str(line)
    masked = EDGE_SECRET_PATTERNS[2].sub(r'\g<1>******\g<3>', masked)
    masked = EDGE_SECRET_PATTERNS[1].sub(r'\g<1>******', masked)
    masked = EDGE_SECRET_PATTERNS[3].sub(r'\g<1>******', masked)
    masked = EDGE_SECRET_PATTERNS[4].sub(r'\g<1>******\g<3>', masked)
    masked = EDGE_SECRET_PATTERNS[5].sub(r'\g<1>******\g<3>', masked)
    masked = EDGE_SECRET_PATTERNS[6].sub(r'\g<1>******\g<3>', masked)
    masked = EDGE_SECRET_PATTERNS[7].sub(r'\g<1>******\g<3>', masked)
    masked = EDGE_SECRET_PATTERNS[0].sub(r'\g<1>******', masked)
    return masked

def _classify_web_log_source(filepath: str, default_source: str = "web_app") -> str:
    fname = os.path.basename(filepath).lower()
    if fname == "access.log" or "access_log" in fname or fname.startswith("localhost_access_log"):
        return "tomcat_access"
    if fname == "catalina.out" or (fname.startswith("catalina.") and fname.endswith(".log")):
        return "tomcat_catalina"
    return default_source

def _is_candidate_web_log_file(filepath: str, is_stdio_fd: bool = False) -> bool:
    if not filepath or filepath.endswith(" (deleted)"):
        return False
    if filepath.startswith(SKIP_FD_PREFIXES):
        return False
    low = filepath.lower()
    if low.endswith(SKIP_FILE_EXTS):
        return False
    if not os.path.isfile(filepath):
        return False
    fname = os.path.basename(low)
    if is_stdio_fd:
        return True
    if low.endswith((".log", ".out")):
        return True
    if low.endswith(".txt") and any(t in fname for t in ("access", "error", "log", "nohup", "uvicorn", "gunicorn", "catalina")):
        return True
    if "access_log" in fname or fname == "nohup.out":
        return True
    return False

def _add_web_file(active_files: list, seen_paths: set, fpath: str, source: str = None):
    if not fpath or fpath.endswith(" (deleted)"):
        return
    try:
        rp = os.path.realpath(fpath)
    except Exception:
        rp = fpath
    if rp in seen_paths or not os.path.isfile(rp):
        return
    if rp.lower().endswith((".gz", ".zip", ".bz2", ".xz", ".zst")):
        return
    seen_paths.add(rp)
    active_files.append({"path": rp, "source": source or _classify_web_log_source(rp)})

def _collect_dir_web_logs(dir_path: str, active_files: list, seen_paths: set):
    if not dir_path or not os.path.isdir(dir_path):
        return
    d = os.path.realpath(dir_path)

    access_patterns = [
        os.path.join(d, "localhost_access_log.*.txt"),
        os.path.join(d, "*access_log*"),
        os.path.join(d, "*access*.log"),
        os.path.join(d, "access.log")
    ]
    found_access = []
    for pat in access_patterns:
        for f in glob.glob(pat):
            if os.path.isfile(f) and not f.lower().endswith(SKIP_FILE_EXTS):
                found_access.append(f)
    found_access.sort(key=lambda x: os.path.getmtime(x) if os.path.exists(x) else 0, reverse=True)
    for f in found_access[:2]:
        _add_web_file(active_files, seen_paths, f, "tomcat_access")

    cat_patterns = [
        os.path.join(d, "catalina.out"),
        os.path.join(d, "catalina.*.log")
    ]
    found_cat = []
    for pat in cat_patterns:
        for f in glob.glob(pat):
            if os.path.isfile(f) and not f.lower().endswith(SKIP_FILE_EXTS):
                found_cat.append(f)
    found_cat.sort(key=lambda x: os.path.getmtime(x) if os.path.exists(x) else 0, reverse=True)
    for f in found_cat[:2]:
        _add_web_file(active_files, seen_paths, f, "tomcat_catalina")

    generic_patterns = [
        os.path.join(d, "*.log"),
        os.path.join(d, "*.out"),
    ]
    found_gen = []
    for pat in generic_patterns:
        for f in glob.glob(pat):
            if os.path.isfile(f) and not f.lower().endswith(SKIP_FILE_EXTS):
                found_gen.append(f)
    found_gen.sort(key=lambda x: os.path.getmtime(x) if os.path.exists(x) else 0, reverse=True)
    for f in found_gen[:3]:
        _add_web_file(active_files, seen_paths, f)

def _extract_cmdline_and_pid_tree(seed_pids: list) -> list:
    """Include seed PIDs plus their parent PIDs (e.g. Uvicorn/Gunicorn master <-> workers)."""
    all_pids = []
    seen = set()
    for p in seed_pids:
        if p and p not in seen:
            seen.add(p)
            all_pids.append(p)
        try:
            stat_path = f"/proc/{p}/stat"
            if os.path.exists(stat_path):
                with open(stat_path, "r", encoding="utf-8", errors="ignore") as f:
                    raw_stat = f.read()
                rparen = raw_stat.rfind(")")
                if rparen != -1:
                    fields = raw_stat[rparen + 2:].split()
                    if len(fields) >= 2 and fields[1].isdigit() and fields[1] not in ("0", "1"):
                        ppid = fields[1]
                        if ppid not in seen:
                            seen.add(ppid)
                            all_pids.append(ppid)
        except Exception:
            pass
    return all_pids

def _inspect_pid_for_web_logs(pid: str, active_files: list, seen_paths: set, tomcat_dirs: list, matched_services: list):
    """Discover Tomcat dirs, Python/Gunicorn/Uvicorn/Nginx open log FDs, CLI log args, and systemd units for one PID."""
    cmdline_path = f"/proc/{pid}/cmdline"
    cmd = ""
    if os.path.exists(cmdline_path):
        try:
            with open(cmdline_path, "r", encoding="utf-8", errors="ignore") as f:
                cmd = f.read().replace('\x00', ' ')
        except Exception:
            cmd = ""

    # 1. Tomcat Catalina JVM flags
    m_base = re.search(r'-Dcatalina\.base=([^\s]+)', cmd)
    if m_base:
        log_dir = os.path.join(m_base.group(1), "logs")
        if os.path.isdir(log_dir):
            tomcat_dirs.append(os.path.realpath(log_dir))
    m_home = re.search(r'-Dcatalina\.home=([^\s]+)', cmd)
    if m_home:
        log_dir = os.path.join(m_home.group(1), "logs")
        if os.path.isdir(log_dir):
            tomcat_dirs.append(os.path.realpath(log_dir))

    # 2. Explicit Python/Gunicorn/Uvicorn/CLI log flags (--access-logfile, --error-logfile, --log-file, --log-config)
    for m_arg in re.finditer(r'(?:--access-logfile|--error-logfile|--log-?file|--logfile)(?:=|\s+)([^\s]+)', cmd):
        arg_path = m_arg.group(1).strip().strip('"').strip("'")
        if arg_path not in ("-", "/dev/null") and os.path.isfile(arg_path):
            _add_web_file(active_files, seen_paths, arg_path)

    m_cfg = re.search(r'--log-config(?:=|\s+)([^\s]+)', cmd)
    if m_cfg:
        cfg_path = m_cfg.group(1).strip().strip('"').strip("'")
        if os.path.isfile(cfg_path) and os.path.getsize(cfg_path) <= 65536:
            try:
                with open(cfg_path, "r", encoding="utf-8", errors="ignore") as cf:
                    cfg_txt = cf.read()
                for m_f in re.finditer(r'["\']?(/[^\s"\'\],;]+\.(?:log|out))["\']?', cfg_txt):
                    if os.path.isfile(m_f.group(1)):
                        _add_web_file(active_files, seen_paths, m_f.group(1))
            except Exception:
                pass

    # 3. Inspect /proc/<pid>/fd for open log/nohup stdout/stderr files
    fd_dir = f"/proc/{pid}/fd"
    if os.path.isdir(fd_dir):
        try:
            for fd_name in sorted(os.listdir(fd_dir)):
                try:
                    link = os.readlink(os.path.join(fd_dir, fd_name))
                    if _is_candidate_web_log_file(link, is_stdio_fd=(fd_name in ("1", "2"))):
                        _add_web_file(active_files, seen_paths, link)
                except Exception:
                    pass
        except Exception:
            pass

    # 4. Inspect <cwd>/logs or <cwd>/log or <cwd>/nohup.out for Python web frameworks
    cwd_path = f"/proc/{pid}/cwd"
    if os.path.exists(cwd_path):
        try:
            cwd_real = os.path.realpath(cwd_path)
            if os.path.isdir(cwd_real):
                nohup_f = os.path.join(cwd_real, "nohup.out")
                if os.path.isfile(nohup_f):
                    _add_web_file(active_files, seen_paths, nohup_f, "web_app")
                for sub in ("logs", "log"):
                    sub_dir = os.path.join(cwd_real, sub)
                    if os.path.isdir(sub_dir):
                        _collect_dir_web_logs(sub_dir, active_files, seen_paths)
        except Exception:
            pass

    # 5. Record permanent .service unit (if any) as fallback when zero disk log files exist
    cg_path = f"/proc/{pid}/cgroup"
    if os.path.exists(cg_path):
        try:
            with open(cg_path, "r", encoding="utf-8", errors="ignore") as cf:
                cg_txt = cf.read()
            m_svc = re.search(r'/([A-Za-z0-9_.@-]+\.service)\b', cg_txt)
            if m_svc and m_svc.group(1) not in matched_services:
                matched_services.append(m_svc.group(1))
        except Exception:
            pass

def _find_nginx_proxy_logs_for_port(target_port: str, active_files: list, seen_paths: set):
    """If Nginx proxies to localhost/127.0.0.1:<target_port>, include matching Nginx access logs."""
    if not target_port or not os.path.isdir("/etc/nginx"):
        return
    conf_files = glob.glob("/etc/nginx/nginx.conf") + glob.glob("/etc/nginx/conf.d/*.conf") + glob.glob("/etc/nginx/sites-enabled/*")
    matched_upstream = False
    custom_access = []
    port_re = re.compile(rf'(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1?\]):{re.escape(target_port)}\b')
    for cf in conf_files:
        if not os.path.isfile(cf):
            continue
        try:
            with open(cf, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if port_re.search(txt):
                matched_upstream = True
                for m_acc in re.finditer(r'access_log\s+([^\s;]+)', txt):
                    lp = m_acc.group(1).strip()
                    if lp != "off" and os.path.isfile(lp):
                        custom_access.append(lp)
        except Exception:
            pass
    if matched_upstream:
        for lp in custom_access:
            _add_web_file(active_files, seen_paths, lp, "tomcat_access")
        if not custom_access and os.path.isfile("/var/log/nginx/access.log"):
            _add_web_file(active_files, seen_paths, "/var/log/nginx/access.log", "tomcat_access")

def find_web_log_files(target_port: str = "") -> list:
    """
    Universal Web Application log locator across:
    - Apache Tomcat (access + catalina logs)
    - Python web apps (Uvicorn, FastAPI, Gunicorn, Flask, Django, Tornado, Waitress — /proc/<pid>/fd, CLI args, nohup.out, journald)
    - Nginx / Apache reverse proxy access logs
    Enforces strict port isolation on multi-app servers when target_port is specified.
    """
    active_files = []
    seen_paths = set()
    tomcat_dirs = []
    matched_services = []
    port_str = str(target_port or "").strip()

    # 1. Explicit single log file / directory overrides
    if CONFIG.get("APP_LOG_PATH") and os.path.isfile(CONFIG["APP_LOG_PATH"]):
        _add_web_file(active_files, seen_paths, CONFIG["APP_LOG_PATH"])
    for dir_key in ("WEB_LOG_DIR", "TOMCAT_LOG_DIR"):
        d_val = CONFIG.get(dir_key, "")
        if d_val and os.path.isdir(d_val):
            _collect_dir_web_logs(d_val, active_files, seen_paths)

    # 2. Port-based process inspection (Linux /proc & ss)
    port_listener_found = False
    if port_str and sys.platform.startswith("linux"):
        try:
            res = subprocess.run(["ss", "-tulpn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
            port_re = re.compile(rf'(?:[:\]]){re.escape(port_str)}(?:\s|$)')
            seed_pids = []
            for line in res.stdout.splitlines():
                if port_re.search(line):
                    port_listener_found = True
                    for pid in re.findall(r'pid=(\d+)', line):
                        if pid not in seed_pids:
                            seed_pids.append(pid)
            for pid in _extract_cmdline_and_pid_tree(seed_pids):
                _inspect_pid_for_web_logs(pid, active_files, seen_paths, tomcat_dirs, matched_services)
            _find_nginx_proxy_logs_for_port(port_str, active_files, seen_paths)
        except Exception:
            pass

    for td in list(dict.fromkeys(tomcat_dirs)):
        _collect_dir_web_logs(td, active_files, seen_paths)

    # If TARGET_PORT was explicitly specified and no disk files exist, allow permanent systemd journal fallback
    if port_str and not active_files and matched_services:
        for svc in matched_services[:1]:
            active_files.append({"path": f"journald://{svc}", "source": "web_app", "journal_unit": svc})

    # Enforce strict port scoping: when target_port is given, never mix unrelated Tomcat/Python dirs from other ports
    if port_str and (port_listener_found or active_files):
        return active_files
    if port_str:
        return active_files

    # 3. Unscoped auto-detect fallback (only when TARGET_PORT is blank)
    standard_paths = [
        "/var/log/tomcat*",
        "/opt/tomcat*/logs",
        "/usr/local/tomcat*/logs",
        "/var/lib/tomcat*/logs",
        "/home/*/tomcat*/logs",
        "/opt/*/tomcat*/logs",
        "/application/*/logs",
        "/application/*/*/logs",
        "/application/*/apache-tomcat*/logs",
        "/application/*/*tomcat*/logs",
        "/app/*/logs",
        "/app/*/*/logs",
        "/data/*/logs",
        "/var/log/nginx",
    ]
    unique_dirs = []
    for pattern in standard_paths:
        for p in glob.glob(pattern):
            if os.path.isdir(p):
                rp = os.path.realpath(p)
                if rp not in unique_dirs:
                    unique_dirs.append(rp)
    for d in unique_dirs:
        _collect_dir_web_logs(d, active_files, seen_paths)

    # Also inspect running Python web processes when TARGET_PORT is blank and nothing was found yet
    if not active_files and sys.platform.startswith("linux") and os.path.isdir("/proc"):
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                cmd_f = f"/proc/{entry}/cmdline"
                if not os.path.exists(cmd_f):
                    continue
                with open(cmd_f, "r", encoding="utf-8", errors="ignore") as f:
                    cmd_low = f.read().replace('\x00', ' ').lower()
                if any(tok in cmd_low for tok in PYTHON_WEB_PROC_TOKENS):
                    _inspect_pid_for_web_logs(entry, active_files, seen_paths, tomcat_dirs, matched_services)
        except Exception:
            pass

    return active_files

def find_tomcat_log_files(target_port: str = "") -> list:
    """Backward-compatible wrapper around find_web_log_files."""
    return find_web_log_files(target_port)

def find_postgres_log_files(target_port: str = "") -> list:
    """Locates active PostgreSQL log files across running processes, open file descriptors, and filesystem."""
    candidates = []
    if CONFIG["PG_LOG_DIR"] and os.path.isdir(CONFIG["PG_LOG_DIR"]):
        for f in glob.glob(os.path.join(CONFIG["PG_LOG_DIR"], "*.log*")):
            if os.path.isfile(f) and not f.endswith((".gz", ".zip")):
                candidates.append(os.path.realpath(f))

    # 1. Port-based process inspection (Linux /proc)
    if target_port and sys.platform.startswith("linux"):
        try:
            import subprocess
            res = subprocess.run(["ss", "-tulpn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
            for line in res.stdout.splitlines():
                if f":{target_port} " in line or f":{target_port}	" in line:
                    match = re.search(r'pid=(\d+)', line)
                    if match:
                        pid = match.group(1)
                        # Check /proc/<pid>/fd for open log files
                        fd_dir = f"/proc/{pid}/fd"
                        if os.path.isdir(fd_dir):
                            for fd in os.listdir(fd_dir):
                                try:
                                    link = os.readlink(os.path.join(fd_dir, fd))
                                    if os.path.isfile(link) and (".log" in link or ".csv" in link) and not link.endswith((".gz", ".zip")):
                                        rf = os.path.realpath(link)
                                        if rf not in candidates:
                                            candidates.append(rf)
                                except Exception:
                                    pass
                        # Check data directory in cmdline (-D <path>)
                        cmdline_path = f"/proc/{pid}/cmdline"
                        if os.path.exists(cmdline_path):
                            with open(cmdline_path, "r", encoding="utf-8", errors="ignore") as f:
                                cmd = f.read().replace(' ', ' ')
                                m_data = re.search(r'-D\s+([^\s]+)', cmd) or re.search(r'-D([^\s]+)', cmd)
                                if m_data:
                                    data_dir = m_data.group(1).strip()
                                    for sub in ("log", "pg_log", "current_logfiles", ""):
                                        p = os.path.join(data_dir, sub, "*.log*") if sub else os.path.join(data_dir, "*.log*")
                                        for f in glob.glob(p):
                                            if os.path.isfile(f) and not f.endswith((".gz", ".zip")):
                                                rf = os.path.realpath(f)
                                                if rf not in candidates:
                                                    candidates.append(rf)
        except Exception:
            pass

    # 2. Inspect all running postgres processes for open log file descriptors
    if sys.platform.startswith("linux"):
        try:
            import subprocess
            pg_pids = subprocess.run(["pgrep", "-f", "postgres"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
            for p in pg_pids.stdout.splitlines()[:15]:
                pid = p.strip()
                if not pid: continue
                fd_dir = f"/proc/{pid}/fd"
                if os.path.isdir(fd_dir):
                    for fd in os.listdir(fd_dir):
                        try:
                            link = os.readlink(os.path.join(fd_dir, fd))
                            if os.path.isfile(link) and (".log" in link or ".csv" in link) and not link.endswith((".gz", ".zip")):
                                rf = os.path.realpath(link)
                                if rf not in candidates:
                                    candidates.append(rf)
                        except Exception:
                            pass
        except Exception:
            pass

    # 3. Standard and enterprise PostgreSQL log paths
    standard_patterns = [
        "/var/log/postgresql/postgresql-*.log",
        "/var/log/postgresql/*.log",
        "/var/lib/pgsql/*/data/log/*.log*",
        "/var/lib/pgsql/*/data/pg_log/*.log*",
        "/var/lib/postgresql/*/main/log/*.log*",
        "/var/lib/postgresql/*/main/pg_log/*.log*",
        "/var/log/pgaudit/*.log*",
        "/var/log/pgaudit.log",
        "/data/*/log/*.log*",
        "/data/*/pg_log/*.log*",
        "/application/*/log*/*.log*",
        "/opt/*/data/log/*.log*",
        "/opt/pgsql/*/data/log/*.log*"
    ]
    for pattern in standard_patterns:
        for f in glob.glob(pattern):
            if os.path.isfile(f) and not f.endswith((".gz", ".zip")):
                rf = os.path.realpath(f)
                if rf not in candidates:
                    candidates.append(rf)

    # Prioritize latest modified active log file
    candidates.sort(key=lambda x: os.path.getmtime(x) if os.path.exists(x) else 0, reverse=True)
    return [{"path": f, "source": "postgres"} for f in candidates[:5]]

# ── NOISE FILTERING & PATTERNS ────────────────────────────────────────────────

STATIC_EXT_RE = re.compile(r'\.(?:png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|eot|map|webp)$', re.IGNORECASE)
ATTACK_PATH_TOKENS = (
    "..", "/etc/", "union", "select", "<script", "onerror", "${jndi", 
    "exec", "cmd", "drop", "eval", "'", "%27", "%22", "%3c", "%3e", "0x", "sleep("
)
USER_QUERY_TOKENS = (
    "user=", "username=", "userName=", "userid=", "user_id=", 
    "login=", "email=", "account=", "token=", "session=", "auth=", "empid=", "usr="
)

def is_noise_tomcat_access_log(raw_line: str) -> bool:
    """Returns True if the line is purely static asset or routine noise (supports Tomcat, Nginx, Gunicorn, Uvicorn, Flask)."""
    m_req = HTTP_ACCESS_CHECK_RE.search(raw_line)
    if m_req:
        status_code = m_req.group(3)
        if status_code not in ("200", "304"):
            return False
        method = m_req.group(1).upper()
        raw_path = m_req.group(2)
    else:
        m_tor = TORNADO_ACCESS_CHECK_RE.search(raw_line)
        if not m_tor:
            return False
        status_code = m_tor.group(1)
        if status_code not in ("200", "304"):
            return False
        method = m_tor.group(2).upper()
        raw_path = m_tor.group(3)

    if method not in ("GET", "HEAD", "OPTIONS"):
        return False

    path_lower = urllib.parse.unquote(raw_path).lower()

    if any(atk in path_lower for atk in ATTACK_PATH_TOKENS):
        return False
    if any(u in path_lower for u in USER_QUERY_TOKENS):
        return False

    clean_path = raw_path.split("?")[0].lower()
    if STATIC_EXT_RE.search(clean_path):
        return True
    if clean_path in ("/", "") and ("?" not in raw_path or raw_path.endswith("?")):
        return True

    return False

def is_routine_access_line(raw_line: str) -> bool:
    """Returns True if line is a standard 2xx/3xx HTTP request with no attacks or errors (candidate for aggregation)."""
    m_req = HTTP_ACCESS_CHECK_RE.search(raw_line)
    if m_req:
        if m_req.group(3) not in ("200", "304", "204"):
            return False
    else:
        m_tor = TORNADO_ACCESS_CHECK_RE.search(raw_line)
        if m_tor:
            if m_tor.group(1) not in ("200", "304", "204"):
                return False
        elif ' 200 ' not in raw_line and ' 304 ' not in raw_line and ' 204 ' not in raw_line:
            return False
    p_lower = raw_line.lower()
    if any(k in p_lower for k in ATTACK_PATH_TOKENS):
        return False
    if any(k in p_lower for k in USER_QUERY_TOKENS):
        return False
    return True

HTTP_FLOOD_THRESHOLD_60S = 120
KNO_ENUM_THRESHOLD_10S = 10
KNO_ENUM_THRESHOLD_60S = 25
EDGE_ALERT_COOLDOWN_SEC = 120.0

_OTP_SMS_FLOOD_RE = re.compile(
    r'(?:sms\s+send\s+skipped\s+for\s+ip\s*\[?([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\]?.*exceeded\s+\d+\s+sms|'
    r'exceeded\s+\d+\s+sms\s+per\s+hour.*?(?:ip[:=\s\[]+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+))|'
    r'otp.*?(?:rate.?limit|exceeded|skipped).*?(?:ip[:=\s\[]+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)))',
    re.IGNORECASE,
)
_CATALINA_LOGIN_IP_RE = re.compile(
    r'LoginController\s*:\s*IP\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)',
    re.IGNORECASE,
)
_ACCESS_KNO_PARAM_RE = re.compile(
    r'(?:\?|&)(?:kno|accountNo|account|consumerId|consumerNo|rrNo)=([^&\s]+)',
    re.IGNORECASE,
)


def _is_external_public_ip(ip_str: str) -> bool:
    """Return True strictly for valid globally routable public IPs (excludes proxy/LAN IPs)."""
    if not ip_str:
        return False
    raw = ip_str.split(",")[0].strip().strip("[]")
    try:
        addr = ipaddress.ip_address(raw)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except Exception:
        return False


class EdgeSecurityTracker:
    """
    Bounded in-memory sliding-window detector for per-IP HTTP floods, KNo API enumeration,
    and OTP SMS flooding while routine 2xx access logs remain aggregated.
    """

    def __init__(self, max_ips: int = 4096):
        self.max_ips = max_ips
        self.http_hits = {}    # ip -> deque of (ts, clean_path)
        self.kno_hits = {}     # ip -> deque of (ts, id_token)
        self.cooldowns = {}    # (rule_name, ip) -> last_alert_ts

    def _prune_ip_map(self, mapping: dict, now: float, window_sec: float):
        if len(mapping) <= self.max_ips:
            return
        cutoff = now - window_sec
        stale = [k for k, dq in mapping.items() if not dq or dq[-1][0] < cutoff]
        for k in stale:
            mapping.pop(k, None)
        while len(mapping) > self.max_ips:
            oldest_key = next(iter(mapping))
            mapping.pop(oldest_key, None)

    def _in_cooldown(self, rule_name: str, ip: str, now: float, cooldown_sec: float = EDGE_ALERT_COOLDOWN_SEC) -> bool:
        key = (rule_name, ip)
        last_ts = self.cooldowns.get(key, 0.0)
        if now - last_ts < cooldown_sec:
            return True
        self.cooldowns[key] = now
        if len(self.cooldowns) > self.max_ips:
            cutoff = now - cooldown_sec
            for k in [ck for ck, ts in self.cooldowns.items() if ts < cutoff]:
                self.cooldowns.pop(k, None)
        return False

    def observe_http_access(self, raw_line: str, method: str, raw_path: str, status_code: str, source_type: str, filepath: str, now: float = None) -> list:
        """Inspect parsed HTTP access line and emit HTTP_FLOOD / API_KNO_ENUMERATION alerts if thresholds trip."""
        now = time.time() if now is None else now
        client_ip = (raw_line or "").split(None, 1)[0].split(",")[0].strip().strip("[]")
        if not _is_external_public_ip(client_ip):
            return []

        clean_path = (raw_path or "/").split("?")[0]
        if STATIC_EXT_RE.search(clean_path) and str(status_code) in ("200", "304"):
            return []

        alerts = []
        dq = self.http_hits.setdefault(client_ip, deque())
        dq.append((now, clean_path[:80]))
        cutoff_60 = now - 60.0
        while dq and dq[0][0] < cutoff_60:
            dq.popleft()
        self._prune_ip_map(self.http_hits, now, 60.0)

        if len(dq) >= HTTP_FLOOD_THRESHOLD_60S and not self._in_cooldown("HTTP_FLOOD", client_ip, now):
            top = ", ".join(f"{p}({c})" for p, c in Counter(p for _, p in dq).most_common(3))
            alerts.append({
                "source": source_type,
                "file": filepath,
                "event_type": "HTTP_FLOOD",
                "client_ip": client_ip,
                "method": method,
                "window": "60s",
                "request_count": len(dq),
                "top_paths": top,
                "line": f"[SOC-EDGE] HTTP_FLOOD ip={client_ip} count={len(dq)}/60s method={method} top_paths={top}",
                "captured_at": datetime.now(timezone.utc).isoformat(),
            })

        m_kno = _ACCESS_KNO_PARAM_RE.search(raw_path or "")
        if m_kno:
            kno_alert = self._record_kno_hit(client_ip, m_kno.group(1)[:64], clean_path, source_type, filepath, now)
            if kno_alert:
                alerts.append(kno_alert)
        return alerts

    def _record_kno_hit(self, client_ip: str, token_val: str, endpoint: str, source_type: str, filepath: str, now: float):
        dq = self.kno_hits.setdefault(client_ip, deque())
        dq.append((now, token_val))
        cutoff_60 = now - 60.0
        while dq and dq[0][0] < cutoff_60:
            dq.popleft()
        self._prune_ip_map(self.kno_hits, now, 60.0)

        recent_10 = [val for ts, val in dq if now - ts <= 10.0]
        distinct_10 = len(set(recent_10))
        distinct_60 = len(set(val for _, val in dq))
        burst_hit = len(recent_10) >= KNO_ENUM_THRESHOLD_10S and distinct_10 >= 5
        sustained_hit = len(dq) >= KNO_ENUM_THRESHOLD_60S and distinct_60 >= 15
        if (burst_hit or sustained_hit) and not self._in_cooldown("API_KNO_ENUMERATION", client_ip, now):
            win = "10s" if burst_hit else "60s"
            cnt = len(recent_10) if burst_hit else len(dq)
            uniq_cnt = distinct_10 if burst_hit else distinct_60
            return {
                "source": source_type,
                "file": filepath,
                "event_type": "API_KNO_ENUMERATION",
                "client_ip": client_ip,
                "endpoint": endpoint,
                "window": win,
                "request_count": cnt,
                "distinct_ids": uniq_cnt,
                "line": f"[SOC-EDGE] API_KNO_ENUMERATION ip={client_ip} hits={cnt}/{win} distinct_ids={uniq_cnt} endpoint={endpoint}",
                "captured_at": datetime.now(timezone.utc).isoformat(),
            }
        return None

    def observe_app_log(self, line: str, source_type: str, filepath: str, now: float = None) -> list:
        """Detect OTP SMS floods and rapid LoginController IP enumeration in catalina/app stdout logs."""
        if not line:
            return []
        now = time.time() if now is None else now
        alerts = []

        m_otp = _OTP_SMS_FLOOD_RE.search(line)
        if m_otp:
            ip = next((g for g in m_otp.groups() if g), None) or "unknown"
            if not self._in_cooldown("OTP_SMS_FLOOD", ip, now, cooldown_sec=60.0):
                alerts.append({
                    "source": source_type,
                    "file": filepath,
                    "event_type": "OTP_SMS_FLOOD",
                    "client_ip": ip if ip != "unknown" else None,
                    "line": redact_edge_secrets(line),
                    "captured_at": datetime.now(timezone.utc).isoformat(),
                })
            return alerts

        m_login_ip = _CATALINA_LOGIN_IP_RE.search(line)
        if m_login_ip:
            ip = m_login_ip.group(1).strip()
            if _is_external_public_ip(ip):
                seq_tok = f"{now:.4f}:{len(self.kno_hits.get(ip, ()))}"
                dq = self.kno_hits.setdefault(ip, deque())
                dq.append((now, seq_tok))
                cutoff_60 = now - 60.0
                while dq and dq[0][0] < cutoff_60:
                    dq.popleft()
                self._prune_ip_map(self.kno_hits, now, 60.0)
                recent_10 = sum(1 for ts, _ in dq if now - ts <= 10.0)
                if (recent_10 >= KNO_ENUM_THRESHOLD_10S or len(dq) >= KNO_ENUM_THRESHOLD_60S) and not self._in_cooldown("API_KNO_ENUMERATION", ip, now):
                    win = "10s" if recent_10 >= KNO_ENUM_THRESHOLD_10S else "60s"
                    cnt = recent_10 if recent_10 >= KNO_ENUM_THRESHOLD_10S else len(dq)
                    alerts.append({
                        "source": source_type,
                        "file": filepath,
                        "event_type": "API_KNO_ENUMERATION",
                        "client_ip": ip,
                        "endpoint": "LoginController",
                        "window": win,
                        "request_count": cnt,
                        "line": f"[SOC-EDGE] API_KNO_ENUMERATION ip={ip} hits={cnt}/{win} endpoint=LoginController",
                        "captured_at": datetime.now(timezone.utc).isoformat(),
                    })
        return alerts

    def finalize_batch_alerts(self, buffered_events: list, start_idx: int = 0, now: float = None):
        """
        Update pending HTTP_FLOOD and API_KNO_ENUMERATION alerts in buffered_events
        so their counts reflect all matching hits seen across the full batch/window
        rather than stopping at the exact threshold line (e.g. 10 hits or 120 reqs).
        """
        if not buffered_events or start_idx >= len(buffered_events):
            return
        for ev in buffered_events[start_idx:]:
            if not isinstance(ev, dict):
                continue
            ev_type = str(ev.get("event_type") or "").upper()
            ip = (ev.get("client_ip") or "").strip()
            if not ip:
                continue

            if ev_type == "HTTP_FLOOD":
                dq = self.http_hits.get(ip)
                if not dq:
                    continue
                base_now = dq[-1][0] if now is None else max(float(now), dq[-1][0])
                hits_60 = [p for ts, p in dq if base_now - ts <= 60.0]
                new_cnt = len(hits_60)
                old_cnt = int(ev.get("request_count") or 0)
                if new_cnt > old_cnt:
                    top = ", ".join(f"{p}({c})" for p, c in Counter(hits_60).most_common(3))
                    method_lbl = ev.get("method") or "HTTP"
                    ev["request_count"] = new_cnt
                    ev["top_paths"] = top
                    ev["line"] = f"[SOC-EDGE] HTTP_FLOOD ip={ip} count={new_cnt}/60s method={method_lbl} top_paths={top}"

            elif ev_type == "API_KNO_ENUMERATION":
                dq = self.kno_hits.get(ip)
                if not dq:
                    continue
                base_now = dq[-1][0] if now is None else max(float(now), dq[-1][0])
                recent_10 = [val for ts, val in dq if base_now - ts <= 10.0]
                recent_60 = [val for ts, val in dq if base_now - ts <= 60.0]
                raw_ln = ev.get("line") or ""
                endpoint = ev.get("endpoint") or ""
                if not endpoint and "endpoint=" in raw_ln:
                    endpoint = raw_ln.split("endpoint=", 1)[1].split(None, 1)[0]

                if endpoint == "LoginController" or ev.get("source") == "tomcat_catalina":
                    cnt_10, cnt_60 = len(recent_10), len(recent_60)
                    win = "10s" if cnt_10 >= KNO_ENUM_THRESHOLD_10S else "60s"
                    new_cnt = cnt_10 if win == "10s" else cnt_60
                    old_cnt = int(ev.get("request_count") or 0)
                    if new_cnt > old_cnt:
                        ev["request_count"] = new_cnt
                        ev["window"] = win
                        ev["line"] = f"[SOC-EDGE] API_KNO_ENUMERATION ip={ip} hits={new_cnt}/{win} endpoint=LoginController"
                else:
                    uniq_10, uniq_60 = len(set(recent_10)), len(set(recent_60))
                    if len(recent_10) >= KNO_ENUM_THRESHOLD_10S and uniq_10 >= 5:
                        win, new_cnt, new_uniq = "10s", len(recent_10), uniq_10
                    else:
                        win, new_cnt, new_uniq = "60s", len(recent_60), uniq_60
                    old_cnt = int(ev.get("request_count") or 0)
                    old_uniq = int(ev.get("distinct_ids") or 0)
                    if new_cnt > old_cnt or new_uniq > old_uniq:
                        ev["request_count"] = max(new_cnt, old_cnt)
                        ev["distinct_ids"] = max(new_uniq, old_uniq)
                        ev["window"] = win
                        ev["line"] = f"[SOC-EDGE] API_KNO_ENUMERATION ip={ip} hits={ev['request_count']}/{win} distinct_ids={ev['distinct_ids']} endpoint={endpoint or '/'}"


def _emit_edge_app_alerts(edge_tracker, line: str, source_type: str, fpath: str, buffered_events: list, now: float) -> bool:
    """Run edge app-log detectors; return True if caller should skip forwarding the raw INFO line."""
    alerts = edge_tracker.observe_app_log(line, source_type, fpath, now=now)
    if alerts:
        buffered_events.extend(alerts)
        if alerts[0].get("event_type") == "OTP_SMS_FLOOD":
            return True
    if _CATALINA_LOGIN_IP_RE.search(line or ""):
        low = line.lower()
        if not any(err in low for err in ("error", "exception", "failed", "denied", "unauthorized", " 401 ", " 403 ", " 500 ")):
            return True
    return False


# ── LOG TAILER & RESOURCE GUARDRAILS ──────────────────────────────────────────

LOG_READ_CHUNK_BYTES = 524288       # 512 KB chunk per poll
LOG_BACKLOG_SKIP_BYTES = 52428800   # 50 MB backlog hard cap before tail skip + gap alert
CPU_BACKOFF_HIGH_PCT = 85.0
CPU_BACKOFF_LOW_PCT = 70.0
_cpu_stat_prev = None
_cpu_backoff_active = False


def _read_proc_stat_cpu_percent():
    """Zero-sleep /proc/stat delta reader for CPU backoff hysteresis."""
    global _cpu_stat_prev
    try:
        with open("/proc/stat", "r") as f:
            parts = f.readline().split()
        idle = int(parts[4]) + int(parts[5])
        total = sum(int(x) for x in parts[1:])
        pct = 0.0
        if _cpu_stat_prev is not None:
            prev_idle, prev_total = _cpu_stat_prev
            dt = float(total - prev_total)
            di = float(idle - prev_idle)
            if dt > 0:
                pct = round((1.0 - di / dt) * 100.0, 1)
        _cpu_stat_prev = (idle, total)
        return pct
    except Exception:
        return 0.0


def _update_cpu_backoff(cpu_pct):
    """Apply hysteresis to host CPU protection: enter >= 85%, resume <= 70%."""
    global _cpu_backoff_active
    try:
        val = float(cpu_pct or 0.0)
    except Exception:
        val = 0.0
    if not _cpu_backoff_active and val >= CPU_BACKOFF_HIGH_PCT:
        _cpu_backoff_active = True
    elif _cpu_backoff_active and val <= CPU_BACKOFF_LOW_PCT:
        _cpu_backoff_active = False
    return _cpu_backoff_active


class LogFileTailer:
    """Tails a single log file in bounded chunks cut on newlines with gap tracking."""

    def __init__(self, filepath: str, source_type: str):
        self.filepath = filepath
        self.source_type = source_type
        self.file_obj = None
        self.inode = None
        self.last_pos = 0
        self.last_gap_bytes = 0
        self._open()

    def _open(self):
        try:
            if not os.path.exists(self.filepath):
                return
            stat = os.stat(self.filepath)
            self.inode = stat.st_ino
            self.file_obj = open(self.filepath, "rb")
            # Seek to end on startup to avoid replaying historic logs
            self.file_obj.seek(0, os.SEEK_END)
            self.last_pos = self.file_obj.tell()
        except Exception as e:
            print(f"[WARN] Error opening {self.filepath}: {e}")

    def read_new_lines(self, chunk_bytes: int = None, skip_limit: int = None) -> list:
        if chunk_bytes is None:
            chunk_bytes = LOG_READ_CHUNK_BYTES
        if skip_limit is None:
            skip_limit = LOG_BACKLOG_SKIP_BYTES
        if not self.file_obj or self.file_obj.closed:
            self._open()
            return []

        try:
            if not os.path.exists(self.filepath):
                return []
            current_stat = os.stat(self.filepath)
            # Detect log rotation (new inode) or file truncation
            if current_stat.st_ino != self.inode or current_stat.st_size < self.last_pos:
                try: self.file_obj.close()
                except Exception: pass
                self._open()
                return []

            backlog = current_stat.st_size - self.last_pos
            if backlog <= 0:
                return []

            read_start = self.last_pos
            self.last_gap_bytes = 0
            if backlog > skip_limit:
                jump_target = max(0, current_stat.st_size - chunk_bytes)
                self.file_obj.seek(jump_target)
                if jump_target > 0:
                    self.file_obj.readline()  # align cleanly past partial line
                read_start = self.file_obj.tell()
                self.last_gap_bytes = max(0, read_start - self.last_pos)
            else:
                self.file_obj.seek(read_start)

            raw = self.file_obj.read(chunk_bytes)
            if not raw:
                return []

            last_nl = raw.rfind(b"\n")
            if last_nl >= 0:
                self.last_pos = read_start + last_nl + 1
                payload = raw[:last_nl]
            elif len(raw) < chunk_bytes:
                # Incomplete trailing line; wait for newline
                self.file_obj.seek(read_start)
                return []
            else:
                self.last_pos = read_start + len(raw)
                payload = raw

            self.file_obj.seek(self.last_pos)
            return [ln.strip() for ln in payload.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        except Exception as e:
            print(f"[WARN] Error reading {self.filepath}: {e}")
            try: self.file_obj.close()
            except Exception: pass
            self.file_obj = None
            return []

    def close(self):
        if self.file_obj and not self.file_obj.closed:
            try: self.file_obj.close()
            except Exception: pass

class JournaldTailer:
    """Tails live logs for a systemd .service unit when no disk log file exists."""

    def __init__(self, unit_name: str, source_type: str):
        self.filepath = f"journald://{unit_name}"
        self.unit_name = unit_name
        self.source_type = source_type
        self._lines = deque(maxlen=2000)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._proc = None
        self._start()

    def _start(self):
        try:
            self._proc = subprocess.Popen(
                ["journalctl", "-u", self.unit_name, "-f", "-n", "0", "-o", "cat"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                universal_newlines=True,
                errors="replace"
            )
            t = threading.Thread(target=self._reader_loop, daemon=True)
            t.start()
        except Exception as e:
            print(f"[WARN] Unable to attach journalctl to {self.unit_name}: {e}")

    def _reader_loop(self):
        try:
            while not self._stop.is_set() and self._proc and self._proc.stdout:
                line = self._proc.stdout.readline()
                if not line:
                    if self._proc.poll() is not None:
                        break
                    time.sleep(0.2)
                    continue
                s = line.strip()
                if s:
                    with self._lock:
                        self._lines.append(s)
        except Exception:
            pass

    def read_new_lines(self) -> list:
        with self._lock:
            if not self._lines:
                return []
            out = list(self._lines)
            self._lines.clear()
            return out

    def close(self):
        self._stop.set()
        if self._proc:
            try:
                self._proc.terminate()
            except Exception:
                pass
            self._proc = None

# ── AUTO-UPDATE ENGINE ────────────────────────────────────────────────────────

def _parse_ver_tuple(ver_str):
    """Parse dotted numeric collector version for safe semver comparisons."""
    try:
        parts = tuple(int(p) for p in re.findall(r'\d+', str(ver_str or ""))[:4])
        return parts or (0,)
    except Exception:
        return (0,)


def check_and_apply_auto_update():
    """Checks for collector script updates from SOC, validates syntax, and applies cleanly."""
    soc_url = CONFIG["SOC_URL"].rstrip("/")
    update_url = f"{soc_url}/api/app/collector.py"
    try:
        req = urllib.request.Request(update_url, headers={
            "User-Agent": f"SecurePulse-App-Collector/{COLLECTOR_VERSION}"
        })
        with urllib.request.urlopen(req, timeout=10.0, context=_build_ssl_context(CONFIG)) as resp:
            if resp.status == 200:
                new_code = resp.read().decode("utf-8")
                m_ver = re.search(r'COLLECTOR_VERSION\s*=\s*["\']([^"\']+)["\']', new_code)
                if m_ver and _parse_ver_tuple(m_ver.group(1)) > _parse_ver_tuple(COLLECTOR_VERSION):
                    import py_compile
                    script_path = os.path.realpath(__file__)
                    tmp_path = script_path + ".tmp"
                    with open(tmp_path, "w", encoding="utf-8") as tf:
                        tf.write(new_code)
                    py_compile.compile(tmp_path, doraise=True)
                    os.replace(tmp_path, script_path)
                    print(f"[UPDATE] Applied upgrade to {m_ver.group(1)}. Restarting collector...")
                    os.execv(sys.executable, [sys.executable] + sys.argv)
    except Exception:
        pass

# ── DECOUPLED BACKGROUND HEARTBEAT THREAD ─────────────────────────────────────

class HeartbeatWorker(threading.Thread):
    def __init__(self, session: PersistentSession, stop_event: threading.Event, tailers_ref: dict, stats_ref: dict):
        super().__init__(daemon=True)
        self.session = session
        self.stop_event = stop_event
        self.tailers_ref = tailers_ref
        self.stats_ref = stats_ref

    def run(self):
        while not self.stop_event.is_set():
            try:
                monitored = list(self.tailers_ref.keys())
                hb_payload = {
                    "token": CONFIG["ENROLLMENT_TOKEN"],
                    "app_id": CONFIG["APP_ID"],
                    "node_name": CONFIG["NODE_NAME"],
                    "role": CONFIG["COMPONENT_ROLE"],
                    "version": COLLECTOR_VERSION,
                    "target_port": CONFIG["TARGET_PORT"],
                    "target_db_name": CONFIG["TARGET_DB_NAME"],
                    "monitored_files": monitored,
                    "dropped_events": self.stats_ref.get("dropped_events", 0),
                    "buffered_events": self.stats_ref.get("buffered_events", 0),
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
                res = self.session.post("/api/app/heartbeat", hb_payload, CONFIG["ENROLLMENT_TOKEN"])
                if res.get("code") == 200:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [HB] Heartbeat acknowledged by SOC. Monitored files: {len(monitored)}")
                    if res.get("latest_version") and _parse_ver_tuple(res.get("latest_version")) > _parse_ver_tuple(COLLECTOR_VERSION):
                        check_and_apply_auto_update()
                elif res.get("code") == 401:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [WARN] Heartbeat unauthorized (401). Pausing heartbeat for 300s.")
                    for _ in range(600):
                        if self.stop_event.is_set():
                            break
                        time.sleep(0.5)
                    continue
            except Exception as e:
                print(f"[WARN] Heartbeat exception: {e}")

            # Sleep in small slices so thread terminates quickly on shutdown
            interval = float(CONFIG.get("HEARTBEAT_INTERVAL_SEC", 30.0))
            for _ in range(int(interval * 2)):
                if self.stop_event.is_set():
                    break
                time.sleep(0.5)

# ── MAIN COLLECTOR ENGINE ─────────────────────────────────────────────────────

def run_collector():
    load_env_file()
    print("=" * 70)
    print(f"  SecurePulse App Collector v{COLLECTOR_VERSION}")
    print(f"  Target Application ID: {CONFIG['APP_ID']} | Node: {CONFIG['NODE_NAME']}")
    print(f"  Role: {CONFIG['COMPONENT_ROLE']} | SOC Endpoint: {CONFIG['SOC_URL']}")
    print(f"  Batch Window: {CONFIG['BATCH_MAX_WAIT_SEC']}s | Batch Max Lines: {CONFIG['BATCH_MAX_LINES']}")
    print(f"  Queue Capacity: {CONFIG['MAX_QUEUE_SIZE']} | Aggregate Routine Access: {CONFIG['AGGREGATE_ROUTINE_ACCESS']}")
    print("=" * 70)

    if not CONFIG["ENROLLMENT_TOKEN"]:
        print("[FATAL] ENROLLMENT_TOKEN is missing. Provide valid token via collector.env or env variable.")
        sys.exit(1)

    session = PersistentSession(CONFIG["SOC_URL"])
    stop_event = threading.Event()

    import signal
    def handle_signal(sig, frame):
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] [SHUTDOWN] Signal {sig} received. Terminating collector cleanly...")
        stop_event.set()
        try:
            if session._conn:
                session._conn.close()
        except Exception:
            pass
        sys.exit(0)

    try:
        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)
    except Exception:
        pass
    tailers = {}
    stats = {"dropped_events": 0, "buffered_events": 0}

    # Start decoupled background heartbeat
    hb_thread = HeartbeatWorker(session, stop_event, tailers, stats)
    hb_thread.start()

    buffered_events = []
    routine_aggregates = {}  # key: (source, path, status) -> count
    edge_tracker = EdgeSecurityTracker()
    last_flush = time.time()
    last_discover = 0.0

    current_backoff_sec = 0.0
    unauthorized_until = 0.0

    try:
        while not stop_event.is_set():
            now = time.time()

            # Host CPU protection with hysteresis (back off >= 85%, resume <= 70%); HeartbeatWorker keeps running
            cpu_now = _read_proc_stat_cpu_percent()
            prev_backoff = _cpu_backoff_active
            if _update_cpu_backoff(cpu_now):
                if not prev_backoff:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [CPU-BACKOFF] Host CPU {cpu_now}% >= {CPU_BACKOFF_HIGH_PCT}% — pausing log collection until <= {CPU_BACKOFF_LOW_PCT}% (heartbeat active).")
                time.sleep(max(float(CONFIG["POLL_INTERVAL_SEC"]), 10.0))
                continue
            elif prev_backoff:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] [CPU-BACKOFF] Host CPU {cpu_now}% <= {CPU_BACKOFF_LOW_PCT}% — resuming log collection.")

            # 1. Periodic Log Discovery (every 60s or on startup)
            if not tailers or (now - last_discover >= 60.0):
                last_discover = now
                discovered = []
                if CONFIG["COMPONENT_ROLE"] == "web":
                    discovered = find_web_log_files(CONFIG["TARGET_PORT"])
                elif CONFIG["COMPONENT_ROLE"] == "database":
                    discovered = find_postgres_log_files(CONFIG["TARGET_PORT"])

                for item in discovered:
                    fpath = item["path"]
                    if fpath not in tailers:
                        print(f"[{datetime.now().strftime('%H:%M:%S')}] [DISCOVER] Monitoring log file: {fpath} ({item['source']})")
                        if item.get("journal_unit"):
                            tailers[fpath] = JournaldTailer(item["journal_unit"], item["source"])
                        else:
                            tailers[fpath] = LogFileTailer(fpath, item["source"])

            # 2. Read new lines from all log tailers
            for fpath, tailer in list(tailers.items()):
                new_lines = tailer.read_new_lines()
                if getattr(tailer, "last_gap_bytes", 0) > 0:
                    gap_b = tailer.last_gap_bytes
                    tailer.last_gap_bytes = 0
                    buffered_events.append({
                        "source": tailer.source_type,
                        "file": fpath,
                        "event_type": "LOG_BACKLOG_GAP",
                        "gap_skipped_bytes": gap_b,
                        "line": f"[SOC-COLLECTOR] gap skipped {gap_b} bytes in {fpath} (backlog exceeded 50 MB limit)",
                        "captured_at": datetime.now(timezone.utc).isoformat()
                    })
                for line in new_lines:
                    # Database filtering (flexible prefix & security signal matching)
                    if CONFIG["COMPONENT_ROLE"] == "database" and CONFIG["TARGET_DB_NAME"]:
                        db_token = CONFIG["TARGET_DB_NAME"].lower()
                        line_lower = line.lower()
                        has_db_match = (
                            f"@{db_token}" in line_lower or
                            f"db={db_token}" in line_lower or
                            f"dbname={db_token}" in line_lower or
                            f'database "{db_token}"' in line_lower or
                            db_token in line_lower
                        )
                        is_sec_signal = any(k in line_lower for k in (
                            "fatal", "panic", "error", "drop table", "alter table", "truncate",
                            "create table", "grant", "revoke", "statement:", "audit:", "duration:", "connection authorized",
                            "login failed", "no such user", "auth failed", "closing because", "pgbouncer", "no such database",
                            "role", "does not exist", "authentication failed"
                        ))
                        if not has_db_match and not is_sec_signal:
                            continue

                    # Tomcat Access Log Filtering & Aggregation
                    if tailer.source_type == "tomcat_access":
                        m_p = HTTP_ACCESS_CHECK_RE.search(line)
                        if m_p:
                            buffered_events.extend(
                                edge_tracker.observe_http_access(line, m_p.group(1), m_p.group(2), m_p.group(3), tailer.source_type, fpath, now=now)
                            )
                        if is_noise_tomcat_access_log(line):
                            continue
                        
                        # Requirement 2: Aggregate routine 2xx/3xx HTTP access lines
                        if CONFIG["AGGREGATE_ROUTINE_ACCESS"] and is_routine_access_line(line):
                            if m_p:
                                p_clean = m_p.group(2).split("?")[0][:60]
                                s_code = m_p.group(3)
                                agg_key = (tailer.source_type, p_clean, s_code)
                                routine_aggregates[agg_key] = routine_aggregates.get(agg_key, 0) + 1
                                continue

                    # Generic Web / Python App Log Filtering (Uvicorn, FastAPI, Gunicorn, Flask, Django, nohup.out)
                    elif tailer.source_type == "web_app":
                        m_http = HTTP_ACCESS_CHECK_RE.search(line) or TORNADO_ACCESS_CHECK_RE.search(line)
                        if m_http:
                            if HTTP_ACCESS_CHECK_RE.search(line):
                                m_meth, m_path, m_st = m_http.group(1), m_http.group(2), m_http.group(3)
                            else:
                                m_st, m_meth, m_path = m_http.group(1), m_http.group(2), m_http.group(3)
                            buffered_events.extend(
                                edge_tracker.observe_http_access(line, m_meth, m_path, m_st, tailer.source_type, fpath, now=now)
                            )
                            if is_noise_tomcat_access_log(line):
                                continue
                            if CONFIG["AGGREGATE_ROUTINE_ACCESS"] and is_routine_access_line(line):
                                agg_key = (tailer.source_type, m_path.split("?")[0][:60], m_st)
                                routine_aggregates[agg_key] = routine_aggregates.get(agg_key, 0) + 1
                                continue
                        else:
                            if _emit_edge_app_alerts(edge_tracker, line, tailer.source_type, fpath, buffered_events, now):
                                continue
                            line_l = line.lower()
                            if any(k in line_l for k in (
                                "started server process", "waiting for application startup",
                                "application startup complete", "uvicorn running on",
                                "finished server process", "shutting down",
                                "booting worker with pid", "listening at:", "using worker:",
                                "debugger is active", "debugger pin:"
                            )) and not any(err_k in line_l for err_k in ("error", "exception", "critical", "fatal", "traceback")):
                                continue
                            is_py_security = any(k in line_l for k in (
                                "auth_failure", "privilege_violation", "unauthorized", "forbidden",
                                "denied", "failed login", "invalid password", "bad credentials",
                                "login failed", "authentication failed", "attack", "exploit", "sqli",
                                "xss", "jndi", "login", "logged in", "session created",
                                "memoryerror", "recursionerror", "psycopg2", "asyncpg", "sqlalchemy",
                                "pymysql", "sqlite3.operationalerror", "syntax error", "traceback",
                                "error", "exception", "critical", "fatal", " 401 ", " 403 ", " 500 "
                            ))
                            if not is_py_security:
                                continue

                    # Tomcat Catalina Log Filtering
                    if tailer.source_type == "tomcat_catalina":
                        if _emit_edge_app_alerts(edge_tracker, line, tailer.source_type, fpath, buffered_events, now):
                            continue
                        line_l = line.lower()
                        if any(k in line_l for k in [
                            "info [main]", "info [catalina", "server startup in", 
                            "deploying web application", "deployment of web application",
                            "at org.apache.catalina", "at org.apache.coyote", "at org.apache.tomcat",
                            "jar was scanned for tlds", "sessionlistener", "cookie processor"
                        ]):
                            continue

                        is_security = any(k in line_l for k in [
                            "auth_failure", "privilege_violation", "unauthorized", "forbidden", 
                            "denied", "failed login", "attack", "exploit", "sqli", "xss", "jndi",
                            "login", "logged in", "session created"
                        ])
                        if not is_security:
                            continue

                    buffered_events.append({
                        "source": tailer.source_type,
                        "file": fpath,
                        "line": redact_edge_secrets(line),
                        "captured_at": datetime.now(timezone.utc).isoformat()
                    })

            # Append aggregated routine summaries to buffer
            if routine_aggregates and (now - last_flush >= float(CONFIG["BATCH_MAX_WAIT_SEC"])):
                for (src, path_s, status_s), count in list(routine_aggregates.items()):
                    buffered_events.append({
                        "source": src,
                        "file": "aggregated",
                        "line": f'AGGREGATED_ACCESS {count} requests -> GET {path_s} HTTP/1.1 {status_s}',
                        "captured_at": datetime.now(timezone.utc).isoformat()
                    })
                routine_aggregates.clear()

            # Finalize full-batch burst counts on buffered edge alerts before flush
            edge_tracker.finalize_batch_alerts(buffered_events, start_idx=0, now=now)

            # 3. Requirement 3: Bounded local queue (max 10,000 events)
            max_q = int(CONFIG["MAX_QUEUE_SIZE"])
            if len(buffered_events) > max_q:
                excess = len(buffered_events) - max_q
                # Drop oldest events
                buffered_events = buffered_events[excess:]
                stats["dropped_events"] += excess
                print(f"[{datetime.now().strftime('%H:%M:%S')}] [QUEUE] Buffer exceeded {max_q}. Dropped {excess} oldest events.")

            stats["buffered_events"] = len(buffered_events)

            # 4. Flush batch to SOC if threshold reached or wait timeout elapsed
            should_flush = (
                len(buffered_events) >= int(CONFIG["BATCH_MAX_LINES"]) or
                (buffered_events and (now - last_flush) >= float(CONFIG["BATCH_MAX_WAIT_SEC"]))
            )

            # Requirement 4: On 401, pause event submission for 300s
            if now < unauthorized_until:
                time.sleep(float(CONFIG["POLL_INTERVAL_SEC"]))
                continue

            # Requirement 3: Exponential backoff on 429
            if current_backoff_sec > 0:
                time.sleep(current_backoff_sec)
                current_backoff_sec = 0.0

            if should_flush and buffered_events:
                batch_size = int(CONFIG["BATCH_MAX_LINES"])
                batch_to_send = buffered_events[:batch_size]
                payload = {
                    "token": CONFIG["ENROLLMENT_TOKEN"],
                    "app_id": CONFIG["APP_ID"],
                    "node_name": CONFIG["NODE_NAME"],
                    "role": CONFIG["COMPONENT_ROLE"],
                    "events": batch_to_send
                }
                res = session.post("/api/app/events", payload, CONFIG["ENROLLMENT_TOKEN"])
                status_code = res.get("code", 500)

                if res.get("status") == "success":
                    buffered_events = buffered_events[len(batch_to_send):]
                    last_flush = now
                    current_backoff_sec = 0.0
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [INGEST] Forwarded {len(batch_to_send)} events to SOC. Ingested: {res.get('ingested')}, Severity: {res.get('highest_severity')}")
                elif status_code == 401:
                    # Requirement 4: Stop sending events, log warning, retry only every 5 mins
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [ERROR] Collector unauthorized or token revoked (HTTP 401). Pausing event forwarding for 300s.")
                    unauthorized_until = now + 300.0
                    last_flush = now
                elif status_code == 429:
                    # Requirement 3: Honour Retry-After or exponential backoff with jitter
                    retry_after = res.get("retry_after")
                    if retry_after and retry_after.isdigit():
                        delay = float(retry_after) + random.uniform(0.5, 2.0)
                    else:
                        delay = min(120.0, max(2.0, (current_backoff_sec or 2.0) * 2.0)) + random.uniform(0.5, 2.0)
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [RATE-LIMIT] Server returned 429 Too Many Requests. Backing off for {delay:.1f}s.")
                    current_backoff_sec = delay
                    last_flush = now
                else:
                    delay = min(60.0, max(2.0, (current_backoff_sec or 2.0) * 1.5)) + random.uniform(0.5, 1.5)
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [WARN] Event ingestion failed (HTTP {status_code}): {res.get('reason')}. Retrying in {delay:.1f}s...")
                    current_backoff_sec = delay
                    last_flush = now

            time.sleep(float(CONFIG["POLL_INTERVAL_SEC"]))

    except KeyboardInterrupt:
        print("\n[INFO] Collector received shutdown signal. Terminating cleanly...")
    finally:
        stop_event.set()
        hb_thread.join(timeout=2.0)
        for t in tailers.values():
            t.close()
        print("[INFO] Collector shutdown complete.")

if __name__ == "__main__":
    run_collector()
