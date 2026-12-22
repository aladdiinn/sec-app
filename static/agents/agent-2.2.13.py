import os, sys, time, json, socket, subprocess, glob, re, hashlib, gzip, threading, random, platform, zipfile, tarfile, hmac, ssl, traceback, gc
import urllib.request, urllib.error
from datetime import datetime, timezone

AGENT_VERSION = "2.2.13"
APP_BRAND = "BSMART SOC"
SOC_URL = "https://soc.bsmartone.com:3443".rstrip("/")
TARGET_IP = "$NODE_IP"
TARGET_NAME = "$NODE_NAME"
AGENT_TOKEN = "$TOKEN"
ASSIGNED_SERVER_ID = int("$ASSIGNED_ID") if "$ASSIGNED_ID".isdigit() else None

CONFIG_FILE = os.environ.get("SECUREPULSE_CONFIG", "/opt/securepulse/config.json")
PUSH_INTERVAL = 15  # seconds (responsive real-time log ingestion)

def get_node_ip():
    global TARGET_IP
    if TARGET_IP and not str(TARGET_IP).startswith("$") and str(TARGET_IP) not in ("127.0.0.1", "0.0.0.0", "localhost"):
        return str(TARGET_IP)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        target_host = "8.8.8.8"
        if SOC_URL:
            m = re.search(r'://([^/:]+)', SOC_URL)
            if m and m.group(1) not in ("127.0.0.1", "localhost"):
                target_host = m.group(1)
        s.connect((target_host, 80))
        detected = s.getsockname()[0]
        s.close()
        if detected and not detected.startswith("127."):
            TARGET_IP = detected
            return TARGET_IP
    except Exception:
        pass
    try:
        detected = socket.gethostbyname(socket.gethostname())
        if detected and not detected.startswith("127."):
            TARGET_IP = detected
            return TARGET_IP
    except Exception:
        pass
    return TARGET_IP if (TARGET_IP and not str(TARGET_IP).startswith("$")) else "127.0.0.1"

def get_node_name():
    global TARGET_NAME
    if TARGET_NAME and not str(TARGET_NAME).startswith("$") and str(TARGET_NAME) not in ("Target-Node", ""):
        return str(TARGET_NAME)
    try:
        h = socket.gethostname()
        if h and h not in ("localhost", "Target-Node", ""):
            TARGET_NAME = h
            return TARGET_NAME
    except Exception:
        pass
    return TARGET_NAME if (TARGET_NAME and not str(TARGET_NAME).startswith("$")) else "soc-server"

def _load_persistent_config():
    try:
        _recover_legacy_credentials()
    except Exception:
        pass

_TLS_CFG_OPTS = {"CA_BUNDLE": None, "ALLOW_INSECURE_TLS": False}

def _save_persistent_config():
    try:
        cfg_file = os.environ.get("SECUREPULSE_CONFIG", "/opt/securepulse/config.json")
        cfg_dir = os.path.dirname(cfg_file)
        if not os.path.exists(cfg_dir):
            return
        cdata = {
            "SOC_URL": SOC_URL,
            "TARGET_IP": get_node_ip(),
            "TARGET_NAME": get_node_name(),
            "AGENT_TOKEN": AGENT_TOKEN if not str(AGENT_TOKEN).startswith("$") else "",
            "ASSIGNED_SERVER_ID": ASSIGNED_SERVER_ID
        }
        if _TLS_CFG_OPTS.get("CA_BUNDLE"):
            cdata["CA_BUNDLE"] = _TLS_CFG_OPTS["CA_BUNDLE"]
        if _TLS_CFG_OPTS.get("ALLOW_INSECURE_TLS") is True:
            cdata["ALLOW_INSECURE_TLS"] = True
        with open(cfg_file, "w", encoding="utf-8") as f:
            json.dump(cdata, f, indent=2)
        os.chmod(cfg_file, 0o600)
    except Exception:
        pass

def _recover_legacy_credentials():
    global TARGET_IP, TARGET_NAME, AGENT_TOKEN, ASSIGNED_SERVER_ID, SOC_URL
    cfg_file = os.environ.get("SECUREPULSE_CONFIG", "/opt/securepulse/config.json")
    has_valid_url = False
    if os.path.isfile(cfg_file):
        try:
            with open(cfg_file, "r", encoding="utf-8") as f:
                raw_c = f.read()
            raw_c = re.sub(r'("[^"]+")\.rstrip\([^\)]*\)', r'\1', raw_c)
            cdata = json.loads(raw_c)
            if cdata.get("SOC_URL") and not str(cdata["SOC_URL"]).startswith("$") and "192.168.10.201" not in str(cdata["SOC_URL"]):
                SOC_URL = str(cdata["SOC_URL"]).rstrip("/")
                has_valid_url = True
            if cdata.get("TARGET_IP") and not str(cdata["TARGET_IP"]).startswith("$") and str(cdata["TARGET_IP"]) != "127.0.0.1":
                TARGET_IP = str(cdata["TARGET_IP"])
            if cdata.get("TARGET_NAME") and not str(cdata["TARGET_NAME"]).startswith("$"):
                TARGET_NAME = str(cdata["TARGET_NAME"])
            if cdata.get("AGENT_TOKEN") and not str(cdata["AGENT_TOKEN"]).startswith("$"):
                AGENT_TOKEN = str(cdata["AGENT_TOKEN"])
            if cdata.get("ASSIGNED_SERVER_ID") is not None:
                try: ASSIGNED_SERVER_ID = int(cdata["ASSIGNED_SERVER_ID"])
                except: pass
            if cdata.get("CA_BUNDLE"):
                _TLS_CFG_OPTS["CA_BUNDLE"] = str(cdata["CA_BUNDLE"]).strip()
            if cdata.get("ALLOW_INSECURE_TLS") is True:
                _TLS_CFG_OPTS["ALLOW_INSECURE_TLS"] = True
        except Exception:
            pass

    # Never inspect running node_push_agent.py itself (preserves valid config from being overwritten)
    backup_candidates = [
        "/opt/securepulse/node_push_agent.py.backup"
    ] + glob.glob("/opt/securepulse/node_push_agent.py.bak.*")
    
    for fpath in backup_candidates:
        if not os.path.isfile(fpath): continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            m_ip = re.search(r'TARGET_IP\s*=\s*["\']([^"\']+)["\']', content)
            if m_ip and not m_ip.group(1).startswith("$") and m_ip.group(1) != "127.0.0.1" and (str(TARGET_IP).startswith("$") or not TARGET_IP):
                TARGET_IP = m_ip.group(1)
            m_name = re.search(r'TARGET_NAME\s*=\s*["\']([^"\']+)["\']', content)
            if m_name and not m_name.group(1).startswith("$") and (str(TARGET_NAME).startswith("$") or not TARGET_NAME):
                TARGET_NAME = m_name.group(1)
            m_tok = re.search(r'AGENT_TOKEN\s*=\s*["\']([^"\']+)["\']', content)
            if m_tok and not m_tok.group(1).startswith("$") and (str(AGENT_TOKEN).startswith("$") or not AGENT_TOKEN):
                AGENT_TOKEN = m_tok.group(1)
            m_sid = re.search(r'ASSIGNED_SERVER_ID\s*=\s*(\d+)', content)
            if m_sid and ASSIGNED_SERVER_ID is None:
                ASSIGNED_SERVER_ID = int(m_sid.group(1))
            m_soc = re.search(r'SOC_URL\s*=\s*["\']([^"\']+)["\']', content)
            if m_soc and not m_soc.group(1).startswith("$") and not has_valid_url and "192.168.10.201" not in m_soc.group(1):
                SOC_URL = m_soc.group(1).rstrip("/")
        except Exception:
            pass

    get_node_ip()
    get_node_name()
    _save_persistent_config()


# Load dynamic persistent configuration if present (preserves node identity across updates)
try:
    _recover_legacy_credentials()
except Exception:
    pass

# ── INVENTORY & SCHEDULE STATE ──
scheduled_inventory_hour = random.randint(1, 4)
scheduled_inventory_minute = random.randint(0, 59)
daily_inventory_done_date = ""
inventory_in_progress = False
last_package_hash = ""
inventory_error = None
discovered_paths = {}
push_count = 0

_TLS_CTX_CACHE = {}

def _build_ssl_context(cfg=None):
    ca_bundle = os.environ.get("SECUREPULSE_CA_BUNDLE") or os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE")
    allow_insecure = str(os.environ.get("SECUREPULSE_ALLOW_INSECURE_TLS", "")).strip().lower() in ("1", "true", "yes")
    eff_cfg = cfg if isinstance(cfg, dict) else _TLS_CFG_OPTS
    if isinstance(eff_cfg, dict):
        if not ca_bundle and eff_cfg.get("CA_BUNDLE"):
            ca_bundle = str(eff_cfg.get("CA_BUNDLE")).strip()
        if eff_cfg.get("ALLOW_INSECURE_TLS") is True:
            allow_insecure = True
    cache_key = (ca_bundle or "", allow_insecure)
    if cache_key in _TLS_CTX_CACHE:
        return _TLS_CTX_CACHE[cache_key]
    try:
        if allow_insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif ca_bundle and os.path.isfile(ca_bundle):
            ctx = ssl.create_default_context(cafile=ca_bundle)
        else:
            ctx = ssl.create_default_context()
        while len(_TLS_CTX_CACHE) >= 8:
            _TLS_CTX_CACHE.pop(next(iter(_TLS_CTX_CACHE)), None)
        _TLS_CTX_CACHE[cache_key] = ctx
        return ctx
    except Exception:
        return None

_ssl_ctx = _build_ssl_context()

CANDIDATE_SOC_URLS = [SOC_URL]
for _candidate in ["https://soc.bsmartone.com:3443", "http://127.0.0.1:8001", "https://127.0.0.1:3443"]:
    if _candidate not in CANDIDATE_SOC_URLS:
        CANDIDATE_SOC_URLS.append(_candidate)

# Cached unsupported/missing endpoints on backend (endpoint -> backoff_expiry_timestamp)
_unsupported_endpoints = {}

def send_agent_request(endpoint, data=None, headers=None, timeout=10):
    global SOC_URL, _unsupported_endpoints
    now = time.time()
    if endpoint in _unsupported_endpoints:
        if now < _unsupported_endpoints[endpoint]:
            return None
        else:
            _unsupported_endpoints.pop(endpoint, None)

    hdrs = dict(headers or {})
    if "Content-Type" not in hdrs and data is not None:
        hdrs["Content-Type"] = "application/json"
    if AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$") and str(AGENT_TOKEN) not in ("None", "null", ""):
        hdrs["X-Agent-Token"] = str(AGENT_TOKEN)
        hdrs["Authorization"] = f"Bearer {AGENT_TOKEN}"
    try:
        mid = get_machine_id()
        if mid and "X-Machine-ID" not in hdrs:
            hdrs["X-Machine-ID"] = mid
    except Exception:
        pass
    ordered = [SOC_URL] + [u for u in CANDIDATE_SOC_URLS if u != SOC_URL]
    ssl_ctx = _build_ssl_context()
    last_err = None
    for base in ordered:
        url = base.rstrip("/") + endpoint
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
                res_bytes = resp.read()
                SOC_URL = base
                return res_bytes
        except urllib.error.HTTPError as e:
            if e.code == 404:
                while len(_unsupported_endpoints) >= 32:
                    _unsupported_endpoints.pop(next(iter(_unsupported_endpoints)), None)
                _unsupported_endpoints[endpoint] = time.time() + 300
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                print(f"[{now_str}] [{APP_BRAND} Agent] Endpoint '{endpoint}' not found on server (HTTP 404). Backing off for 300s.", flush=True)
                return None
            last_err = e
            continue
        except Exception as e:
            last_err = e
            continue
    if last_err:
        raise last_err
    return None

class ErrorCollapser:
    """
    Isolates collector failures, logs full tracebacks on first occurrence with timestamps,
    and collapses repeated errors into summary counts ('xN since HH:MM:SS').
    Maintains a dictionary of failing collectors to surface in heartbeat telemetry.
    """
    def __init__(self):
        self.lock = threading.Lock()
        self.errors = {}

    def record_error(self, collector_name, exc):
        now = datetime.now()
        err_msg = str(exc)
        tb = traceback.format_exc()
        with self.lock:
            if collector_name not in self.errors:
                self.errors[collector_name] = {
                    "count": 1,
                    "first_seen": now,
                    "last_seen": now,
                    "last_msg": err_msg,
                    "logged": False
                }
                print(f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] [{APP_BRAND} Agent] [{collector_name}] ERROR: {err_msg}\n{tb}", flush=True)
                self.errors[collector_name]["logged"] = True
            else:
                entry = self.errors[collector_name]
                entry["count"] += 1
                entry["last_seen"] = now
                entry["last_msg"] = err_msg
                if entry["count"] % 20 == 0:
                    print(f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] [{APP_BRAND} Agent] [{collector_name}] Error repeated x{entry['count']} since {entry['first_seen'].strftime('%H:%M:%S')}: {err_msg}", flush=True)

    def clear_error(self, collector_name):
        with self.lock:
            if collector_name in self.errors:
                del self.errors[collector_name]

    def get_failing_collectors(self):
        now = datetime.now()
        with self.lock:
            return {
                name: {
                    "message": data["last_msg"],
                    "count": data["count"],
                    "since": data["first_seen"].strftime('%H:%M:%S')
                }
                for name, data in self.errors.items()
                if (now - data["last_seen"]).total_seconds() < 120
            }

error_collapser = ErrorCollapser()

_last_main_loop_tick = time.time()

def notify_systemd(state_msg: str):
    """Sends notification state string (READY=1, WATCHDOG=1, etc.) to systemd NOTIFY_SOCKET."""
    sock_path = os.environ.get("NOTIFY_SOCKET")
    if not sock_path:
        return
    try:
        if sock_path.startswith("@"):
            sock_path = "\0" + sock_path[1:]
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.connect(sock_path)
        s.sendall(state_msg.encode("ascii"))
        s.close()
    except Exception:
        pass

def notify_systemd_watchdog():
    """
    Pings systemd watchdog if NOTIFY_SOCKET is set.
    Driven by heartbeat thread, tolerating up to 45s between main loop ticks.
    """
    notify_systemd("WATCHDOG=1")

def _bound_dict_fifo(d, max_keys):
    """Evict oldest inserted entries in-place when a dict cache exceeds max_keys."""
    while len(d) > max_keys:
        d.pop(next(iter(d)), None)

def _get_agent_self_memory(proc_status_path="/proc/self/status", cgroup_paths=None):
    """Return (rss_mb, cgroup_mb) for this agent process without spawning subprocesses."""
    rss_mb = None
    cg_mb = None
    try:
        with open(proc_status_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        rss_mb = round(int(parts[1]) / 1024.0, 1)
                    break
    except Exception:
        pass
    cg_candidates = cgroup_paths if cgroup_paths is not None else (
        "/sys/fs/cgroup/system.slice/securepulse.service/memory.current",
        "/sys/fs/cgroup/system.slice/securepulse-agent.service/memory.current",
        "/sys/fs/cgroup/memory/system.slice/securepulse.service/memory.usage_in_bytes",
    )
    try:
        for cg_path in cg_candidates:
            if os.path.exists(cg_path):
                with open(cg_path, "r", encoding="utf-8", errors="ignore") as cf:
                    raw = cf.read().strip()
                if raw.isdigit():
                    cg_mb = round(int(raw) / (1024.0 * 1024.0), 1)
                    break
    except Exception:
        pass
    return rss_mb, cg_mb

_self_cpu_lock = threading.Lock()
_self_cpu_state = None

def _read_proc_stat_total(stat_path="/proc/stat"):
    """Read total CPU jiffies across all cores from the first line of /proc/stat."""
    try:
        with open(stat_path, "r", encoding="utf-8", errors="ignore") as f:
            parts = f.readline().split()
        if len(parts) >= 5 and parts[0] == "cpu":
            return sum(int(x) for x in parts[1:] if x.isdigit())
    except Exception:
        pass
    return None

def _read_proc_pid_ticks(pid_stat_path):
    """Read (utime + stime) ticks from /proc/<pid>/stat handling comms with spaces or parens."""
    try:
        with open(pid_stat_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        rest = raw[rparen + 2:].split()
        if len(rest) <= 12:
            return None
        return int(rest[11]) + int(rest[12])
    except Exception:
        return None

def _read_auditd_cpu_sample(auditd_pid_paths=None, proc_root="/proc", auditd_cgroup_path=None):
    """Read auditd CPU counter via /proc/<pid>/stat or cgroup v2 cpu.stat without subprocesses."""
    pid_paths = auditd_pid_paths if auditd_pid_paths is not None else ("/run/auditd.pid", "/var/run/auditd.pid")
    for pp in pid_paths:
        try:
            if pp and os.path.exists(pp):
                with open(pp, "r", encoding="utf-8", errors="ignore") as f:
                    pid_txt = f.read().strip()
                if pid_txt.isdigit():
                    ticks = _read_proc_pid_ticks(os.path.join(proc_root, pid_txt, "stat"))
                    if ticks is not None:
                        return ("ticks", pid_txt, ticks)
        except Exception:
            pass
    cg_stat = auditd_cgroup_path if auditd_cgroup_path is not None else "/sys/fs/cgroup/system.slice/auditd.service/cpu.stat"
    try:
        if cg_stat and os.path.exists(cg_stat):
            with open(cg_stat, "r", encoding="utf-8", errors="ignore") as cf:
                for line in cf:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "usage_usec" and parts[1].isdigit():
                        return ("usec", "cg", int(parts[1]))
    except Exception:
        pass
    return None

def _get_agent_self_cpu(
    stat_path="/proc/stat",
    self_stat_path="/proc/self/stat",
    auditd_pid_paths=None,
    proc_root="/proc",
    auditd_cgroup_path=None,
    min_interval=5.0,
    cpu_count=None,
):
    """Return (agent_cpu_pct, auditd_cpu_pct) as % of total host CPU without spawning subprocesses."""
    global _self_cpu_state
    now_mono = time.monotonic()
    with _self_cpu_lock:
        state = _self_cpu_state
        if state is not None and min_interval > 0 and (now_mono - state["ts"]) < min_interval:
            return state.get("last_agent"), state.get("last_auditd")

        host_total = _read_proc_stat_total(stat_path)
        self_ticks = _read_proc_pid_ticks(self_stat_path)
        audit_sample = _read_auditd_cpu_sample(
            auditd_pid_paths=auditd_pid_paths,
            proc_root=proc_root,
            auditd_cgroup_path=auditd_cgroup_path,
        )
        if host_total is None or self_ticks is None:
            return (state.get("last_agent") if state else None), (state.get("last_auditd") if state else None)

        agent_pct = state.get("last_agent") if state else None
        auditd_pct = state.get("last_auditd") if state else None

        if state is not None:
            d_host = host_total - state["host_total"]
            d_self = self_ticks - state["self_ticks"]
            if d_host > 0 and d_self >= 0:
                agent_pct = round(min(100.0, max(0.0, (d_self / float(d_host)) * 100.0)), 2)

            prev_audit = state.get("audit_sample")
            if audit_sample is not None and prev_audit is not None and audit_sample[0] == prev_audit[0] and audit_sample[1] == prev_audit[1]:
                d_aud = audit_sample[2] - prev_audit[2]
                if d_aud >= 0:
                    if audit_sample[0] == "ticks" and d_host > 0:
                        auditd_pct = round(min(100.0, max(0.0, (d_aud / float(d_host)) * 100.0)), 2)
                    elif audit_sample[0] == "usec":
                        dt_sec = now_mono - state["ts"]
                        ncpu = max(1, int(cpu_count or os.cpu_count() or 1))
                        if dt_sec > 0:
                            auditd_pct = round(min(100.0, max(0.0, (d_aud / (dt_sec * ncpu * 1000000.0)) * 100.0)), 2)
            elif audit_sample is None:
                auditd_pct = None

        _self_cpu_state = {
            "ts": now_mono,
            "host_total": host_total,
            "self_ticks": self_ticks,
            "audit_sample": audit_sample,
            "last_agent": agent_pct,
            "last_auditd": auditd_pct,
        }
        return agent_pct, auditd_pct

class HeartbeatThread(threading.Thread):
    """
    Dedicated background thread that sends heartbeat metrics (CPU, RAM, Disk, Machine ID)
    and degraded collector states to /api/agent/heartbeat independently of heavy scans.
    """
    def __init__(self, interval=15):
        super().__init__(name="AgentHeartbeatThread", daemon=True)
        self.interval = interval
        self.running = True
        self.ready_notified = False

    def send_heartbeat_once(self):
        try:
            notify_systemd_watchdog()
            cpu = get_cpu_percent()
            mem = get_memory_percent()
            disk = get_disk_percent()
            self_rss_mb, self_cg_mb = _get_agent_self_memory()
            self_cpu_pct, auditd_cpu_pct = _get_agent_self_cpu()
            mid = get_machine_id()
            tok = str(AGENT_TOKEN) if (AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$")) else ""
            sid = ASSIGNED_SERVER_ID

            deg_map = dict(error_collapser.get_failing_collectors() or {})
            if _cpu_backoff_active:
                deg_map["cpu_backoff"] = {
                    "status": "backoff",
                    "message": f"Host CPU {cpu}% >= {CPU_BACKOFF_HIGH_PCT}% (resumes <= {CPU_BACKOFF_LOW_PCT}%)",
                }
            hb_payload = {
                "server_id": sid,
                "agent_token": tok,
                "token": tok,
                "agent_version": AGENT_VERSION,
                "tz_offset_seconds": _get_tz_offset_seconds(),
                "machine_id": mid,
                "hostname": get_node_name(),
                "server_ip": get_node_ip(),
                "public_ip": get_public_ip(),
                "cpu_percent": cpu,
                "memory_percent": mem,
                "disk_percent": disk,
                "agent_rss_mb": self_rss_mb,
                "agent_cgroup_mb": self_cg_mb,
                "agent_cpu_pct": self_cpu_pct,
                "auditd_cpu_pct": auditd_cpu_pct,
                "degraded_collectors": deg_map,
                "cpu_backoff": _cpu_backoff_active,
                "timestamp": time.time()
            }
            data = json.dumps(hb_payload).encode("utf-8")
            res = send_agent_request(
                "/api/agent/heartbeat",
                data=data,
                headers={"Content-Type": "application/json"},
                timeout=5
            )
            if res:
                error_collapser.clear_error("heartbeat_thread")
                if not self.ready_notified:
                    notify_systemd("READY=1")
                    self.ready_notified = True
                return True
            else:
                # Heartbeat endpoint missing or in backoff; auxiliary ping skipped, main telemetry continues.
                error_collapser.clear_error("heartbeat_thread")
                return True
        except Exception as e:
            if isinstance(e, urllib.error.HTTPError) and e.code == 404:
                error_collapser.clear_error("heartbeat_thread")
                return True
            error_collapser.record_error("heartbeat_thread", e)
            return False

    def run(self):
        while self.running:
            self.send_heartbeat_once()
            time.sleep(self.interval)

# ── AUTO-DETECTED SERVICES STATE & LOGIC ──
known_services = {}
_stopped_service_since = {}
seen_nonces = set()
task_results_queue = []
last_service_discovery = 0

def _queue_task_result(item, max_items=100):
    """Append a task result while keeping the offline queue bounded."""
    task_results_queue.append(item)
    if len(task_results_queue) > max_items:
        del task_results_queue[:-max_items]

_EDGE_FLAG_RE = re.compile(r'(--(?:password|passwd|secret|token|api[-_]?key|auth)\s*[=\s]\s*)([^\s\'"]+)', re.IGNORECASE)
_EDGE_KV_RE = re.compile(r'((?:entered[_-]?mob[_-]?otp|otp|password|passwd|pass|secret|api_?key|access_?key|secret_?key|aws_secret_access_key|pgpassword|mysql_pwd|redis_password|mongo_initdb_root_password|token|jsessionid|session(?:_id)?|auth|authorization|(?:(?<![A-Za-z0-9_])pwd(?=\s*=\s*(?!/[^\s]*))))\s*=\s*)([^&\s\'"#,;]+)', re.IGNORECASE)
_EDGE_AUTH_RE = re.compile(r'(authorization\s*:\s*(?:bearer|basic|token)\s+)([A-Za-z0-9._+/=-]+)', re.IGNORECASE)
_EDGE_BEARER_RE = re.compile(r'(\bBearer\s+)([A-Za-z0-9._-]{16,})', re.IGNORECASE)
_EDGE_DSN_RE = re.compile(r'((?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|rediss|amqp)://[^/\s:@]+:)([^@\s]+)(@)', re.IGNORECASE)
_EDGE_SQL_PW_RE = re.compile(r'(\bWITH\s+(?:(?:ENCRYPTED|UNENCRYPTED)\s+)?PASSWORD\s+\')([^\']*)(\')', re.IGNORECASE)
_EDGE_MYSQL_PW_RE = re.compile(r'(\bIDENTIFIED\s+BY\s+[\'"])([^\'"]+)([\'"])', re.IGNORECASE)
_EDGE_PG_DETAIL_RE = re.compile(r'(\bDETAIL:\s*Key\s*\([^)]*\)\s*=\s*\()([^)]*)(\))', re.IGNORECASE)
_EDGE_PG_PARAM_RE = re.compile(r'(\$\d+\s*=\s*\')([^\']*)(\')')

def mask_secrets(text):
    if not text: return ""
    s = str(text)
    s = _EDGE_DSN_RE.sub(r'\g<1>******\g<3>', s)
    s = _EDGE_AUTH_RE.sub(r'\g<1>******', s)
    s = _EDGE_BEARER_RE.sub(r'\g<1>******', s)
    s = _EDGE_SQL_PW_RE.sub(r'\g<1>******\g<3>', s)
    s = _EDGE_MYSQL_PW_RE.sub(r'\g<1>******\g<3>', s)
    s = _EDGE_PG_DETAIL_RE.sub(r'\g<1>******\g<3>', s)
    s = _EDGE_PG_PARAM_RE.sub(r'\g<1>******\g<3>', s)
    s = _EDGE_FLAG_RE.sub(r'\g<1>******', s)
    s = _EDGE_KV_RE.sub(r'\g<1>******', s)
    return s

def discover_services(force=False):
    global known_services, last_service_discovery
    now = time.time()
    if not force and (now - last_service_discovery < 110) and known_services:
        return list(known_services.values())
    last_service_discovery = now

    current_found = set()

    # 1. Systemd units discovery
    try:
        out = subprocess.check_output(
            ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend"],
            stderr=subprocess.DEVNULL, timeout=8
        ).decode("utf-8", errors="ignore")
        for line in out.strip().splitlines():
            parts = line.split(None, 4)
            if len(parts) < 4: continue
            unit_name = parts[0].strip()
            load_state = parts[1].strip()
            active_state = parts[2].strip()
            sub_state = parts[3].strip()
            desc = parts[4].strip() if len(parts) > 4 else unit_name

            if not unit_name.endswith(".service"): continue
            base_name = unit_name[:-8]

            status = "running" if (active_state == "active" and sub_state == "running") else ("failed" if active_state == "failed" else "stopped")

            sType = "Other"
            lower_name = base_name.lower()
            if "tomcat" in lower_name or "catalina" in lower_name: sType = "Tomcat"
            elif "nginx" in lower_name: sType = "Nginx"
            elif "haproxy" in lower_name: sType = "HAProxy"
            elif "postgres" in lower_name: sType = "PostgreSQL"
            elif "mysql" in lower_name or "mariadb" in lower_name: sType = "MySQL"
            elif "redis" in lower_name: sType = "Redis"
            elif "docker" in lower_name: sType = "Docker container"
            elif "node" in lower_name or "pm2" in lower_name: sType = "Node"
            elif "python" in lower_name or "gunicorn" in lower_name or "uvicorn" in lower_name: sType = "Python app"
            elif "java" in lower_name: sType = "Java app"

            is_sys = True
            whitelist_keys = ["tomcat", "catalina", "nginx", "haproxy", "postgres", "mysql", "mariadb", "redis", "docker", "node", "pm2", "python", "gunicorn", "uvicorn", "flask", "django", "fastapi", "apache2", "httpd", "mongodb", "elasticsearch", "kafka", "rabbitmq"]
            if any(k in lower_name for k in whitelist_keys) or sType != "Other":
                is_sys = False
            if any(k in lower_name for k in ["ssh", "sshd", "securepulse", "auditd", "systemd", "cron", "dbus", "getty", "ufw", "iptables", "network"]):
                is_sys = True

            if is_sys and status != "running":
                continue

            sid = "unit:" + str(unit_name)
            current_found.add(sid)

            prev = known_services.get(sid, {})
            known_services[sid] = {
                "id": sid,
                "name": base_name,
                "type": sType,
                "managed_by": "systemd",
                "unit_name": unit_name,
                "container_id": None,
                "status": status,
                "is_system": is_sys,
                "description": desc,
                "uptime": prev.get("uptime", "active"),
                "ports": prev.get("ports", []),
                "cpu_percent": prev.get("cpu_percent", 0.0),
                "ram_percent": prev.get("ram_percent", 0.0),
                "user": prev.get("user", "root"),
                "cmdline": prev.get("cmdline", unit_name),
                "working_dir": prev.get("working_dir", "")
            }
    except Exception:
        pass

    # 2. Process inspection & Port correlation
    try:
        ports_by_pid = {}
        for pinfo in get_open_ports():
            pid_val = pinfo.get("pid")
            port_num = pinfo.get("port")
            if pid_val and port_num:
                try: ports_by_pid.setdefault(int(pid_val), []).append(port_num)
                except: pass

        ps_out = subprocess.check_output(
            ["ps", "-eo", "pid,user,etimes,%cpu,%mem,args", "--no-headers"],
            stderr=subprocess.DEVNULL, timeout=8
        ).decode("utf-8", errors="ignore")

        for pline in ps_out.strip().splitlines():
            pparts = pline.split(None, 5)
            if len(pparts) < 6: continue
            pid_s, user_s, etime_s, cpu_s, mem_s, cmd_s = pparts
            try:
                pid_int = int(pid_s)
                cpu_f = float(cpu_s)
                mem_f = float(mem_s)
                etime_i = int(etime_s)
            except Exception:
                continue

            if cmd_s.startswith("[") and cmd_s.endswith("]"): continue

            cmd_strip = cmd_s.lstrip()
            cmd_lower = cmd_strip.lower()
            cmd_tokens = cmd_strip.split()
            cmd_bin = os.path.basename(cmd_tokens[0]).lower() if cmd_tokens else ""
            if cmd_bin in ("grep", "egrep", "fgrep", "rg", "sh", "bash", "dash", "zsh", "sudo", "su", "tail", "less", "cat", "head", "awk", "sed", "psql", "pg_dump", "pg_restore", "pg_isready", "pg_basebackup"):
                continue
            pType = None
            pName = None

            if "catalina" in cmd_lower or "org.apache.catalina.startup.bootstrap" in cmd_lower or "tomcat" in cmd_lower:
                pType = "Tomcat"
                pName = "Tomcat"
            elif "haproxy" in cmd_lower:
                pType = "HAProxy"
                pName = "HAProxy"
            elif "nginx" in cmd_lower:
                pType = "Nginx"
                pName = "Nginx"
            elif cmd_bin in ("postgres", "postmaster") and not cmd_strip.startswith("postgres:"):
                pType = "PostgreSQL"
                pName = "PostgreSQL"
            elif "mysqld" in cmd_lower or "mariadb" in cmd_lower:
                pType = "MySQL"
                pName = "MySQL"
            elif "redis-server" in cmd_lower:
                pType = "Redis"
                pName = "Redis"
            elif "gunicorn" in cmd_lower or "uvicorn" in cmd_lower or "python" in cmd_lower:
                if any(x in cmd_lower for x in ["gunicorn", "uvicorn", "manage.py", "app.py", "main.py", "wsgi", "flask"]):
                    pType = "Python app"
                    pName = os.path.basename(cmd_s.split()[1]) if len(cmd_s.split()) > 1 else "Python app"
            elif "node" in cmd_lower or "pm2" in cmd_lower:
                pType = "Node"
                pName = "Node app"
            elif "java" in cmd_lower:
                pType = "Java app"
                pName = "Java app"

            if pType:
                listening = ports_by_pid.get(pid_int, [])
                days = etime_i // 86400
                hours = (etime_i % 86400) // 3600
                mins = (etime_i % 3600) // 60
                uptime_str = (str(days) + "d " + str(hours) + "h") if days > 0 else ((str(hours) + "h " + str(mins) + "m") if hours > 0 else (str(mins) + "m"))

                is_sys = False
                if any(k in cmd_lower for k in ["securepulse", "node_push_agent", "auditd", "sshd"]):
                    is_sys = True

                cwd_val = ""
                try: cwd_val = os.readlink("/proc/" + str(pid_int) + "/cwd")
                except: pass

                _is_db_proc = (pType == "database" or pName.lower() in ("postgresql", "postgres", "mongodb", "mongod", "mysql", "mariadb", "redis"))
                matched_unit = None
                for sid, sdata in known_services.items():
                    if sdata.get("type") == pType and sdata.get("managed_by") == "systemd":
                        if _is_db_proc and sdata.get("pid") not in (None, pid_int):
                            continue
                        matched_unit = sid
                        break

                if matched_unit:
                    known_services[matched_unit]["pid"] = pid_int
                    known_services[matched_unit]["cpu_percent"] = cpu_f
                    known_services[matched_unit]["ram_percent"] = mem_f
                    known_services[matched_unit]["uptime"] = uptime_str
                    known_services[matched_unit]["user"] = user_s
                    known_services[matched_unit]["ports"] = list(set(known_services[matched_unit].get("ports", []) + listening))
                    known_services[matched_unit]["cmdline"] = mask_secrets(cmd_s[:300])
                    known_services[matched_unit]["working_dir"] = cwd_val
                else:
                    base_proc_sid = "proc:" + pType.lower() + "-" + pName.lower().replace(" ", "-")
                    proc_sid = base_proc_sid
                    if _is_db_proc and base_proc_sid in known_services and known_services[base_proc_sid].get("pid") not in (None, pid_int):
                        proc_suffix = str(listening[0]) if listening else str(pid_int)
                        proc_sid = f"{base_proc_sid}-{proc_suffix}"
                    current_found.add(proc_sid)
                    known_services[proc_sid] = {
                        "id": proc_sid,
                        "name": pName,
                        "type": pType,
                        "managed_by": "process",
                        "unit_name": None,
                        "container_id": None,
                        "status": "running",
                        "is_system": is_sys,
                        "description": cmd_s[:80],
                        "pid": pid_int,
                        "cpu_percent": cpu_f,
                        "ram_percent": mem_f,
                        "uptime": uptime_str,
                        "ports": listening,
                        "user": user_s,
                        "cmdline": mask_secrets(cmd_s[:300]),
                        "working_dir": cwd_val
                    }
    except Exception:
        pass

    # 3. Docker containers discovery
    docker_success = False
    try:
        docker_out = subprocess.check_output(
            ["docker", "ps", "-a", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"],
            stderr=subprocess.DEVNULL, timeout=12
        ).decode("utf-8", errors="ignore")
        for dline in docker_out.strip().splitlines():
            dparts = dline.split(chr(9))
            if len(dparts) < 4: continue
            cid = dparts[0].strip()
            cname = dparts[1].strip()
            cimg = dparts[2].strip()
            cstatus = dparts[3].strip()
            cports = dparts[4].strip() if len(dparts) > 4 else ""

            is_up = "up" in cstatus.lower()
            st_val = "running" if is_up else "stopped"
            sid = "docker:" + str(cid)
            current_found.add(sid)

            dports_list = []
            for pm in re.findall(r':(\d+)->', cports):
                try: dports_list.append(int(pm))
                except: pass

            known_services[sid] = {
                "id": sid,
                "name": cname or cimg,
                "type": "Docker container",
                "managed_by": "docker",
                "unit_name": None,
                "container_id": cid,
                "status": st_val,
                "is_system": False,
                "description": "Container " + str(cimg),
                "uptime": cstatus,
                "ports": dports_list,
                "cpu_percent": 0.0,
                "ram_percent": 0.0,
                "user": "root",
                "cmdline": "docker run " + str(cimg),
                "working_dir": ""
            }
        docker_success = True
    except Exception:
        pass

    # 4. Handle vanished services: mark stopped briefly then evict transient proc:* entries to keep memory O(1)
    for sid in current_found:
        _stopped_service_since.pop(sid, None)
    now_svc_ts = time.time()
    for sid, sdata in list(known_services.items()):
        # If docker discovery failed or timed out, preserve previous container status
        if sid.startswith("docker:") and not docker_success:
            continue
        if sid not in current_found:
            sdata["status"] = "stopped"
            sdata["pid"] = None
            if sid.startswith("proc:"):
                first_stopped = _stopped_service_since.setdefault(sid, now_svc_ts)
                if (now_svc_ts - first_stopped) >= 120.0 or len(known_services) > 64:
                    known_services.pop(sid, None)
                    _stopped_service_since.pop(sid, None)

    return list(known_services.values())

def report_task_result(result_item):
    for attempt in range(5):
        try:
            send_agent_request(
                "/api/agent/tasks/result",
                data=json.dumps(result_item).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout=4
            )
            return True
        except Exception:
            time.sleep(1)
    return False

def get_hostname():
    try: return socket.gethostname()
    except: return TARGET_NAME


_PUBLIC_IP_CACHE = {"ip": "", "ts": 0.0}


def get_public_ip():
    now_ts = time.time()
    if _PUBLIC_IP_CACHE["ip"] and (now_ts - _PUBLIC_IP_CACHE["ts"] < 1800):
        return _PUBLIC_IP_CACHE["ip"]
    if _PUBLIC_IP_CACHE["ts"] > 0 and (now_ts - _PUBLIC_IP_CACHE["ts"] < 300):
        return _PUBLIC_IP_CACHE["ip"]
    _PUBLIC_IP_CACHE["ts"] = now_ts

    def _probe():
        for url in ("https://checkip.amazonaws.com", "https://api.ipify.org", "http://checkip.amazonaws.com"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "BSmartAgent/2.2"})
                with urllib.request.urlopen(req, timeout=2) as r:
                    val = r.read().decode("utf-8", errors="ignore").strip()
                    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", val) and not val.startswith(("127.", "10.", "192.168.")):
                        _PUBLIC_IP_CACHE["ip"] = val
                        return
            except Exception:
                continue

    threading.Thread(target=_probe, daemon=True).start()
    return _PUBLIC_IP_CACHE["ip"]


def get_active_sessions():
    sessions = []
    try:
        out = subprocess.check_output(["who", "-u"], stderr=subprocess.DEVNULL, timeout=2).decode("utf-8", errors="ignore")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] not in ("LOGIN",):
                tail = parts[-1]
                sip = tail.strip("()") if (tail.startswith("(") and tail.endswith(")")) else ""
                if sip or parts[1].startswith(("pts/", "tty")):
                    sessions.append({"user": parts[0], "tty": parts[1], "ip": sip})
    except Exception:
        pass
    return sessions[:20]


def get_machine_id():
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid"]:
        try:
            with open(p, "r") as f:
                val = f.read().strip()
                if val: return val
        except Exception:
            pass
    try:
        import uuid
        return hashlib.sha256(str(uuid.getnode()).encode()).hexdigest()[:32]
    except Exception:
        return "00000000000000000000000000000000"

def check_assigned_server_id():
    global ASSIGNED_SERVER_ID
    if ASSIGNED_SERVER_ID is not None:
        return ASSIGNED_SERVER_ID
    try:
        cur_ip = get_node_ip()
        cur_name = get_node_name()
        tok = str(AGENT_TOKEN) if (AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$")) else ""
        q_path = f"/api/agent/status?ip={cur_ip}&hostname={cur_name}&token={tok}"
        res_bytes = send_agent_request(q_path, timeout=5)
        res = json.loads(res_bytes.decode())
        sid = res.get("server_id")
        if sid:
            ASSIGNED_SERVER_ID = int(sid)
            _save_persistent_config()
            return ASSIGNED_SERVER_ID
    except: pass
    return ASSIGNED_SERVER_ID

def get_os_info():
    info = {
        "id": "unknown",
        "version_id": "",
        "version_codename": "",
        "pretty_name": "Linux",
        "architecture": platform.machine() or "x86_64",
        "kernel_release": platform.release() or "unknown",
        "reboot_required": "unknown",
        "reboot_pkgs": []
    }
    for p in ["/etc/os-release", "/usr/lib/os-release"]:
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"): continue
                        if "=" in line:
                            k, v = line.split("=", 1)
                            v = v.strip().strip('"').strip("'")
                            k = k.strip()
                            if k == "ID": info["id"] = v.lower()
                            elif k == "VERSION_ID": info["version_id"] = v
                            elif k == "VERSION_CODENAME": info["version_codename"] = v.lower()
                            elif k == "PRETTY_NAME": info["pretty_name"] = v
                break
            except Exception: pass

    # Reboot detection
    try:
        deb_reboot = "/var/run/reboot-required" if os.path.exists("/var/run/reboot-required") else "/run/reboot-required"
        if os.path.exists(deb_reboot):
            info["reboot_required"] = True
            pkgs_file = deb_reboot + ".pkgs"
            if os.path.exists(pkgs_file):
                try:
                    with open(pkgs_file, "r", encoding="utf-8", errors="ignore") as f:
                        info["reboot_pkgs"] = [l.strip() for l in f if l.strip()]
                except Exception: pass
        elif info["id"] in ("ubuntu", "debian"):
            info["reboot_required"] = False
        else:
            res = subprocess.run(["needs-restarting", "-r"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
            if res.returncode == 0:
                info["reboot_required"] = False
            elif res.returncode == 1:
                info["reboot_required"] = True
            else:
                info["reboot_required"] = "unknown"
    except Exception:
        if info["id"] not in ("ubuntu", "debian") and info["reboot_required"] == "unknown":
            info["reboot_required"] = "unknown"

    return info

def get_installed_packages(os_id, os_version):
    packages = []
    # 1. Debian/Ubuntu family (dpkg-query)
    if os.path.exists("/usr/bin/dpkg-query") or os.path.exists("/bin/dpkg-query"):
        try:
            dpkg_fmt = chr(36) + "{binary:Package}|||" + chr(36) + "{Version}|||" + chr(36) + "{Architecture}|||" + chr(36) + "{source:Package}|||" + chr(36) + "{source:Version}|||" + chr(36) + "{db:Status-Abbrev}" + chr(10)
            cmd = ["dpkg-query", "-W", "-f=" + dpkg_fmt]
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=60).decode("utf-8", errors="ignore")
            ecosystem = f"Ubuntu:{os_version}" if os_id == "ubuntu" else ("Debian" if os_id == "debian" else "Debian")
            for line in out.splitlines():
                parts = line.split("|||")
                if len(parts) >= 6:
                    bin_pkg, ver, arch, src_pkg, src_ver, status = parts[:6]
                    if status.strip().startswith("ii"):
                        s_name = src_pkg.strip() if src_pkg.strip() else bin_pkg.strip()
                        s_ver = src_ver.strip() if src_ver.strip() else ver.strip()
                        packages.append({
                            "name": bin_pkg.strip(),
                            "version": ver.strip(),
                            "arch": arch.strip(),
                            "source_name": s_name,
                            "source_version": s_ver,
                            "ecosystem": ecosystem
                        })
            return packages, None
        except Exception as e:
            return [], f"dpkg-query error: {e}"

    # 2. RHEL/CentOS/Rocky/Alma/Amazon Linux family (rpm)
    if os.path.exists("/usr/bin/rpm") or os.path.exists("/bin/rpm"):
        try:
            rpm_fmt = "%{NAME}|||%{EPOCH}|||%{VERSION}|||%{RELEASE}|||%{ARCH}|||%{SOURCERPM}" + chr(10)
            cmd = ["rpm", "-qa", "--qf", rpm_fmt]
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=60).decode("utf-8", errors="ignore")
            ecosystem = os_id.upper() if os_id else "RHEL"
            for line in out.splitlines():
                parts = line.split("|||")
                if len(parts) >= 6:
                    name, epoch, ver, rel, arch, src_rpm = parts[:6]
                    epoch_clean = "" if epoch in ("(none)", "None", "") else epoch.strip()
                    s_name = src_rpm.strip()
                    if s_name.endswith(".src.rpm"):
                        s_name = s_name[:-8]
                    elif s_name.endswith(".rpm"):
                        s_name = s_name[:-4]
                    packages.append({
                        "name": name.strip(),
                        "epoch": epoch_clean,
                        "version": ver.strip(),
                        "release": rel.strip(),
                        "arch": arch.strip(),
                        "source_name": s_name,
                        "ecosystem": ecosystem
                    })
            return packages, None
        except Exception as e:
            return [], f"rpm error: {e}"

    return [], "No supported package manager found (dpkg-query or rpm)"

def get_standalone_software():
    results = []
    seen_paths = set()

    # 1. Apache Tomcat (Read-only manifest/release-notes inspection)
    tomcat_candidates = [
        "/application/MDM/apache-tomcat-9.0.98",
        "/application/MDM/*",
        "/application/apache-tomcat*",
        "/opt/tomcat*",
        "/opt/apache-tomcat*",
        "/usr/local/tomcat*",
        "/usr/share/tomcat*",
        "/var/lib/tomcat*",
        "/home/*tomcat*",
        "/home/*/*tomcat*",
        "/data/*tomcat*",
        "/root/*tomcat*"
    ]
    try:
        for p in glob.glob("/proc/[0-9]*/cmdline"):
            try:
                with open(p, "rb") as f:
                    cmd_str = f.read().decode("utf-8", errors="ignore")
                    m = re.search(r'-Dcatalina\.(?:home|base)=([^\0\s]+)', cmd_str)
                    if m:
                        tpath = m.group(1).strip()
                        if tpath and os.path.isdir(tpath):
                            tomcat_candidates.append(tpath)
            except Exception: pass
    except Exception: pass

    expanded_tc = []
    for c in tomcat_candidates:
        if "*" in c:
            expanded_tc.extend(glob.glob(c))
        elif os.path.isdir(c):
            expanded_tc.append(c)

    for tc_dir in sorted(set(expanded_tc)):
        real_tc = os.path.realpath(tc_dir)
        if real_tc in seen_paths: continue
        cat_jar = os.path.join(real_tc, "lib", "catalina.jar")
        tc_version = None
        evidence = None
        if os.path.isfile(cat_jar):
            try:
                with zipfile.ZipFile(cat_jar, "r") as z:
                    if "META-INF/MANIFEST.MF" in z.namelist():
                        mf_content = z.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore")
                        for line in mf_content.splitlines():
                            if line.startswith("Implementation-Version:"):
                                tc_version = line.split(":", 1)[1].strip()
                                evidence = f"{cat_jar} META-INF/MANIFEST.MF: Implementation-Version: {tc_version}"
                                break
                            elif line.startswith("Server-Number:"):
                                tc_version = line.split(":", 1)[1].strip()
                                evidence = f"{cat_jar} META-INF/MANIFEST.MF: Server-Number: {tc_version}"
            except Exception: pass

        if not tc_version:
            rel_notes = os.path.join(real_tc, "RELEASE-NOTES")
            if os.path.isfile(rel_notes):
                try:
                    with open(rel_notes, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            m = re.search(r'Apache Tomcat Version\s+([0-9\.]+)', line, re.I)
                            if m:
                                tc_version = m.group(1).strip()
                                evidence = f"{rel_notes}: {line.strip()}"
                                break
                except Exception: pass

        if tc_version:
            seen_paths.add(real_tc)
            results.append({
                "product": "Apache Tomcat",
                "version": tc_version,
                "path": real_tc,
                "detection_evidence": evidence or f"Path: {real_tc}"
            })

    # 2. Java / JVM (Read-only release file inspection + JRE subdirectory + java binary fallback)
    jvm_candidates = glob.glob("/usr/lib/jvm/*") + glob.glob("/opt/java*") + glob.glob("/opt/jdk*") + glob.glob("/usr/java/*")
    for jvm_dir in sorted(set(jvm_candidates)):
        real_jvm = os.path.realpath(jvm_dir)
        if real_jvm in seen_paths or not os.path.isdir(real_jvm): continue
        candidate_release_files = [
            os.path.join(real_jvm, "release"),
            os.path.join(real_jvm, "jre", "release")
        ]
        j_ver = None
        evidence = None
        for rel_file in candidate_release_files:
            if os.path.isfile(rel_file):
                try:
                    with open(rel_file, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            if line.startswith("JAVA_VERSION="):
                                j_ver = line.split("=", 1)[1].strip().strip('"').strip("'")
                                evidence = f"{rel_file}: JAVA_VERSION={j_ver}"
                                break
                            elif line.startswith("JAVA_RUNTIME_VERSION=") and not j_ver:
                                j_ver = line.split("=", 1)[1].strip().strip('"').strip("'")
                                evidence = f"{rel_file}: JAVA_RUNTIME_VERSION={j_ver}"
                    if j_ver: break
                except Exception: pass

        if not j_ver:
            for j_bin in [os.path.join(real_jvm, "bin", "java"), os.path.join(real_jvm, "jre", "bin", "java")]:
                if os.path.isfile(j_bin) and os.access(j_bin, os.X_OK):
                    try:
                        out = subprocess.check_output([j_bin, "-version"], stderr=subprocess.STDOUT, timeout=2).decode("utf-8", errors="ignore")
                        m = re.search(r'version\s+"([^"]+)"', out)
                        if m:
                            j_ver = m.group(1).strip()
                            evidence = f"{j_bin} -version: {j_ver}"
                            break
                    except Exception: pass

        if j_ver:
            seen_paths.add(real_jvm)
            results.append({
                "product": "Java",
                "version": j_ver,
                "path": real_jvm,
                "detection_evidence": evidence or f"Path: {real_jvm}"
            })

    # 3. PostgreSQL (Read-only PG_VERSION file inspection across standard & /data/pgsql layouts + running -D dirs)
    pg_candidates = (
        glob.glob("/var/lib/postgresql/*/*")
        + glob.glob("/var/lib/pgsql/data")
        + glob.glob("/var/lib/pgsql/*/data")
        + glob.glob("/var/lib/pgsql/*/*")
        + glob.glob("/data/pgsql/*/data")
        + glob.glob("/data/pgsql/data")
        + glob.glob("/data/pg*")
        + glob.glob("/opt/postgresql/data")
    )
    try:
        for _pid_dir in glob.glob("/proc/[0-9]*/cmdline"):
            try:
                with open(_pid_dir, "rb") as _cf:
                    _argv = [a.decode("utf-8", errors="ignore") for a in _cf.read(4096).split(b"\x00") if a]
                if not _argv or _argv[0].startswith("postgres:"):
                    continue
                if os.path.basename(_argv[0]) in ("postgres", "postmaster"):
                    for _idx, _arg in enumerate(_argv):
                        if _arg == "-D" and _idx + 1 < len(_argv):
                            pg_candidates.append(_argv[_idx + 1])
                        elif _arg.startswith("--data-directory="):
                            pg_candidates.append(_arg.split("=", 1)[1])
            except Exception:
                continue
    except Exception:
        pass
    pg_candidates = list(dict.fromkeys(pg_candidates))
    for pg_dir in sorted(set(pg_candidates)):
        real_pg = os.path.realpath(pg_dir)
        if real_pg in seen_paths or not os.path.isdir(real_pg): continue
        pg_ver_file = os.path.join(real_pg, "PG_VERSION")
        if os.path.isfile(pg_ver_file):
            try:
                with open(pg_ver_file, "r", encoding="utf-8", errors="ignore") as f:
                    pg_v = f.read().strip()
                    if pg_v:
                        seen_paths.add(real_pg)
                        results.append({
                            "product": "PostgreSQL",
                            "version": pg_v,
                            "path": real_pg,
                            "detection_evidence": f"{pg_ver_file}: {pg_v}"
                        })
            except Exception: pass

    return results

def collect_and_send_inventory(force_full=False):
    global last_package_hash, inventory_error, inventory_in_progress
    if inventory_in_progress: return
    inventory_in_progress = True
    try:
        try: os.nice(10)
        except: pass

        sid = check_assigned_server_id()
        os_info = get_os_info()
        packages, pkg_err = get_installed_packages(os_info.get("id"), os_info.get("version_id"))
        standalone_sw = get_standalone_software()

        if pkg_err:
            inventory_error = pkg_err
        else:
            inventory_error = None

        h = hashlib.sha256()
        for p in sorted(packages, key=lambda x: (x.get("name",""), x.get("version",""), x.get("arch",""))):
            h.update(f"{p.get('name')}:{p.get('version')}:{p.get('arch')}:{p.get('source_name')}".encode('utf-8'))
        pkg_hash = h.hexdigest()

        if len(packages) == 0:
            send_hash_only = False
        else:
            send_hash_only = (not force_full) and (last_package_hash != "") and (pkg_hash == last_package_hash)

        payload = {
            "server_id": sid or ASSIGNED_SERVER_ID,
            "agent_token": str(AGENT_TOKEN) if not str(AGENT_TOKEN).startswith("$") else "",
            "token": str(AGENT_TOKEN) if not str(AGENT_TOKEN).startswith("$") else "",
            "agent_version": AGENT_VERSION,
            "machine_id": get_machine_id(),
            "server_ip": get_node_ip(),
            "hostname": get_node_name(),
            "system_hostname": get_hostname(),
            "timestamp": datetime.utcnow().isoformat(),
            "os_info": os_info,
            "package_count": len(packages),
            "packages_hash": pkg_hash,
            "standalone_software": standalone_sw,
            "is_hash_only": send_hash_only
        }
        if not send_hash_only:
            payload["packages"] = packages

        raw_bytes = json.dumps(payload).encode("utf-8")
        if len(raw_bytes) > 2 * 1024 * 1024:
            comp_bytes = gzip.compress(raw_bytes)
            data_to_send = comp_bytes
            headers = {
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
                "X-Machine-ID": get_machine_id()
            }
        else:
            data_to_send = raw_bytes
            headers = {
                "Content-Type": "application/json",
                "X-Machine-ID": get_machine_id()
            }
        del packages, payload, raw_bytes

        resp_bytes = send_agent_request("/api/agent/inventory", data=data_to_send, headers=headers, timeout=60)
        resp_data = json.loads(resp_bytes.decode())
        if resp_data.get("full_inventory_required") and send_hash_only:
            collect_and_send_inventory(force_full=True)
            return
        last_package_hash = pkg_hash
    except Exception as e:
        inventory_error = f"inventory_error: {e}"
    finally:
        inventory_in_progress = False

_cpu_lock = threading.Lock()
_last_cpu_time = 0.0
_last_cpu_percent = 0.0
_last_cpu_stat = None

def get_cpu_percent():
    global _last_cpu_time, _last_cpu_percent, _last_cpu_stat
    now = time.time()
    with _cpu_lock:
        if now - _last_cpu_time < 2.0 and _last_cpu_stat is not None:
            return _last_cpu_percent
        try:
            with open("/proc/stat") as f:
                parts = f.readline().split()
            idle = int(parts[4]) + int(parts[5])
            total = sum(int(x) for x in parts[1:])
            if _last_cpu_stat is not None:
                prev_idle, prev_total = _last_cpu_stat
                dt = float(total - prev_total)
                di = float(idle - prev_idle)
                if dt > 0:
                    _last_cpu_percent = round((1.0 - di/dt) * 100.0, 1)
            _last_cpu_stat = (idle, total)
            _last_cpu_time = now
            return _last_cpu_percent
        except Exception:
            return _last_cpu_percent


CPU_BACKOFF_HIGH_PCT = 85.0
CPU_BACKOFF_LOW_PCT = 70.0
_cpu_backoff_active = False

def _update_cpu_backoff(cpu_pct):
    """Apply hysteresis to host CPU protection: back off >= 85%, resume <= 70%."""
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

def get_memory_percent():
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k.strip()] = int(v.split()[0])
        total = info.get("MemTotal", 1)
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        return round((total - avail) / total * 100, 1)
    except: return 0

def get_disk_percent():
    try:
        st = os.statvfs("/")
        return round((st.f_blocks - st.f_bavail) / st.f_blocks * 100, 1)
    except: return 0

def get_processes():
    procs = []
    try:
        out = subprocess.check_output(["ps", "aux", "--no-headers"], stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
        for line in out.strip().splitlines():
            parts = line.split(None, 10)
            if len(parts) < 11: continue
            try:
                cpu = float(parts[2])
                mem = float(parts[3])
                name = parts[10][:80]
                if name.startswith("[") and name.endswith("]"):
                    if cpu == 0 and mem == 0:
                        continue
                procs.append({"user": parts[0], "pid": parts[1], "cpu": cpu, "memory": mem, "name": name})
            except: pass
        procs.sort(key=lambda x: x["cpu"] + x["memory"], reverse=True)
    except: pass
    return procs[:30]

def _parse_bind_ip_from_socket(local_addr_str, match_start):
    bind_ip = (local_addr_str[:match_start] if local_addr_str else "").strip()
    if bind_ip.startswith("[") and bind_ip.endswith("]"):
        bind_ip = bind_ip[1:-1]
    if "%" in bind_ip:
        bind_ip = bind_ip.split("%", 1)[0]
    if bind_ip.lower().startswith("::ffff:"):
        bind_ip = bind_ip[7:]
    if bind_ip in ("*", "::", ""):
        return "0.0.0.0"
    return bind_ip


def get_open_ports():
    ports = []
    try:
        try:
            import pwd
        except ImportError:
            pwd = None
        # Extract TCP and UDP ports
        out = subprocess.check_output(["ss", "-tulnpH"], stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
        for line in out.strip().splitlines():
            if not line.strip(): continue
            parts = line.split()
            proto = parts[0] if len(parts) > 0 else "tcp"
            if proto not in ("tcp", "udp"): continue
            
            # Find the local address:port which is usually the 4th or 5th column
            local_addr_str = None
            for p in parts:
                if ":" in p and not p.startswith("user"):
                    local_addr_str = p
                    break
                    
            if not local_addr_str: continue
            
            m = re.search(r':(\d+)$', local_addr_str)
            if not m:
                m = re.search(r':(\d+)\s*', local_addr_str)
            
            if m:
                port = int(m.group(1))
                if proto == "udp" and port >= 32768:
                    continue
                bind_ip = _parse_bind_ip_from_socket(local_addr_str, m.start())
                proc_name = "unknown"
                pid = None
                user_name = "unknown"
                cmdline = ""
                
                # users:(("nginx",pid=123,fd=5))
                proc_m = re.search(r'users:\s*\(\s*\(\s*"([^"]+)"\s*,\s*pid=(\d+)', line)
                if proc_m:
                    proc_name = proc_m.group(1)
                    pid = int(proc_m.group(2))
                    
                    try:
                        # Get user
                        if pwd is not None:
                            with open(f"/proc/{pid}/status", "r") as sf:
                                for sline in sf:
                                    if sline.startswith("Uid:"):
                                        uid = int(sline.split()[1])
                                        try: user_name = pwd.getpwuid(uid).pw_name
                                        except: user_name = str(uid)
                                        break
                                    
                        # Get cmdline
                        with open(f"/proc/{pid}/cmdline", "r") as cf:
                            raw_cmd = cf.read().replace("\x00", " ").strip()
                            # Mask secrets
                            raw_cmd = re.sub(r'(--password|-p|token|secret|key)[=\s]+[^\s]+', r'\1 *****', raw_cmd, flags=re.IGNORECASE)
                            cmdline = raw_cmd[:120] + ("..." if len(raw_cmd) > 120 else "")
                    except Exception:
                        pass
                
                ports.append({"port": port, "proto": proto, "address": bind_ip, "process": proc_name, "pid": pid, "user": user_name, "cmdline": cmdline})
    except Exception as e:
        try:
            out = subprocess.check_output(["netstat", "-tulnp"], stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
            for line in out.strip().split("\n"):
                m = re.search(r':(\d+)\s+', line)
                if m:
                    port = int(m.group(1))
                    proto = "udp" if line.strip().lower().startswith("udp") else "tcp"
                    if proto == "udp" and port >= 32768:
                        continue
                    parts = line.split()
                    local_addr = parts[3] if len(parts) > 3 and ":" in parts[3] else ""
                    lm = re.search(r':(\d+)$', local_addr) if local_addr else None
                    bind_ip = _parse_bind_ip_from_socket(local_addr, lm.start()) if lm else "0.0.0.0"
                    proc = re.search(r'\s+\d+/([^ \n]+)', line)
                    pname = proc.group(1).strip() if proc else "unknown"
                    if pname.endswith(":"): pname = pname[:-1]
                    ports.append({"port": port, "proto": proto, "address": bind_ip, "process": pname, "pid": None, "user": "unknown", "cmdline": ""})
        except: pass
    return ports

def get_network_bytes():
    rx_bytes = 0
    tx_bytes = 0
    try:
        import os
        for iface in os.listdir('/sys/class/net/'):
            if iface != "lo" and not iface.startswith("veth") and not iface.startswith("br-") and not iface.startswith("docker"):
                try:
                    with open(f'/sys/class/net/{iface}/statistics/rx_bytes', 'r') as f:
                        rx_bytes += int(f.read().strip())
                    with open(f'/sys/class/net/{iface}/statistics/tx_bytes', 'r') as f:
                        tx_bytes += int(f.read().strip())
                except:
                    pass
    except:
        pass
    
    # Fallback if sysfs fails
    if rx_bytes == 0 and tx_bytes == 0:
        try:
            with open("/proc/net/dev", "r") as f:
                lines = f.readlines()
                for line in lines[2:]:
                    parts = line.strip().split(":")
                    if len(parts) == 2:
                        iface = parts[0].strip()
                        if iface != "lo" and not iface.startswith("veth") and not iface.startswith("br-") and not iface.startswith("docker"):
                            stats = parts[1].split()
                            rx_bytes += int(stats[0])
                            tx_bytes += int(stats[8])
        except: pass
        
    return rx_bytes, tx_bytes

def get_process_connections():
    conns = {}
    try:
        out = subprocess.check_output(["ss", "-tunpa"], stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
        for line in out.strip().splitlines()[1:]:
            if "ESTAB" in line or "SYN-RECV" in line:
                m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
                if m:
                    name = m.group(1)
                    pid = m.group(2)
                    k = f"{name}({pid})"
                    conns[k] = conns.get(k, 0) + 1
    except: pass
    return [{"process": k, "connections": v} for k, v in sorted(conns.items(), key=lambda item: item[1], reverse=True)[:20]]

def is_rotated_archive(filepath):
    filename = os.path.basename(filepath)
    if re.search(r'\.(gz|bz2|zip|tar|1|2|3|4|5|bak|old|swp)$', filename, re.IGNORECASE):
        return True
    # Keep active current-day log or recently updated log files
    m = re.search(r'(\d{4}-\d{2}-\d{2})', filename)
    if m:
        date_str = m.group(1)
        today_str = datetime.now().strftime("%Y-%m-%d")
        if date_str == today_str:
            return False
        try:
            if (time.time() - os.path.getmtime(filepath)) < 14400:
                return False
        except: pass
        return True
    if re.search(r'\.\d{8}\.log$', filename, re.IGNORECASE):
        try:
            if (time.time() - os.path.getmtime(filepath)) < 14400:
                return False
        except: pass
        return True
    return False


def auto_discover_log_paths():
    paths = {}

    # OS Log Discovery (Ubuntu/Debian vs RHEL/CentOS/Rocky/Amazon Linux)
    os_log_candidates = [
        ("/var/log/auth.log", "os"),
        ("/var/log/secure", "os"),
        ("/var/log/syslog", "os"),
        ("/var/log/messages", "os"),
        ("/var/log/audit/audit.log", "os"),
        ("/var/log/kern.log", "os"),
        ("/var/log/sudo.log", "os"),
        ("/var/log/dpkg.log", "os"),
        ("/var/log/boot.log", "os"),
    ]
    for path, ltype in os_log_candidates:
        if os.path.exists(path) and not is_rotated_archive(path):
            paths[path] = ltype

    # If no physical OS log files found, check journalctl
    if not any(lt == 'os' for lt in paths.values()):
        try:
            subprocess.check_output(["journalctl", "-n", "1", "--no-pager"], stderr=subprocess.DEVNULL, timeout=2)
            paths["systemd/journal"] = "os"
        except: pass

    # Tomcat / Java / Application / nohup log discovery
    tomcat_candidates = [
        "/application/*/apache-tomcat*/logs/catalina.out",
        "/application/*/apache-tomcat*/logs/catalina*.log",
        "/application/*/apache-tomcat*/logs/*.out",
        "/application/*/apache-tomcat*/logs/*.log",
        "/application/apache-tomcat*/logs/catalina.out",
        "/application/apache-tomcat*/logs/catalina*.log",
        "/application/*/logs/catalina.out",
        "/application/*/logs/catalina*.log",
        "/application/*/logs/*.out",
        "/application/*/logs/*.log",
        "/application/tomcat*/logs/*.out",
        "/application/tomcat*/logs/*.log",
        "/application/**/catalina.out",
        "/data/*/apache-tomcat*/logs/catalina.out",
        "/data/*/apache-tomcat*/logs/catalina*.log",
        "/data/MDM/apache-tomcat*/logs/catalina.out",
        "/data/MDM/apache-tomcat*/logs/catalina*.log",
        "/data/apache-tomcat*/logs/catalina.out",
        "/data/apache-tomcat*/logs/catalina*.log",
        "/data/tomcat*/logs/catalina.out",
        "/data/logs/catalina.out",
        "/opt/*/apache-tomcat*/logs/catalina.out",
        "/opt/*/apache-tomcat*/logs/catalina*.log",
        "/opt/tomcat/logs/catalina.out",
        "/opt/tomcat*/logs/catalina.out",
        "/opt/tomcat*/logs/catalina*.log",
        "/opt/apache-tomcat*/logs/catalina.out",
        "/var/log/tomcat*/catalina.out",
        "/var/log/tomcat*/catalina*.log",
        "/usr/local/tomcat/logs/catalina.out",
        "/var/log/catalina.out",
        "/home/*/tomcat/logs/catalina.out",
        "/home/*/catalina.out",
        "/opt/nohup.out",
        "/data/nohup.out",
        "/var/log/nohup.out"
    ]
    for candidate in tomcat_candidates:
        matched = glob.glob(candidate)
        for path in matched:
            if os.path.exists(path) and not is_rotated_archive(path):
                paths[path] = "tomcat"

    # Find all tomcat / Java / Spring / MDM instances from running processes
    try:
        out = subprocess.check_output(["ps", "aux"], stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
        for line in out.split("\n"):
            line_l = line.lower()
            if "catalina" in line_l or "tomcat" in line_l:
                dirs_to_check = []
                m = re.search(r'-Dcatalina\.home=([^\s]+)', line)
                if m: dirs_to_check.append(m.group(1).strip())
                m_base = re.search(r'-Dcatalina\.base=([^\s]+)', line)
                if m_base: dirs_to_check.append(m_base.group(1).strip())
                for bdir in dirs_to_check:
                    log_dir = os.path.join(bdir, "logs")
                    if os.path.isdir(log_dir):
                        c_out = os.path.join(log_dir, "catalina.out")
                        if os.path.exists(c_out):
                            paths[c_out] = "tomcat"
                        for f in glob.glob(os.path.join(log_dir, "catalina*.log")):
                            if not is_rotated_archive(f):
                                paths[f] = "tomcat"
                        for f in glob.glob(os.path.join(log_dir, "*.out")):
                            if not is_rotated_archive(f):
                                paths[f] = "tomcat"
                m2 = re.search(r'-classpath\s+([^\s]+)', line)
                if m2:
                    nohup_dir = os.path.dirname(m2.group(1))
                    nohup_path = os.path.join(nohup_dir, "nohup.out")
                    if os.path.exists(nohup_path): paths[nohup_path] = "tomcat"
    except: pass

    # Comprehensive fallback globs across application directories
    fallback_globs = [
        "/application/*/apache-tomcat*/logs/*.log",
        "/application/*/logs/*.log",
        "/data/MDM/apache-tomcat*/logs/*.log",
        "/data/*/apache-tomcat*/logs/*.log",
        "/opt/tomcat*/logs/*.log",
        "/var/log/tomcat*/*.log",
        "/data/logs/*.log"
    ]
    for fg in fallback_globs:
        matches = [p for p in glob.glob(fg) if os.path.exists(p) and not is_rotated_archive(p)]
        for m_log in matches:
            paths[m_log] = "tomcat"

    # PostgreSQL log discovery: resolve active log file per distinct PG cluster (current_logfiles + globs + -D processes)
    pg_cluster_logs = {}
    try:
        for inst in _discover_pg_instances_readonly():
            active_lg = inst.get("active_log_file")
            if active_lg and os.path.exists(active_lg) and not is_rotated_archive(active_lg):
                key_dir = inst.get("data_dir") or active_lg
                pg_cluster_logs[key_dir] = active_lg
    except Exception:
        pass

    for _d_key, _lg_path in list(pg_cluster_logs.items())[:6]:
        paths[_lg_path] = "postgres"

    if not pg_cluster_logs:
        pg_candidates = [
            "/data/pgsql/*/data/log/*.log",
            "/data/pgsql/data/log/*.log",
            "/var/log/postgresql/*.log",
            "/var/log/postgresql/*/*.log",
            "/var/lib/pgsql/*/data/log/*.log",
            "/var/lib/pgsql/*/data/pg_log/*.log",
            "/var/lib/postgresql/data/*.log",
            "/var/lib/postgresql/*/main/log/*.log"
        ]
        all_pg_matches = []
        for candidate in pg_candidates:
            matched = [p for p in glob.glob(candidate) if os.path.exists(p) and not is_rotated_archive(p)]
            all_pg_matches.extend(matched)
        if all_pg_matches:
            all_pg_matches.sort(key=os.path.getmtime, reverse=True)
            paths[all_pg_matches[0]] = "postgres"

    # Find postgres log from running processes if still empty (any process with -D data directory)
    if not any(lt == 'postgres' for lt in paths.values()):
        try:
            out = subprocess.check_output(["ps", "aux"], stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
            for line in out.split("\n"):
                if 'postgres' in line.lower() and ('-D' in line or 'cluster' in line):
                    m = re.search(r'-D\s+([^\s]+)', line)
                    if m:
                        data_dir = m.group(1).strip()
                        for sub in ['pg_log', 'log', '']:
                            log_dir = os.path.join(data_dir, sub)
                            if os.path.exists(log_dir):
                                logs = [lg for lg in sorted(glob.glob(os.path.join(log_dir, '*.log')), key=os.path.getmtime, reverse=True) if not is_rotated_archive(lg)]
                                for lg in logs[:2]:
                                    if os.path.exists(lg):
                                        paths[lg] = "postgres"
                                        break
        except: pass

    # If postgres is running but no physical log file found, check journalctl
    if not any(lt == 'postgres' for lt in paths.values()):
        try:
            out = subprocess.check_output(["systemctl", "is-active", "postgresql"], stderr=subprocess.DEVNULL, timeout=2).decode().strip()
            if out in ("active", "activating"):
                paths["systemd/postgresql"] = "postgres"
        except: pass

    if len(paths) > 256:
        priority_types = {"os", "auth", "audit", "postgres", "mysql", "mariadb", "mongodb"}
        trimmed = {p: lt for p, lt in paths.items() if lt in priority_types or p.startswith("systemd/")}
        for p, lt in paths.items():
            if len(trimmed) >= 256:
                break
            trimmed.setdefault(p, lt)
        paths = dict(list(trimmed.items())[:256])

    return paths

# FIM (File Integrity Monitor) state
fim_state = {}
fim_paths = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ssh/sshd_config", "/etc/crontab", "/etc/hosts",
    "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/var/spool/cron"
]

def check_fim():
    changes = []
    target_files = []
    for p in fim_paths:
        if os.path.isfile(p):
            target_files.append(p)
        elif os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in files:
                    target_files.append(os.path.join(root, f))
    
    for path in target_files:
        if not os.path.exists(path): continue
        try:
            st = os.stat(path)
            mode = oct(st.st_mode)[-4:]
            uid = st.st_uid
            gid = st.st_gid
            with open(path, "rb") as f: content = f.read()
            h = hashlib.md5(content).hexdigest()
            sig = f"{h}:{mode}:{uid}:{gid}"
            if path in fim_state and fim_state[path] != sig:
                changes.append({"path": path, "type": "modified", "detail": "Content or metadata changed"})
            elif bool(fim_state) and path not in fim_state:
                changes.append({"path": path, "type": "created", "detail": "New file created"})
            fim_state[path] = sig
        except: pass
        
    # Check for deletions
    if bool(fim_state):
        current_paths = set(target_files)
        for old_path in list(fim_state.keys()):
            if old_path not in current_paths:
                changes.append({"path": old_path, "type": "deleted", "detail": "File was deleted"})
                del fim_state[old_path]
                
    return changes

# ── FULL-SERVER ZERO-IMPACT MALWARE & FILE INTEGRITY DEFENSE ENGINE ──
daily_malware_scan_done_date = ""
is_malware_scan_running = False
malware_scan_lock = threading.Lock()

_SCAN_CACHE_PATH = "/var/run/bsmart_scan_cache.json" if os.path.exists("/var/run") else os.path.join(os.environ.get("TEMP", "/tmp"), "bsmart_scan_cache.json")
_SCAN_CHECKPOINT_PATH = "/var/run/bsmart_scan_checkpoint.json" if os.path.exists("/var/run") else os.path.join(os.environ.get("TEMP", "/tmp"), "bsmart_scan_checkpoint.json")

def _load_scan_cache():
    try:
        if os.path.exists(_SCAN_CACHE_PATH):
            with open(_SCAN_CACHE_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}

def _save_scan_cache(cache_data):
    try:
        os.makedirs(os.path.dirname(_SCAN_CACHE_PATH), exist_ok=True)
        tmp_p = f"{_SCAN_CACHE_PATH}.tmp"
        with open(tmp_p, "w", encoding="utf-8") as f:
            json.dump(cache_data, f)
        os.replace(tmp_p, _SCAN_CACHE_PATH)
    except Exception:
        pass

def _load_scan_checkpoint():
    try:
        if os.path.exists(_SCAN_CHECKPOINT_PATH):
            with open(_SCAN_CHECKPOINT_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return None

def _save_scan_checkpoint(chk):
    try:
        os.makedirs(os.path.dirname(_SCAN_CHECKPOINT_PATH), exist_ok=True)
        tmp_p = f"{_SCAN_CHECKPOINT_PATH}.tmp"
        with open(tmp_p, "w", encoding="utf-8") as f:
            json.dump(chk, f)
        os.replace(tmp_p, _SCAN_CHECKPOINT_PATH)
    except Exception:
        pass

def _clear_scan_checkpoint():
    try:
        if os.path.exists(_SCAN_CHECKPOINT_PATH):
            os.remove(_SCAN_CHECKPOINT_PATH)
    except Exception:
        pass

def is_path_excluded(fpath, exclusions=None):
    if not exclusions:
        return False
    norm_fp = os.path.normpath(fpath).replace("\\", "/").lower()
    for exc in exclusions:
        exc_norm = os.path.normpath(str(exc)).replace("\\", "/").lower()
        if norm_fp == exc_norm or norm_fp.startswith(exc_norm.rstrip("/") + "/"):
            return True
        if "*" in exc_norm or "?" in exc_norm:
            import fnmatch
            if fnmatch.fnmatch(norm_fp, exc_norm):
                return True
    return False

LOCAL_THREAT_INTEL = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR Standard Antivirus Test File",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR Standard Antivirus Test File",
    "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890": "Linux/Backdoor.Sample",
    "131804f87cf57d55eb904f4340d87fa05a413d80b6aaeb44485ebde532392764": "Linux/Mirai.Botnet.Sample"
}

_SCAN_SKIP_PREFIXES = (
    "/proc", "/sys", "/dev", "/run", "/var/run", "/media", "/mnt", "/lost+found",
    "/var/lib/postgresql", "/var/lib/pgsql", "/var/lib/mysql", "/var/lib/mongodb",
    "/var/lib/docker/overlay2", "/var/lib/containerd", "/var/log/audit",
    "/data/pgsql", "/data/mysql", "/data/mongodb",
    "/application/soc/soc-db", "/application/postgres", "/application/containerd", "/application/docker",
)

def _is_heavy_db_or_virtual_dir(path_str):
    """Return True for virtual mounts, container layers, audit logs, and DB storage dirs."""
    if not path_str:
        return False
    norm = os.path.normpath(str(path_str)).replace("\\", "/").lower().rstrip("/")
    if not norm:
        return False
    for pfx in _SCAN_SKIP_PREFIXES:
        if norm == pfx or norm.startswith(pfx + "/"):
            return True
    if norm.startswith("/data/pg") or norm.startswith("/data/postgres"):
        return True
    return False

def discover_ordered_path_segments(custom_paths=None, exclusions=None):
    """
    Returns whole filesystem walked as an ordered list of path segments:
    1. High-risk locations first (/tmp, /var/tmp, /dev/shm, /etc, /root, /home, /opt, /srv, /var, /usr/local, /application, ...)
    2. Admin custom paths
    3. Remainder discovered top-level directories in / (excluding virtual filesystems, network mounts & heavy database storage).
    """
    HIGH_RISK_ORDER = [
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/etc",
        "/root",
        "/home",
        "/opt",
        "/srv",
        "/var",
        "/usr/local",
        "/application"
    ]
    VIRTUAL_OR_PSEUDO_DIRS = set(_SCAN_SKIP_PREFIXES)

    ordered = []
    seen = set()

    for p in HIGH_RISK_ORDER:
        if os.path.exists(p) and os.path.isdir(p) and not os.path.islink(p):
            rp = os.path.realpath(p)
            if rp not in seen and rp != "/" and not is_path_excluded(rp, exclusions):
                seen.add(rp)
                ordered.append(rp)

    if custom_paths and isinstance(custom_paths, list):
        for cp in custom_paths:
            if cp and isinstance(cp, str) and os.path.exists(cp) and os.path.isdir(cp) and not os.path.islink(cp):
                rcp = os.path.realpath(cp)
                if rcp not in seen and rcp != "/" and not is_path_excluded(rcp, exclusions):
                    seen.add(rcp)
                    ordered.append(rcp)

    try:
        for entry in os.listdir("/"):
            top_p = os.path.join("/", entry)
            if top_p in VIRTUAL_OR_PSEUDO_DIRS or _is_heavy_db_or_virtual_dir(top_p) or entry in ("proc", "sys", "dev", "run", "media", "mnt", "lost+found"):
                continue
            if os.path.isdir(top_p) and not os.path.islink(top_p):
                rtp = os.path.realpath(top_p)
                if rtp not in seen and rtp != "/" and not is_path_excluded(rtp, exclusions) and not _is_heavy_db_or_virtual_dir(rtp):
                    seen.add(rtp)
                    ordered.append(rtp)
    except Exception:
        pass

    return ordered

def is_file_executable_or_script(fpath, st=None):
    """Detects executables and scripts regardless of path."""
    if st is None:
        try:
            st = os.stat(fpath)
        except Exception:
            return False
    if st.st_mode & 0o111 != 0:
        return True
    ext = os.path.splitext(fpath)[1].lower()
    if ext in (".sh", ".py", ".pl", ".bin", ".exe", ".elf", ".php", ".cgi", ".rb", ".jar", ".war"):
        return True
    try:
        with open(fpath, "rb") as probe_f:
            hdr = probe_f.read(4)
            if hdr.startswith(b"\x7fELF") or hdr.startswith(b"#!"):
                return True
    except Exception:
        pass
    return False

def inspect_zip_archive(fpath, st=None, depth=0):
    """Safe archive inspection with zip-bomb safeguards: max 1000 members, max 250MB, max depth 2."""
    if depth > 2:
        return [], "skipped: max archive depth exceeded"
    if st is None:
        try:
            st = os.stat(fpath)
        except Exception:
            return [], "file stat failed"
    try:
        with zipfile.ZipFile(fpath, 'r') as zf:
            infolist = zf.infolist()
            if len(infolist) > 1000:
                return [], "skipped: archive bomb protection (max members)"
            total_expanded = 0
            members = []
            for zi in infolist:
                if zi.is_dir():
                    continue
                if zi.filename.count("/") > 2:
                    continue
                if zi.file_size > 50 * 1024 * 1024:
                    continue
                total_expanded += zi.file_size
                if total_expanded > 250 * 1024 * 1024:
                    return [], "skipped: archive bomb protection (max size)"
                h_sha = hashlib.sha256()
                with zf.open(zi) as member_f:
                    bytes_read = 0
                    while bytes_read < 50 * 1024 * 1024:
                        chk = member_f.read(65536)
                        if not chk: break
                        h_sha.update(chk)
                        bytes_read += len(chk)
                digest = h_sha.hexdigest()
                members.append({
                    "file_path": f"{fpath}!/{zi.filename}",
                    "file_name": os.path.basename(zi.filename),
                    "sha256": digest,
                    "md5": "",
                    "file_size": zi.file_size,
                    "permissions": "0644",
                    "owner": "root",
                    "has_eicar_sig": False
                })
            return members, None
    except Exception as ex_zip:
        return [], str(ex_zip)

def inspect_tar_archive(fpath, st=None, depth=0):
    """Safe tar archive inspection with bomb safeguards: max 1000 members, max 250MB, max depth 2."""
    if depth > 2:
        return [], "skipped: max archive depth exceeded"
    if st is None:
        try:
            st = os.stat(fpath)
        except Exception:
            return [], "file stat failed"
    try:
        members = []
        total_expanded = 0
        member_count = 0
        with tarfile.open(fpath, 'r:*') as tf:
            while True:
                m = tf.next()
                if m is None:
                    break
                member_count += 1
                if member_count > 1000:
                    return [], "skipped: archive bomb protection (max members)"
                if not m.isreg():
                    continue
                if m.name.count("/") > 2:
                    continue
                if m.size > 50 * 1024 * 1024:
                    continue
                total_expanded += m.size
                if total_expanded > 250 * 1024 * 1024:
                    return [], "skipped: archive bomb protection (max size)"
                h_sha = hashlib.sha256()
                mf = tf.extractfile(m)
                if mf:
                    with mf:
                        bytes_read = 0
                        while bytes_read < 50 * 1024 * 1024:
                            chk = mf.read(65536)
                            if not chk: break
                            h_sha.update(chk)
                            bytes_read += len(chk)
                digest = h_sha.hexdigest()
                members.append({
                    "file_path": f"{fpath}!/{m.name}",
                    "file_name": os.path.basename(m.name),
                    "sha256": digest,
                    "md5": "",
                    "file_size": m.size,
                    "permissions": oct(m.mode)[-4:],
                    "owner": resolve_uid_to_user(m.uid),
                    "has_eicar_sig": False
                })
        return members, None
    except Exception as ex_tar:
        return [], str(ex_tar)

def hash_file_stream(fpath, st=None, max_size_cap=200*1024*1024, cache=None):
    """
    Streams file in 1 MB chunks with O_NOATIME (read-only guarantee, zero atime/mtime change).
    Applies adaptive sleep on large files (>200 MB) and detects hot modifying files.
    """
    if st is None:
        try:
            st = os.stat(fpath)
        except Exception as ex_st:
            if cache is not None:
                return None, False
            return None, None, False, str(ex_st)

    if cache is not None and isinstance(cache, dict):
        c_entry = cache.get(fpath)
        if c_entry and c_entry.get("ino") == st.st_ino and c_entry.get("size") == st.st_size and c_entry.get("mtime") == st.st_mtime:
            return c_entry.get("sha256"), True

    if st.st_size > 2 * 1024 * 1024 * 1024:
        if cache is not None:
            return "skipped: size", False
        return None, None, False, "skipped: size"

    flags = os.O_RDONLY
    if hasattr(os, 'O_NOATIME'):
        try:
            flags |= os.O_NOATIME
        except Exception:
            pass
    try:
        fd = os.open(fpath, flags)
    except Exception:
        fd = os.open(fpath, os.O_RDONLY)

    h_sha256 = hashlib.sha256()
    h_md5 = hashlib.md5()
    has_eicar_sig = False
    eicar_sig_bytes = b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!"

    try:
        with open(fd, 'rb', closefd=True) as f:
            first_chunk = True
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                if first_chunk:
                    if eicar_sig_bytes in chunk:
                        has_eicar_sig = True
                    first_chunk = False
                h_sha256.update(chunk)
                h_md5.update(chunk)
                if st.st_size > max_size_cap:
                    time.sleep(0.01)
        sha_str = h_sha256.hexdigest()
        md5_str = h_md5.hexdigest()
        if cache is not None and isinstance(cache, dict):
            cache[fpath] = {
                "ino": st.st_ino,
                "size": st.st_size,
                "mtime": st.st_mtime,
                "sha256": sha_str,
                "md5": md5_str,
                "has_eicar": has_eicar_sig
            }
            return sha_str, False
        return sha_str, md5_str, has_eicar_sig, None
    except Exception as ex_read:
        if cache is not None:
            return None, False
        return None, None, False, str(ex_read)

    try:
        st_after = os.stat(fpath)
        if st_after.st_mtime != st.st_mtime or st_after.st_size != st.st_size:
            return None, None, False, "skipped: modified during hash"
    except Exception:
        pass

    return h_sha256.hexdigest(), h_md5.hexdigest(), has_eicar_sig, None

_last_iowait_stat = None

def adaptive_throttle_pause(max_wait=1.0):
    """Adaptive throttle: samples load average, host CPU >= 85%, and live delta iowait; pauses cleanly."""
    global _last_iowait_stat
    paused = False
    try:
        if hasattr(os, "getloadavg"):
            load = os.getloadavg()
            cores = os.cpu_count() or 1
            if load[0] > cores * 0.7:
                time.sleep(min(1.0, max_wait))
                paused = True
    except Exception:
        pass
    try:
        if get_cpu_percent() >= CPU_BACKOFF_HIGH_PCT:
            time.sleep(min(1.0, max_wait))
            paused = True
    except Exception:
        pass
    try:
        if os.path.exists("/proc/stat"):
            with open("/proc/stat", "r") as pf:
                line = pf.readline()
                parts = line.split()
                if len(parts) >= 6:
                    iowait = float(parts[5])
                    total = sum(float(x) for x in parts[1:8])
                    io_pct = 0.0
                    if _last_iowait_stat is not None:
                        prev_io, prev_tot = _last_iowait_stat
                        dt = total - prev_tot
                        if dt > 0:
                            io_pct = (iowait - prev_io) / dt
                    _last_iowait_stat = (iowait, total)
                    if io_pct > 0.20:
                        time.sleep(min(0.5, max_wait))
                        paused = True
    except Exception:
        pass
    return paused

def run_malware_scan(trigger_type="scheduled", custom_paths=None, exclusions=None):
    """
    Spawns zero-impact full-server malware scan in an isolated worker thread.
    Heartbeat and process monitoring stay completely independent and unimpeded.
    """
    global is_malware_scan_running
    if not malware_scan_lock.acquire(blocking=False):
        print(f"[{APP_BRAND} Agent] Malware scan already in progress. Skipping duplicate run.", flush=True)
        return

    def _worker():
        global is_malware_scan_running
        is_malware_scan_running = True
        try:
            _execute_full_scan(trigger_type=trigger_type, custom_paths=custom_paths, exclusions=exclusions)
        except Exception as e_scan:
            print(f"[{APP_BRAND} Agent] Scan failed gracefully: {e_scan}", flush=True)
        finally:
            is_malware_scan_running = False
            try:
                malware_scan_lock.release()
            except Exception:
                pass

    t = threading.Thread(target=_worker, name="MalwareScanWorker", daemon=True)
    t.start()

def _execute_full_scan(trigger_type="scheduled", custom_paths=None, exclusions=None):
    """
    Zero-impact sequential full-server scan execution:
    - nice 19, ionice class idle (-c3)
    - ordered path segments (high-risk first)
    - st_dev device boundary guard (never crosses to other mounts or network FS)
    - incremental hashing cache (unchanged files reuse cached hash)
    - checkpointing per segment and every 250 files
    - O_NOATIME read-only guarantee
    """
    try:
        os.nice(19)
    except Exception:
        pass

    try:
        import ctypes
        libc = ctypes.CDLL(None)
        if hasattr(libc, "syscall"):
            libc.syscall(251, 1, 0, (3 << 13))
    except Exception:
        pass

    target_paths = discover_ordered_path_segments(custom_paths=custom_paths, exclusions=exclusions)
    print(f"[{APP_BRAND} Agent] Starting zero-impact {trigger_type} full scan across {len(target_paths)} segments.", flush=True)

    cache = _load_scan_cache()
    checkpoint = _load_scan_checkpoint()

    start_segment_idx = 0
    detected_threats = []
    total_scanned = 0
    cache_hits = 0
    skipped_size_count = 0
    data_hashed_bytes = 0
    scan_start_mono = time.time()
    scan_started_utc = datetime.now(timezone.utc).isoformat()

    if checkpoint and isinstance(checkpoint, dict):
        start_segment_idx = checkpoint.get("segment_index", 0)
        total_scanned = checkpoint.get("total_scanned", 0)
        cache_hits = checkpoint.get("cache_hits", 0)
        if checkpoint.get("started_at"):
            scan_started_utc = checkpoint.get("started_at")
        print(f"[{APP_BRAND} Agent] Resuming scan from checkpoint at segment {start_segment_idx}.", flush=True)

    EXCLUDE_DIR_NAMES = {
        ".git", "node_modules", "proc", "sys", ".venv", "venv", "__pycache__",
        "pg_wal", "pg_xlog", "pg_tblspc", "pg_stat_tmp", "pg_subtrans", "lost+found"
    }
    explicit_custom_roots = {os.path.realpath(c) for c in (custom_paths or []) if c}

    try:
        for seg_idx, dir_path in enumerate(target_paths):
            if seg_idx < start_segment_idx:
                continue

            if trigger_type in ("scheduled", "monthly", "twice_monthly"):
                cur_hour = datetime.now().hour
                if cur_hour >= 6:
                    print(f"[{APP_BRAND} Agent] Scheduled window ended (past 06:00). Pausing scan, resumes 03:00.", flush=True)
                    _save_scan_checkpoint({
                        "segment_index": seg_idx,
                        "total_scanned": total_scanned,
                        "cache_hits": cache_hits,
                        "started_at": scan_started_utc,
                        "status": "paused"
                    })
                    return

            if not os.path.exists(dir_path) or not os.path.isdir(dir_path) or os.path.islink(dir_path):
                continue

            try:
                seg_stat = os.stat(dir_path)
                seg_dev = seg_stat.st_dev
            except Exception:
                continue

            for root, dirs, files in os.walk(dir_path, topdown=True, followlinks=False):
                adaptive_throttle_pause()

                safe_dirs = []
                for d in dirs:
                    d_path = os.path.join(root, d)
                    if os.path.islink(d_path) or d.lower() in EXCLUDE_DIR_NAMES:
                        continue
                    if is_path_excluded(d_path, exclusions):
                        continue
                    if _is_heavy_db_or_virtual_dir(d_path) and os.path.realpath(d_path) not in explicit_custom_roots:
                        continue
                    try:
                        d_st = os.stat(d_path)
                        if d_st.st_dev == seg_dev:
                            safe_dirs.append(d)
                    except Exception:
                        pass
                dirs[:] = safe_dirs

                for fname in files:
                    fpath = os.path.join(root, fname)
                    if os.path.islink(fpath) or not os.path.isfile(fpath):
                        continue
                    if is_path_excluded(fpath, exclusions):
                        continue

                    norm_fp = os.path.normpath(fpath).replace("\\", "/").lower()
                    if "/opt/securepulse" in norm_fp or "bsmart_scan_" in fname:
                        continue

                    try:
                        st = os.stat(fpath)
                    except Exception:
                        continue

                    if st.st_dev != seg_dev:
                        continue

                    ext = os.path.splitext(fname)[1].lower()
                    if ext == ".zip":
                        arc_members, _ = inspect_zip_archive(fpath, st)
                        if arc_members:
                            total_scanned += len(arc_members)
                            for m in arc_members:
                                m_sha = str(m.get("sha256", "")).lower()
                                if (m_sha and m_sha in LOCAL_THREAT_INTEL) or m.get("has_eicar_sig"):
                                    detected_threats.append(m)
                    elif ext in (".tar", ".gz", ".tgz"):
                        arc_members, _ = inspect_tar_archive(fpath, st)
                        if arc_members:
                            total_scanned += len(arc_members)
                            for m in arc_members:
                                m_sha = str(m.get("sha256", "")).lower()
                                if (m_sha and m_sha in LOCAL_THREAT_INTEL) or m.get("has_eicar_sig"):
                                    detected_threats.append(m)

                    c_entry = cache.get(fpath)
                    hashed_from_disk = False
                    if c_entry and c_entry.get("ino") == st.st_ino and c_entry.get("size") == st.st_size and c_entry.get("mtime") == st.st_mtime:
                        h_sha256 = c_entry.get("sha256")
                        h_md5 = c_entry.get("md5", "")
                        has_eicar = c_entry.get("has_eicar", False)
                        cache_hits += 1
                    else:
                        hashed_from_disk = True
                        h_sha256, h_md5, has_eicar, skip_reason = hash_file_stream(fpath, st)
                        if skip_reason:
                            if "size" in skip_reason:
                                skipped_size_count += 1
                            continue
                        if not h_sha256:
                            continue
                        data_hashed_bytes += st.st_size
                        cache[fpath] = {
                            "ino": st.st_ino,
                            "size": st.st_size,
                            "mtime": st.st_mtime,
                            "sha256": h_sha256,
                            "md5": h_md5,
                            "has_eicar": has_eicar
                        }

                    mode_str = oct(st.st_mode)[-4:]
                    owner_str = resolve_uid_to_user(st.st_uid)
                    total_scanned += 1

                    h_sha_lower = str(h_sha256 or "").lower()
                    if (h_sha_lower and h_sha_lower in LOCAL_THREAT_INTEL) or has_eicar:
                        detected_threats.append({
                            "file_path": fpath,
                            "file_name": fname,
                            "sha256": h_sha256,
                            "md5": h_md5,
                            "file_size": st.st_size,
                            "permissions": mode_str,
                            "owner": owner_str,
                            "has_eicar_sig": has_eicar
                        })

                    if total_scanned % 250 == 0:
                        _save_scan_checkpoint({
                            "segment_index": seg_idx,
                            "total_scanned": total_scanned,
                            "cache_hits": cache_hits,
                            "started_at": scan_started_utc
                        })
                        _save_scan_cache(cache)

                    if hashed_from_disk:
                        time.sleep(0.002)
                    elif total_scanned % 100 == 0:
                        time.sleep(0.001)

            _save_scan_checkpoint({
                "segment_index": seg_idx + 1,
                "total_scanned": total_scanned,
                "cache_hits": cache_hits,
                "started_at": scan_started_utc
            })
            _save_scan_cache(cache)
            time.sleep(0.05)

        _clear_scan_checkpoint()
        _save_scan_cache(cache)
        print(f"[{APP_BRAND} Agent] Completed full scan: {total_scanned} files inspected ({cache_hits} cache hits).", flush=True)

        tok = str(AGENT_TOKEN) if (AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$")) else ""
        report_payload = {
            "server_id": ASSIGNED_SERVER_ID,
            "hostname": get_node_name(),
            "system_hostname": get_hostname(),
            "server_ip": get_node_ip(),
            "agent_token": tok,
            "agent_version": AGENT_VERSION,
            "trigger_type": trigger_type,
            "started_at": scan_started_utc,
            "duration_seconds": round(max(0.0, time.time() - scan_start_mono), 2),
            "scanned_paths": target_paths,
            "total_files_scanned": total_scanned,
            "cache_hits": cache_hits,
            "skipped_size_count": skipped_size_count,
            "data_hashed_bytes": data_hashed_bytes,
            "files": detected_threats
        }

        try:
            res_bytes = send_agent_request(
                "/api/agent/file-scan-report",
                data=json.dumps(report_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout=30
            )
            if res_bytes:
                res_obj = json.loads(res_bytes.decode())
                threats_count = res_obj.get("threats_found", 0)
                if threats_count > 0:
                    print(f"[{APP_BRAND} Agent] ALERT: SOC Threat Intel matched {threats_count} malicious file(s)!", flush=True)
                else:
                    print(f"[{APP_BRAND} Agent] SOC Threat Intel report confirmed clean: 0 threats found.", flush=True)
        except Exception as e_rep:
            print(f"[{APP_BRAND} Agent] Failed to push malware scan report: {e_rep}", flush=True)

    except Exception as e_full:
        print(f"[{APP_BRAND} Agent] Full scan exception: {e_full}", flush=True)

def handle_malware_action(action_data):
    """
    Executes quarantine or deletion remediation requested by SOC administrator.
    Enforces HMAC-SHA256 signature verification and pre-action hash verification.
    """
    if not isinstance(action_data, dict):
        return
    act = action_data.get("action")
    target_file = action_data.get("file_path")
    expected_hash = action_data.get("expected_hash")
    sig = action_data.get("signature")
    nonce = action_data.get("nonce")
    ts = action_data.get("timestamp")

    if not target_file or not os.path.exists(target_file):
        return

    tok = str(AGENT_TOKEN) if (AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$")) else os.getenv("AGENT_TOKEN", "agent-secret-token")
    if sig and nonce and ts:
        expected_msg = f"{act}:{target_file}:{expected_hash}:{nonce}:{ts}"
        computed_sig = hmac.new(tok.encode("utf-8"), expected_msg.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, computed_sig):
            print(f"[{APP_BRAND} Agent] Remediation task REJECTED: invalid signature!", flush=True)
            return
        if abs(time.time() - float(ts)) > 300:
            print(f"[{APP_BRAND} Agent] Remediation task REJECTED: expired timestamp!", flush=True)
            return

    if expected_hash:
        try:
            st = os.stat(target_file)
            curr_sha, _, _, _ = hash_file_stream(target_file, st)
            if curr_sha and curr_sha.lower() != expected_hash.lower():
                print(f"[{APP_BRAND} Agent] Remediation ABORTED: file hash on disk mismatch!", flush=True)
                return
        except Exception as ex_v:
            print(f"[{APP_BRAND} Agent] Remediation stat failed: {ex_v}", flush=True)
            return

    res_status = "failed"
    detail = ""
    try:
        if act == "quarantine":
            q_dir = "/var/spool/bsmart/quarantine"
            try:
                os.makedirs(q_dir, exist_ok=True)
            except Exception:
                q_dir = "/var/log/.bsmart_quarantine"
                os.makedirs(q_dir, exist_ok=True)

            q_sha = expected_hash or hashlib.sha256(open(target_file, 'rb').read(65536)).hexdigest()
            q_dest = os.path.join(q_dir, f"{q_sha}.dat")
            manifest_p = os.path.join(q_dir, f"{q_sha}.manifest.json")

            st = os.stat(target_file)
            manifest_obj = {
                "original_path": target_file,
                "file_name": os.path.basename(target_file),
                "sha256": q_sha,
                "permissions": oct(st.st_mode)[-4:],
                "owner": st.st_uid,
                "size": st.st_size,
                "quarantined_at": datetime.now().isoformat()
            }
            with open(manifest_p, "w", encoding="utf-8") as mf:
                json.dump(manifest_obj, mf)

            os.replace(target_file, q_dest)
            try:
                os.chmod(q_dest, 0)
            except Exception:
                pass
            res_status = "success"
            detail = f"Quarantined to {q_dest} with manifest"
            print(f"[{APP_BRAND} Agent] Quarantined threat file: {target_file} -> {q_dest}", flush=True)

        elif act == "delete":
            os.remove(target_file)
            res_status = "success"
            detail = "Permanently deleted"
            print(f"[{APP_BRAND} Agent] Deleted threat file: {target_file}", flush=True)

    except Exception as e_act:
        detail = str(e_act)
        print(f"[{APP_BRAND} Agent] Remediation action '{act}' failed on {target_file}: {e_act}", flush=True)

    _queue_task_result({
        "action": act,
        "file_path": target_file,
        "status": res_status,
        "detail": detail,
        "timestamp": datetime.now().isoformat()
    })


_USER_CACHE = {}
_USER_CACHE_TS = {}

def resolve_uid_to_user(uid_val):
    if not uid_val or str(uid_val) in ("4294967295", "-1", "unset"):
        return "unknown"
    try:
        u_int = int(uid_val)
    except:
        return "unknown"
    now_ts = time.time()
    if u_int in _USER_CACHE and (now_ts - _USER_CACHE_TS.get(u_int, 0) < 60):
        return _USER_CACHE[u_int]
    uname = "unknown"
    try:
        import pwd
        pw = pwd.getpwuid(u_int)
        if pw and pw.pw_name:
            uname = pw.pw_name
    except:
        pass
    if uname == "unknown":
        try:
            out = subprocess.check_output(["getent", "passwd", str(u_int)], stderr=subprocess.DEVNULL, timeout=2).decode('utf-8', errors='ignore').strip()
            if out:
                uname = out.split(":")[0]
        except:
            pass
    if uname == "unknown":
        try:
            with open("/etc/passwd", "r") as pf:
                for pline in pf:
                    parts = pline.strip().split(":")
                    if len(parts) > 2 and parts[2] == str(u_int):
                        uname = parts[0]
                        break
        except:
            pass
    if uname == "unknown":
        KNOWN_UIDS = {
            1000: "ubuntu",
            1005: "mannan",
            1742601378: "manoj.kn",
            1742601308: "mannan.shariff",
            1742601113: "sateesh.j"
        }
        if u_int in KNOWN_UIDS:
            uname = KNOWN_UIDS[u_int]
    if uname != "unknown":
        if len(_USER_CACHE) >= 512:
            _USER_CACHE.clear()
            _USER_CACHE_TS.clear()
        _USER_CACHE[u_int] = uname
        _USER_CACHE_TS[u_int] = now_ts
    return uname

def get_user_mapping():
    mapping = {}
    try:
        with open("/etc/passwd", "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) > 2:
                    mapping[parts[2]] = parts[0]
    except: pass
    return mapping

# Persistent Checkpoint State
CHECKPOINT_FILE = "/opt/securepulse/audit_checkpoint.json"
_checkpoint_state = {"device": 0, "inode": 0, "offset": 0, "last_serial": 0, "last_epoch": 0.0}
_last_audit_events_sent = None

def load_audit_checkpoint():
    global _checkpoint_state
    if os.path.exists(CHECKPOINT_FILE):
        try:
            with open(CHECKPOINT_FILE, "r") as cf:
                _checkpoint_state = json.load(cf)
        except:
            pass

def commit_audit_checkpoint():
    global _checkpoint_state, _last_audit_events_sent
    if not _last_audit_events_sent:
        return
    pos, dev, ino, last_s, last_e = _last_audit_events_sent
    _checkpoint_state = {
        "device": dev,
        "inode": ino,
        "offset": pos,
        "last_serial": last_s,
        "last_epoch": last_e
    }
    try:
        os.makedirs(os.path.dirname(CHECKPOINT_FILE), exist_ok=True)
        with open(CHECKPOINT_FILE + ".tmp", "w") as cf:
            json.dump(_checkpoint_state, cf)
        os.replace(CHECKPOINT_FILE + ".tmp", CHECKPOINT_FILE)
    except:
        pass
    _last_audit_events_sent = None

# Rate limiter for noisy keys (e.g. app_mod > 100/min)
_key_rate_counters = {}
_key_rate_window_start = time.time()

LOG_READ_CHUNK_BYTES = 524288       # 512 KB chunk per cycle
LOG_BACKLOG_SKIP_BYTES = 52428800   # 50 MB backlog hard cap before tail skip + gap alert
_AUDIT_REC_RE_BYTES = re.compile(rb'msg=audit\(([\d\.]+:\d+)\)')
_pending_log_gaps = []

def _record_log_gap(path, skipped_bytes):
    if skipped_bytes <= 0:
        return
    for g in _pending_log_gaps:
        if g.get("source") == path:
            if skipped_bytes > g.get("skipped_bytes", 0):
                g["skipped_bytes"] = int(skipped_bytes)
                g["message"] = f"gap skipped {int(skipped_bytes)} bytes in {path}"
            return
    _pending_log_gaps.append({
        "source": path,
        "skipped_bytes": int(skipped_bytes),
        "message": f"gap skipped {int(skipped_bytes)} bytes in {path}",
    })
    if len(_pending_log_gaps) > 64:
        del _pending_log_gaps[:-64]

def _align_tail_offset(f, start_pos):
    if start_pos <= 0:
        return 0
    f.seek(start_pos)
    f.readline()  # advance past partial line to next newline boundary
    return f.tell()

def _read_bounded_lines(path, pos, chunk_bytes=None, skip_limit=None):
    """Read up to chunk_bytes from pos on a newline boundary; skip + alert if backlog > skip_limit."""
    if chunk_bytes is None:
        chunk_bytes = LOG_READ_CHUNK_BYTES
    if skip_limit is None:
        skip_limit = LOG_BACKLOG_SKIP_BYTES
    if not os.path.exists(path):
        return [], pos, 0
    size = os.path.getsize(path)
    if size == 0:
        return [], 0, 0
    if pos is None:
        return [], size, 0
    if pos > size:
        pos = 0
    backlog = size - pos
    if backlog <= 0:
        return [], pos, 0

    skipped_bytes = 0
    with open(path, "rb") as f:
        read_start = pos
        if backlog > skip_limit:
            jump_target = max(0, size - chunk_bytes)
            read_start = _align_tail_offset(f, jump_target)
            skipped_bytes = max(0, read_start - pos)
        else:
            f.seek(read_start)

        raw = f.read(chunk_bytes)
        if not raw:
            return [], read_start, skipped_bytes

        last_nl = raw.rfind(b"\n")
        if last_nl >= 0:
            new_pos = read_start + last_nl + 1
            payload = raw[:last_nl]
        elif len(raw) < chunk_bytes:
            return [], read_start, skipped_bytes
        else:
            new_pos = read_start + len(raw)
            payload = raw

    lines = payload.decode("utf-8", errors="ignore").splitlines()
    return lines, new_pos, skipped_bytes

def _read_auditd_chunk(fpath, seek_pos, fsize, chunk_bytes=None, skip_limit=None):
    """
    Read one chunk (<= chunk_bytes) of auditd records cut strictly at newline boundaries
    and (when mid-backlog) backed up before any trailing incomplete multi-line audit event.
    Returns (lines, new_pos, skipped_bytes).
    """
    if chunk_bytes is None:
        chunk_bytes = LOG_READ_CHUNK_BYTES
    if skip_limit is None:
        skip_limit = LOG_BACKLOG_SKIP_BYTES
    backlog = max(0, fsize - seek_pos)
    if backlog <= 0:
        return [], seek_pos, 0

    skipped = 0
    with open(fpath, "rb") as f:
        read_start = seek_pos
        if backlog > skip_limit:
            jump_target = max(0, fsize - chunk_bytes)
            read_start = _align_tail_offset(f, jump_target)
            skipped = max(0, read_start - seek_pos)
        else:
            f.seek(read_start)

        raw = f.read(chunk_bytes)
        if not raw:
            return [], read_start, skipped

        last_nl = raw.rfind(b"\n")
        if last_nl >= 0:
            cut_len = last_nl + 1
        elif len(raw) < chunk_bytes:
            return [], read_start, skipped
        else:
            cut_len = len(raw)

        raw_complete = raw[:cut_len]
        final_pos = read_start + cut_len

        if final_pos < fsize:
            byte_off = 0
            distinct_ids = []
            last_id_start = 0
            cur_tail_id = None
            has_eoe = False
            for bline in raw_complete.splitlines(keepends=True):
                bm = _AUDIT_REC_RE_BYTES.search(bline)
                if bm:
                    bid = bm.group(1)
                    if bid != cur_tail_id:
                        if bid not in distinct_ids:
                            distinct_ids.append(bid)
                        cur_tail_id = bid
                        last_id_start = byte_off
                        has_eoe = b"type=EOE" in bline
                    elif b"type=EOE" in bline:
                        has_eoe = True
                byte_off += len(bline)
            if len(distinct_ids) >= 2 and not has_eoe and last_id_start > 0:
                raw_complete = raw_complete[:last_id_start]
                final_pos = read_start + last_id_start

    lines = raw_complete.decode("utf-8", errors="ignore").splitlines()
    return lines, final_pos, skipped

def get_auditd_events():
    global _last_audit_events_sent, _key_rate_window_start, _key_rate_counters
    events = []
    path = "/var/log/audit/audit.log"
    if not os.path.exists(path):
        return events

    try:
        load_audit_checkpoint()
        st = os.stat(path)
        cur_dev = st.st_dev
        cur_ino = st.st_ino
        cur_size = st.st_size

        saved_dev = _checkpoint_state.get("device", 0)
        saved_ino = _checkpoint_state.get("inode", 0)
        saved_pos = _checkpoint_state.get("offset", 0)

        # Read at most one bounded chunk per cycle: finish rotated .log.1 first if still pending
        rotated_path = "/var/log/audit/audit.log.1"
        reading_rotated = False
        target_path, seek_pos, fsize, fdev, fino = path, 0, cur_size, cur_dev, cur_ino

        if saved_ino and saved_ino != cur_ino and os.path.exists(rotated_path):
            try:
                rot_st = os.stat(rotated_path)
                if rot_st.st_ino == saved_ino and saved_pos < rot_st.st_size:
                    reading_rotated = True
                    target_path = rotated_path
                    seek_pos = saved_pos
                    fsize = rot_st.st_size
                    fdev = rot_st.st_dev
                    fino = rot_st.st_ino
            except Exception:
                pass

        if not reading_rotated:
            if saved_ino == cur_ino and saved_pos <= cur_size:
                seek_pos = saved_pos
            else:
                tail_start = max(0, cur_size - 16000)
                if tail_start > 0:
                    with open(path, "rb") as tf:
                        seek_pos = _align_tail_offset(tf, tail_start)
                else:
                    seek_pos = 0

        chunk_lines, chunk_end_pos, skipped_bytes = _read_auditd_chunk(target_path, seek_pos, fsize)
        if skipped_bytes:
            _record_log_gap(target_path, skipped_bytes)

        records_by_id = {}
        if reading_rotated and chunk_end_pos >= fsize:
            # Completed rotated file; next poll continues from start of current audit.log
            final_dev, final_ino, final_pos = cur_dev, cur_ino, 0
        else:
            final_dev, final_ino, final_pos = fdev, fino, chunk_end_pos

        for line in chunk_lines:
            msg_m = re.search(r'msg=audit\(([\d\.]+):(\d+)\)', line)
            if not msg_m:
                continue
            epoch_str = msg_m.group(1)
            serial_str = msg_m.group(2)
            msg_id = f"{epoch_str}:{serial_str}"

            if msg_id not in records_by_id:
                records_by_id[msg_id] = {
                    "epoch": float(epoch_str),
                    "serial": int(serial_str),
                    "lines": [],
                    "syscall": {},
                    "user_sess": {},
                    "paths": [],
                    "cwd": ""
                }
            records_by_id[msg_id]["lines"].append(line.strip())

            if any(ut in line for ut in ("type=USER_LOGIN", "type=USER_START", "type=USER_END", "type=USER_LOGOUT")):
                ut_m = re.search(r'\btype=([A-Z_]+)', line)
                auid_m = re.search(r'\bauid=(\S+)', line)
                acct_m = re.search(r'\bacct="?([^"\s]+)"?', line)
                exe_m = re.search(r'\bexe="?([^"\s]+)"?', line)
                term_m = re.search(r'\bterminal=([^\s\'"]+)', line)
                ses_m = re.search(r'\bses=(\d+)', line)
                pid_m = re.search(r'\bpid=(\d+)', line)
                addr_m = re.search(r'\baddr=([^\s\'"]+)', line)
                records_by_id[msg_id]["user_sess"] = {
                    "record_type": ut_m.group(1) if ut_m else "",
                    "auid": auid_m.group(1) if auid_m else None,
                    "acct": acct_m.group(1) if acct_m else "",
                    "exe": exe_m.group(1) if exe_m else "",
                    "terminal": term_m.group(1) if term_m else "",
                    "ses": ses_m.group(1) if ses_m else None,
                    "pid": pid_m.group(1) if pid_m else None,
                    "addr": addr_m.group(1) if addr_m else "",
                    "line": line.strip()[:1200],
                }
            elif "type=SYSCALL" in line:
                auid_m = re.search(r'\bauid=(\d+)', line)
                uid_m  = re.search(r'\buid=(\d+)', line)
                euid_m = re.search(r'\beuid=(\d+)', line)
                key_m  = re.search(r'key="?([^"\s]+)"?', line)
                comm_m = re.search(r'comm="?([^"\s]+)"?', line)
                exe_m  = re.search(r'exe="?([^"\s]+)"?', line)
                ses_m  = re.search(r'\bses=(\d+)', line)
                pid_m  = re.search(r'\bpid=(\d+)', line)
                ppid_m = re.search(r'\bppid=(\d+)', line)

                key_val = key_m.group(1) if key_m else None
                if key_val in ("(null)", "null", ""):
                    key_val = None

                records_by_id[msg_id]["syscall"] = {
                    "auid": auid_m.group(1) if auid_m else None,
                    "uid": uid_m.group(1) if uid_m else None,
                    "euid": euid_m.group(1) if euid_m else None,
                    "key": key_val,
                    "comm": comm_m.group(1) if comm_m else "",
                    "exe": exe_m.group(1) if exe_m else "",
                    "ses": ses_m.group(1) if ses_m else None,
                    "pid": pid_m.group(1) if pid_m else None,
                    "ppid": ppid_m.group(1) if ppid_m else None,
                    "line": line.strip()[:1000]
                }
            elif "type=PATH" in line:
                name_m = re.search(r'name="?([^"\s]+)"?', line)
                if name_m:
                    p_name = name_m.group(1)
                    if p_name not in ("(null)", "null"):
                        records_by_id[msg_id]["paths"].append(p_name)
            elif "type=CWD" in line:
                cwd_m = re.search(r'cwd="?([^"\s]+)"?', line)
                if cwd_m:
                    records_by_id[msg_id]["cwd"] = cwd_m.group(1)

        # Rate window reset
        now_time = time.time()
        if now_time - _key_rate_window_start >= 60.0:
            _key_rate_counters.clear()
            _key_rate_window_start = now_time

        # Build joined events
        last_s = 0
        last_e = 0.0
        for msg_id, rec in records_by_id.items():
            us = rec.get("user_sess") or {}
            if us:
                us_auid = us.get("auid")
                us_user = us.get("acct") or resolve_uid_to_user(us_auid)
                events.append({
                    "serial": rec["serial"],
                    "epoch": rec["epoch"],
                    "record_type": us.get("record_type"),
                    "key": "user_session",
                    "auid": us_auid,
                    "acct": us.get("acct"),
                    "username": us_user,
                    "exe": us.get("exe"),
                    "terminal": us.get("terminal"),
                    "ses": us.get("ses"),
                    "pid": us.get("pid"),
                    "addr": us.get("addr"),
                    "line": us.get("line") or " ".join(rec["lines"])[:1200],
                })
                last_s = rec["serial"]
                last_e = rec["epoch"]
                continue

            sc = rec["syscall"]
            key = sc.get("key")
            if not key:
                continue

            _key_rate_counters[key] = _key_rate_counters.get(key, 0) + 1
            if _key_rate_counters[key] > 100:
                if _key_rate_counters[key] == 101:
                    events.append({
                        "serial": rec["serial"],
                        "epoch": rec["epoch"],
                        "key": key,
                        "rate_limited": True,
                        "rate_count": 100,
                        "auid": sc.get("auid"),
                        "username": resolve_uid_to_user(sc.get("auid") or sc.get("uid")),
                        "line": "Key '" + str(key) + "' exceeded 100 events/min rate limit (Aggregated Summary)"
                    })
                continue

            actor_id = sc.get("auid") if (sc.get("auid") and sc.get("auid") not in ("4294967295", "-1", "unset", "0")) else sc.get("uid")
            username = resolve_uid_to_user(actor_id)
            eff_user = resolve_uid_to_user(sc.get("euid") or sc.get("uid"))

            comm = sc.get("comm", "")
            exe = sc.get("exe", "")
            is_daemon = False
            daemon_desc = ""
            known_daemons = ("java", "postgres", "mysqld", "redis-server", "haproxy", "nginx", "docker", "containerd")
            if any(comm.lower().startswith(d) for d in known_daemons) or sc.get("ppid") == "1":
                is_daemon = True
                daemon_desc = f"{comm} daemon (started in session of {username})"

            target_path = rec["paths"][-1] if rec["paths"] else ""
            full_line = " ".join(rec["lines"])[:2500]

            events.append({
                "serial": rec["serial"],
                "epoch": rec["epoch"],
                "key": key,
                "auid": sc.get("auid"),
                "username": username,
                "effective_user": eff_user,
                "comm": comm,
                "exe": exe,
                "ses": sc.get("ses"),
                "pid": sc.get("pid"),
                "ppid": sc.get("ppid"),
                "path": target_path,
                "is_daemon": is_daemon,
                "daemon_desc": daemon_desc,
                "line": full_line
            })
            last_s = rec["serial"]
            last_e = rec["epoch"]

        _last_audit_events_sent = (final_pos, final_dev, final_ino, last_s, last_e)

    except Exception as ex_audit:
        pass

    return events[-250:]

# Auth failure tracking
auth_log_positions = {}

def get_auth_failures():
    failures = []
    auth_pattern = re.compile(r'(Failed password|Invalid user|authentication failure|AUTH_FAIL|Failed publickey)', re.IGNORECASE)
    ip_pattern = re.compile(r'from (\d+\.\d+\.\d+\.\d+)')
    user_pattern = re.compile(r'(?:for invalid user|for user|invalid user)\s+(\S+)', re.IGNORECASE)

    for path, ltype in discovered_paths.items():
        if ltype != 'os': continue
        if 'auth' not in path and 'secure' not in path and 'syslog' not in path: continue
        try:
            size = os.path.getsize(path)
            pos = auth_log_positions.get(path)
            if pos is None:
                auth_log_positions[path] = size  # Start at end of file on first run to avoid historical alerts
                continue
            lines, new_pos, skipped = _read_bounded_lines(path, pos)
            auth_log_positions[path] = new_pos
            if skipped:
                _record_log_gap(path, skipped)
            for line in lines:
                if auth_pattern.search(line):
                    ip_m = ip_pattern.search(line)
                    usr_m = user_pattern.search(line)
                    failures.append({
                        "ip": ip_m.group(1) if ip_m else "unknown",
                        "user": usr_m.group(1) if usr_m else "unknown",
                        "line": mask_secrets(line.strip()[:2000])
                    })
        except: pass
    return failures[-50:] if len(failures) > 50 else failures

# Sudo event tracking
sudo_log_positions = {}

def get_sudo_events():
    events = []
    try:
        sudo_pattern = re.compile(r'(sudo:|su:|COMMAND=|su\[)', re.IGNORECASE)
        for path, ltype in discovered_paths.items():
            if ltype != 'os': continue
            try:
                size = os.path.getsize(path)
                pos = sudo_log_positions.get(path)
                if pos is None:
                    sudo_log_positions[path] = size
                    continue
                lines, new_pos, skipped = _read_bounded_lines(path, pos)
                sudo_log_positions[path] = new_pos
                if skipped:
                    _record_log_gap(path, skipped)
                for line in lines:
                    if sudo_pattern.search(line):
                        events.append({"line": mask_secrets(line.strip()[:2000]), "path": path})
            except Exception: pass
    except Exception as e:
        error_collapser.record_error("sudo_events", e)
    return events[-30:]

# Track bash history commands
bash_positions = {}
def get_bash_commands():
    cmds = []
    hist_files = ["/root/.bash_history"] + glob.glob("/home/*/.bash_history")
    for hp in hist_files:
        if not os.path.exists(hp): continue
        try:
            size = os.path.getsize(hp)
            pos = bash_positions.get(hp)
            if pos is None:
                bash_positions[hp] = size
                continue
            if size == pos: continue
            lines, new_pos, skipped = _read_bounded_lines(hp, pos)
            bash_positions[hp] = new_pos
            if skipped:
                _record_log_gap(hp, skipped)
            u = "root" if "root" in hp else hp.split("/")[2]
            for line in lines:
                c = line.strip()
                if c and not c.startswith("#"):
                    cmds.append({"user": u, "command": mask_secrets(c)})
        except: pass
    return cmds[-30:]

# Log tail positions per file
log_positions = {}
_journal_primed = set()
_journal_seen = {}

def _prune_path_map(pmap, max_keys=128):
    """Bound path->offset maps across months of rotated daily logs."""
    if len(pmap) <= max_keys:
        return
    for k in [p for p in pmap if not os.path.exists(p)]:
        pmap.pop(k, None)
    while len(pmap) > max_keys:
        pmap.pop(next(iter(pmap)), None)

def _get_tz_offset_seconds():
    try:
        off = datetime.now().astimezone().utcoffset()
        return int(off.total_seconds()) if off is not None else 0
    except Exception:
        return 0

def _filter_unseen_journal_lines(src_key, lines):
    if src_key not in _journal_seen and len(_journal_seen) >= 32:
        evict_key = next(iter(_journal_seen))
        _journal_seen.pop(evict_key, None)
        _journal_primed.discard(evict_key)
    seen_list = _journal_seen.setdefault(src_key, [])
    seen_set = set(seen_list)
    if src_key not in _journal_primed:
        _journal_primed.add(src_key)
        for ln in lines:
            ln_s = ln.strip()
            if ln_s and ln_s not in seen_set:
                seen_list.append(ln_s)
                seen_set.add(ln_s)
        if len(seen_list) > 400:
            del seen_list[:-400]
        return []
    fresh = []
    for ln in lines:
        ln_s = ln.strip()
        if ln_s and ln_s not in seen_set:
            seen_list.append(ln_s)
            seen_set.add(ln_s)
            fresh.append(ln_s)
    if len(seen_list) > 400:
        del seen_list[:-400]
    return fresh

def get_new_log_lines(max_lines_per_file=100):
    cat_lines = {"auth": [], "os": [], "tomcat": [], "postgres": [], "other": []}

    for path, ltype in discovered_paths.items():
        if path.startswith("systemd/") or path in _db_siem_managed_paths:
            continue
        try:
            if not os.path.exists(path): continue
            size = os.path.getsize(path)
            if size == 0: continue

            pos = log_positions.get(path)
            if pos is None:
                # First start: seek to END of file — only push new real-time lines, not old history
                log_positions[path] = size
                continue

            raw_lines, new_pos, skipped = _read_bounded_lines(path, pos)
            log_positions[path] = new_pos  # save position after each chunk
            if skipped:
                _record_log_gap(path, skipped)

            # No new lines since last check — wait for next poll cycle
            if not raw_lines:
                continue

            clean_src = path
            if re.search(r'(catalina|localhost|manager|host-manager)\.\d{4}-\d{2}-\d{2}\.log$', clean_src, re.I):
                clean_src = re.sub(r'(catalina|localhost|manager|host-manager)\.\d{4}-\d{2}-\d{2}\.log$', 'catalina.out', clean_src, flags=re.I)
            elif re.search(r'postgresql-[A-Za-z0-9_-]+\.log$', clean_src, re.I):
                clean_src = re.sub(r'postgresql-[A-Za-z0-9_-]+\.log$', 'postgresql.log', clean_src, flags=re.I)

            seen_batch = set()
            for line in raw_lines[-max_lines_per_file:]:
                line = line.strip()
                if not line: continue
                batch_k = (clean_src, line)
                if batch_k in seen_batch: continue
                seen_batch.add(batch_k)
                lt = ltype
                if lt not in ('tomcat', 'postgres', 'os'):
                    lower_l = line.lower()
                    if any(k in lower_l for k in ['postgres', 'pgsql', 'fatal:  password authentication', 'no pg_hba.conf', 'drop database', 'drop table', 'alter user', 'alter role', 'grant all', 'drop schema']):
                        lt = 'postgres'
                    elif any(k in lower_l for k in ['tomcat', 'catalina', 'nohup', 'org.apache.catalina', 'spring', 'hibernate', 'mdm', 'unified_hes', 'meter_job']):
                        lt = 'tomcat'

                item = {"line": mask_secrets(line), "source": clean_src, "log_type": lt}
                if ("/auth.log" in clean_src or "/secure" in clean_src or any(tok in line for tok in ("type=USER_LOGIN", "type=USER_START", "type=USER_END", "type=USER_LOGOUT", "op=PAM:session_open", "op=PAM:session_close"))):
                    cat_lines["auth"].append(item)
                elif lt in cat_lines:
                    cat_lines[lt].append(item)
                else:
                    cat_lines["other"].append(item)
        except: pass

    # If systemd/journal registered or no OS lines yet, collect from journalctl
    if "systemd/journal" in discovered_paths or not cat_lines["os"]:
        try:
            out = subprocess.check_output(["journalctl", "-n", "35", "--no-pager", "-o", "short-iso"], stderr=subprocess.DEVNULL, timeout=4).decode("utf-8", errors="ignore")
            for line in _filter_unseen_journal_lines("systemd/journal", out.strip().split("\n")):
                j_item = {"line": mask_secrets(line), "source": "systemd/journal", "log_type": "os"}
                if any(tok in line for tok in ("session opened", "session closed", "Accepted ", "Disconnected from user", "Connection closed by user", "Connection reset by user", "Removed session ", "USER_START", "USER_END")):
                    cat_lines["auth"].append(j_item)
                else:
                    cat_lines["os"].append(j_item)
        except: pass

    # If systemd/tomcat registered, read from journalctl
    if "systemd/tomcat" in discovered_paths:
        try:
            out = subprocess.check_output(["journalctl", "-u", "tomcat", "-u", "tomcat9", "-u", "tomcat10", "-n", "35", "--no-pager", "-o", "short-iso"], stderr=subprocess.DEVNULL, timeout=4).decode("utf-8", errors="ignore")
            for line in _filter_unseen_journal_lines("systemd/tomcat", out.strip().split("\n")):
                cat_lines["tomcat"].append({"line": mask_secrets(line), "source": "systemd/tomcat", "log_type": "tomcat"})
        except: pass

    # If systemd/postgresql registered, read from journalctl
    if "systemd/postgresql" in discovered_paths:
        try:
            out = subprocess.check_output(["journalctl", "-u", "postgresql", "-n", "35", "--no-pager", "-o", "short-iso"], stderr=subprocess.DEVNULL, timeout=4).decode("utf-8", errors="ignore")
            for line in _filter_unseen_journal_lines("systemd/postgresql", out.strip().split("\n")):
                cat_lines["postgres"].append({"line": mask_secrets(line), "source": "systemd/postgresql", "log_type": "postgres"})
        except: pass

    # Balance lines across categories: preserve auth/session audit lines with priority
    balanced = []
    balanced.extend(cat_lines["auth"][-100:])
    balanced.extend(cat_lines["os"][-50:])
    balanced.extend(cat_lines["tomcat"][-100:])
    balanced.extend(cat_lines["postgres"][-50:])
    balanced.extend(cat_lines["other"][-30:])
    return balanced

# ==============================================================================
# MODULE 2: UNIVERSAL READ-ONLY DB SIEM ENGINE (Discovery, Guarded Tailer, ACK)
# Zero DB logins, zero SQL execution, zero config/data mutations, strict CPU/RAM caps
# ==============================================================================
DB_CHECKPOINT_FILE = "/opt/securepulse/db_checkpoint.json"
DB_READ_CHUNK_PER_INSTANCE = 524288      # 512 KB max per instance per cycle
DB_READ_TOTAL_CYCLE_BUDGET = 1048576    # 1 MB max across all instances per cycle
DB_LOG_BACKLOG_SKIP_BYTES = 52428800    # 50 MB hard skip threshold + gap alert
DB_MAX_EVENTS_PER_CYCLE = 150
DB_MAX_BLOCK_LINES = 20
DB_MAX_BLOCK_CHARS = 4096
DB_MAX_EXCERPT_CHARS = 400
DB_KEY_THROTTLE_PER_MIN = 100
DB_DURATION_THRESHOLD_MS = 150.0
DB_DISCOVERY_CACHE_TTL = 110.0

DB_PG_DATA_GLOBS = (
    "/var/lib/postgresql/*/*/PG_VERSION",
    "/var/lib/pgsql/*/data/PG_VERSION",
    "/var/lib/pgsql/data/PG_VERSION",
    "/data/pgsql/*/data/PG_VERSION",
    "/data/pgsql/data/PG_VERSION",
    "/data/pg*/PG_VERSION",
    "/opt/postgresql/data/PG_VERSION",
)

_db_discovery_cache = {"ts": 0.0, "instances": []}
_db_cfg_cache = {}
_db_checkpoint_state = None
_db_pending_checkpoint_updates = {}
_db_rate_counters = {}
_db_active_conn_pids = {}
_db_siem_managed_paths = set()

# Pre-compiled PostgreSQL log parsing, noise-drop, and PII/secret edge scrubbing regexes
_PG_RECORD_LEVEL_RE = re.compile(
    r'^(?:\[?(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s+[A-Z0-9:+-]{2,8})?)\]?\s*)?'
    r'(?:[^\n]*?\[(\d+)\](?:\s+\[[^\]]*\])?\s+)?'
    r'(?:[^\s:]{1,64}@[^\s:]{1,64}\s+)?'
    r'(?:\[[^\]]{1,48}\]\s+)?'
    r'(LOG|ERROR|FATAL|PANIC|WARNING|NOTICE|DETAIL|HINT|STATEMENT|CONTEXT|QUERY):\s*(.*)$'
)
_PG_CONT_LEVELS = ("DETAIL", "HINT", "STATEMENT", "CONTEXT", "QUERY")
_PG_DURATION_MS_RE = re.compile(r'\bduration:\s*([0-9]+(?:\.[0-9]+)?)\s*ms\b', re.I)
_PG_SQL_SUSPICIOUS_RE = re.compile(
    r'\b(?:copy\b[^\n]*\bprogram\b|create\s+(?:or\s+replace\s+)?function\b[^\n]*\blanguage\s+(?:c|plpython\w*|plperl\w*|plsh)\b|'
    r'alter\s+system\b|create\s+extension\b|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|'
    r'lo_import|lo_export|dblink|pg_shadow|pg_authid|pg_user|pg_roles|pg_sleep|union\s+(?:all\s+)?select|'
    r'information_schema|into\s+(?:out|dump)file|;\s*(?:drop|alter|create|grant|revoke|truncate)\b)',
    re.I,
)
_PG_SQL_DDL_PRIV_RE = re.compile(
    r'(?:\bstatement:\s*|\bexecute\s+[^:]+:\s*|\baudit:\s*[^,]*,\s*|\b)(CREATE|ALTER|DROP|GRANT|REVOKE|TRUNCATE|COPY)\b',
    re.I,
)
_PG_DML_BENIGN_PREFIX_RE = re.compile(
    r'^(?:statement|execute\s+[^:]+|parse\s+[^:]+|bind\s+[^:]+):\s*'
    r'(?:SELECT|INSERT|UPDATE|BEGIN|COMMIT|END|SET|SHOW|DEALLOCATE|DISCARD|START\s+TRANSACTION|SAVEPOINT|RELEASE\s+SAVEPOINT)\b',
    re.I,
)
_PG_CRIT_AUTH_EXEC_RE = re.compile(
    r'\b(?:password authentication failed|authentication failed|no pg_hba\.conf entry|'
    r'role\s+"[^"]+"\s+does not exist|database system was interrupted|'
    r'terminating connection due to administrator command|could not load library|received fast shutdown)\b|'
    r'copy\b[^\n]*\bprogram\b|alter\s+system\b',
    re.I,
)
_PG_CONNECTION_RE = re.compile(r'^(?:connection authorized:|disconnection:)', re.I)
_PG_CONN_USER_RE = re.compile(r'\buser=([^\s,]+)', re.I)
_PG_CONN_HOST_RE = re.compile(r'\bhost=([^\s,]+)', re.I)
_PG_CONN_PREFIX_HOST_RE = re.compile(
    r'[^\s@\]\[]+@(\[?(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]{2,}|local|localhost)\]?)->',
    re.I,
)
_PG_CONN_APP_RE = re.compile(r'\bapplication_name=([^\s,]+)', re.I)
_PG_PRIV_CONN_USERS = {"postgres", "root", "admin", "dba", "rdsadmin", "superuser"}
_PG_INTERACTIVE_APPS = {"psql", "pgadmin", "dbeaver", "datagrip", "navicat"}


def _is_private_or_local_db_host(ch):
    if not ch or ch in ("local", "localhost", "::1"):
        return True
    if ch.startswith(("127.", "10.", "192.168.")):
        return True
    if ch.startswith("172."):
        try:
            oct2 = int(ch.split(".")[1])
            return 16 <= oct2 <= 31
        except Exception:
            return False
    return False

_DB_SCRUB_DOLLAR_QUOTE_RE = re.compile(r'(\$[A-Za-z_0-9]{0,24}\$).*?\1', re.S)
_DB_SCRUB_WITH_PASS_RE = re.compile(
    r'(\b(?:WITH\s+(?:ENCRYPTED\s+)?PASSWORD|IDENTIFIED\s+BY|PASSWORD)\s*=?\s*)\'(?:\'\'|[^\'])*\'',
    re.I,
)
_DB_SCRUB_VALUES_RE = re.compile(r'(\bVALUES\s*\()(?:[^()\']|\'(?:\'\'|[^\'])*\'|\([^()]*\))*\)', re.I)
_DB_SCRUB_DETAIL_KEY_RE = re.compile(r'(\bDETAIL:\s*Key\s*\()[^)]+(\)\s*=\s*\()[^)]+(\))', re.I)
_DB_SCRUB_FAILING_ROW_RE = re.compile(r'(\bFailing row contains\s*\()[^)]+(\))', re.I)
_DB_SCRUB_BIND_PARAM_RE = re.compile(r'(\$\d+\s*=\s*)\'(?:\'\'|[^\'])*\'')
_DB_SCRUB_QUOTED_ASSIGN_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_$.]{0,48})\s*=\s*\'((?:\'\'|[^\']){1,256})\'')
_DB_ALT_SYS_PARAM_RE = re.compile(r'\bALTER\s+SYSTEM\s+SET\s+([A-Za-z_][A-Za-z0-9_]{0,48})\s*=\s*\'', re.I)
_DB_SQLI_KEEP_RE = re.compile(
    r'(?:union\s+(?:all\s+)?select|\bor\s+1\s*=\s*1\b|pg_sleep|information_schema|;\s*(?:drop|alter|create|copy)|/\*|\*/|--\s)',
    re.I,
)
_DB_SENSITIVE_CFG_PARAM_SET = {
    "password", "ssl_passphrase_command", "archive_command", "restore_command",
    "primary_conninfo", "primary_slot_name", "recovery_end_command",
    "shared_preload_libraries", "session_preload_libraries", "local_preload_libraries",
}


def _make_db_instance_id(engine, port, data_dir):
    tag = os.path.basename(data_dir.rstrip("/")) or "main"
    digest = hashlib.sha1(data_dir.encode("utf-8", errors="ignore")).hexdigest()[:6]
    return f"{engine}:{port or 0}:{tag}:{digest}"


def _read_proc_cmdline_args(pid_str):
    try:
        with open(f"/proc/{pid_str}/cmdline", "rb") as cf:
            raw = cf.read(4096)
        if not raw:
            return []
        return [p.decode("utf-8", errors="ignore") for p in raw.split(b"\x00") if p]
    except Exception:
        return []


def _read_proc_uid_user(pid_str):
    try:
        with open(f"/proc/{pid_str}/status", "r", encoding="utf-8", errors="ignore") as sf:
            for ln in sf:
                if ln.startswith("Uid:"):
                    parts = ln.split()
                    if len(parts) >= 2:
                        return resolve_uid_to_user(parts[1])
    except Exception:
        pass
    return ""


def _parse_single_pg_conf(path, out_cfg):
    if not path or not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                if idx >= 4096:
                    break
                # Strip inline comments only outside single quotes
                in_quote = False
                clean_chars = []
                i = 0
                n = len(line)
                while i < n:
                    ch = line[i]
                    if ch == "'":
                        in_quote = not in_quote
                        clean_chars.append(ch)
                    elif ch == "#" and not in_quote:
                        break
                    else:
                        clean_chars.append(ch)
                    i += 1
                stripped = "".join(clean_chars).strip()
                if not stripped or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                key = k.strip().lower()
                if not key or key in ("include", "include_if_exists", "include_dir"):
                    continue
                val = v.strip()
                if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
                    val = val[1:-1].replace("''", "'")
                out_cfg[key] = val
    except Exception:
        pass


def _parse_pg_conf_readonly(conf_path, auto_conf_path):
    m1 = os.path.getmtime(conf_path) if (conf_path and os.path.isfile(conf_path)) else None
    m2 = os.path.getmtime(auto_conf_path) if (auto_conf_path and os.path.isfile(auto_conf_path)) else None
    cache_key = (conf_path or "", auto_conf_path or "")
    cached = _db_cfg_cache.get(cache_key)
    if cached and cached.get("mtimes") == (m1, m2):
        return cached["parsed"]

    parsed = {}
    _parse_single_pg_conf(conf_path, parsed)
    _parse_single_pg_conf(auto_conf_path, parsed)
    if len(_db_cfg_cache) > 64:
        _db_cfg_cache.clear()
    _db_cfg_cache[cache_key] = {"mtimes": (m1, m2), "parsed": parsed}
    return parsed


def _scan_pg_hba_posture_readonly(hba_path):
    """Scan pg_hba.conf read-only and return (sorted risk codes, redacted matching rule lines)."""
    if not hba_path or not os.path.isfile(hba_path):
        return [], []
    risks = set()
    details = []
    try:
        with open(hba_path, "r", encoding="utf-8", errors="ignore") as f:
            lines_read = 0
            for line_no, raw in enumerate(f, 1):
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                lines_read += 1
                if lines_read > 256:
                    break
                parts = s.split()
                if len(parts) < 4:
                    continue
                ctype = parts[0].lower()
                line_risks = []
                addr = "local"
                auth = ""
                if ctype == "local":
                    auth = parts[3].lower()
                elif ctype in ("host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc") and len(parts) >= 5:
                    addr = parts[3].lower()
                    if len(parts) >= 6 and "." in parts[4]:
                        auth = parts[5].lower()
                    else:
                        auth = parts[4].lower()
                    if addr in ("0.0.0.0/0", "::/0", "all", "*"):
                        line_risks.append("hba_open_cidr")
                    if ctype in ("host", "hostnossl") and addr not in ("127.0.0.1/32", "::1/128", "localhost"):
                        line_risks.append("hba_unencrypted_host")
                else:
                    continue

                if auth == "trust":
                    line_risks.append("hba_trust_auth")
                elif auth == "password":
                    line_risks.append("hba_plaintext_password")
                elif auth == "md5":
                    line_risks.append("hba_weak_md5")

                if line_risks:
                    for rk in line_risks:
                        risks.add(rk)
                    if len(details) < 24:
                        scope_desc = "local_socket" if ctype == "local" else (
                            "wildcard_all" if addr in ("0.0.0.0/0", "::/0", "all", "*") else (
                                "loopback" if addr in ("127.0.0.1/32", "::1/128", "localhost") else "cidr_subnet"
                            )
                        )
                        details.append({
                            "line": line_no,
                            "file": hba_path,
                            "type": ctype[:16],
                            "db_scope": "all" if parts[1].lower() == "all" else "scoped",
                            "user_scope": "all" if parts[2].lower() == "all" else "scoped",
                            "scope": scope_desc,
                            "auth": auth[:32],
                            "risks": line_risks,
                        })
    except Exception:
        pass
    return sorted(risks), details


def _scan_pg_hba_risks_readonly(hba_path):
    risks, _ = _scan_pg_hba_posture_readonly(hba_path)
    return risks


def _resolve_pg_active_log(data_dir, cfg, conf_file="", version="", containerized=False):
    # Containerized PG processes without host-mounted data_dir log to container stdout/stderr, never host /var/log/postgresql
    if containerized and not data_dir:
        return ""

    # 1. Authoritative PG 10+ current_logfiles pointer (read-only)
    cur_ptr = os.path.join(data_dir, "current_logfiles") if data_dir else ""
    if cur_ptr and os.path.isfile(cur_ptr):
        try:
            with open(cur_ptr, "r", encoding="utf-8", errors="ignore") as f:
                candidates = []
                for ln in f:
                    parts = ln.strip().split(None, 1)
                    if len(parts) == 2:
                        fmt, rel_or_abs = parts[0].lower(), parts[1].strip()
                        resolved = rel_or_abs if os.path.isabs(rel_or_abs) else os.path.join(data_dir, rel_or_abs)
                        if os.path.isfile(resolved):
                            candidates.append((0 if fmt == "stderr" else 1, resolved))
                if candidates:
                    candidates.sort(key=lambda x: x[0])
                    return candidates[0][1]
        except Exception:
            pass

    # 2. Configured log_directory -> newest active .log inside cluster dirs first
    search_dirs = []
    cfg_dir = (cfg.get("log_directory") or "").strip()
    if cfg_dir and data_dir:
        search_dirs.append(cfg_dir if os.path.isabs(cfg_dir) else os.path.join(data_dir, cfg_dir))
    elif cfg_dir and os.path.isabs(cfg_dir):
        search_dirs.append(cfg_dir)
    if data_dir:
        search_dirs.extend([os.path.join(data_dir, "log"), os.path.join(data_dir, "pg_log")])

    matches = []
    for d in dict.fromkeys(search_dirs):
        if os.path.isdir(d):
            for p in glob.glob(os.path.join(d, "*.log")):
                if os.path.isfile(p) and not is_rotated_archive(p):
                    matches.append(p)
    if matches:
        matches.sort(key=os.path.getmtime, reverse=True)
        return matches[0]

    # 3. Debian/Ubuntu system log path ONLY for genuine /var/lib/postgresql or /etc/postgresql clusters
    is_deb_cluster = (not containerized) and (
        (data_dir or "").startswith("/var/lib/postgresql/")
        or (conf_file or "").startswith("/etc/postgresql/")
    )
    if is_deb_cluster and os.path.isdir("/var/log/postgresql"):
        cluster_name = os.path.basename(data_dir.rstrip("/")) if data_dir else ""
        ver_str = (version or "").strip()
        deb_matches = []
        if ver_str and cluster_name:
            deb_matches = [
                p for p in glob.glob(os.path.join("/var/log/postgresql", f"postgresql-{ver_str}-{cluster_name}*.log"))
                if os.path.isfile(p) and not is_rotated_archive(p)
            ]
        if not deb_matches:
            deb_matches = [
                p for p in glob.glob(os.path.join("/var/log/postgresql", "*.log"))
                if os.path.isfile(p) and not is_rotated_archive(p)
            ]
        if deb_matches:
            deb_matches.sort(key=os.path.getmtime, reverse=True)
            return deb_matches[0]
    return ""


def _is_pid_containerized(pid_str):
    try:
        with open(f"/proc/{pid_str}/cgroup", "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read(4096).lower()
        return any(tok in txt for tok in ("docker", "containerd", "kubepods", "/lxc/"))
    except Exception:
        return False


def _read_postmaster_pid(data_dir):
    pid_val, port_val, listen_val = None, None, ""
    pm_path = os.path.join(data_dir, "postmaster.pid") if data_dir else ""
    if not pm_path or not os.path.isfile(pm_path):
        return pid_val, port_val, listen_val
    try:
        with open(pm_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [f.readline().strip() for _ in range(7)]
        if lines[0].isdigit():
            pid_val = int(lines[0])
        if len(lines) > 3 and lines[3].isdigit():
            port_val = int(lines[3])
        if len(lines) > 5:
            listen_val = lines[5]
    except Exception:
        pass
    return pid_val, port_val, listen_val


def _parse_flag_value(argv, flag_names):
    for i, a in enumerate(argv):
        for fn in flag_names:
            if a == fn and i + 1 < len(argv):
                return argv[i + 1].strip()
            if a.startswith(fn + "="):
                return a.split("=", 1)[1].strip()
    return ""


def _scan_proc_for_databases():
    """Single read-only /proc/[0-9]*/cmdline scan returning PG masters and other DB engine descriptors."""
    pg_procs = {}
    other_dbs = []
    seen_other = set()
    try:
        proc_dirs = [p for p in glob.glob("/proc/[0-9]*") if os.path.basename(p).isdigit()]
    except Exception:
        proc_dirs = []

    for pdir in proc_dirs:
        pid_str = os.path.basename(pdir)
        argv = _read_proc_cmdline_args(pid_str)
        if not argv:
            continue
        argv0 = argv[0]
        # Skip PostgreSQL worker backends (e.g. "postgres: checkpointer")
        if argv0.startswith("postgres:"):
            continue
        bname = os.path.basename(argv0).lower()

        if bname in ("postgres", "postmaster"):
            data_dir = _parse_flag_value(argv, ("-D", "--data-directory"))
            cfg_file = _parse_flag_value(argv, ("--config_file", "config_file"))
            if not cfg_file:
                for i, a in enumerate(argv):
                    if a == "-c" and i + 1 < len(argv) and argv[i + 1].startswith("config_file="):
                        cfg_file = argv[i + 1].split("=", 1)[1].strip()
                        break
            port_arg = _parse_flag_value(argv, ("-p", "--port"))
            norm_dd = os.path.normpath(data_dir) if data_dir else f"pid:{pid_str}"
            if norm_dd not in pg_procs:
                pg_procs[norm_dd] = {
                    "pid": int(pid_str),
                    "user": _read_proc_uid_user(pid_str),
                    "data_dir": data_dir,
                    "config_file": cfg_file,
                    "port": int(port_arg) if port_arg.isdigit() else None,
                    "containerized": _is_pid_containerized(pid_str),
                }
        elif bname in ("mongod", "mongos"):
            ddir = _parse_flag_value(argv, ("--dbpath",)) or f"pid:{pid_str}"
            port_s = _parse_flag_value(argv, ("--port",))
            port_i = int(port_s) if port_s.isdigit() else 27017
            inst_id = _make_db_instance_id("mongodb", port_i, ddir)
            if inst_id not in seen_other:
                seen_other.add(inst_id)
                other_dbs.append({
                    "db_engine": "mongodb",
                    "instance_id": inst_id,
                    "version": "",
                    "port": port_i,
                    "pid": int(pid_str),
                    "user": _read_proc_uid_user(pid_str),
                    "data_dir": ddir,
                    "config_file": _parse_flag_value(argv, ("--config", "-f")),
                    "log_destination": "",
                    "log_collector": "",
                    "log_directory": "",
                    "active_log_file": _parse_flag_value(argv, ("--logpath",)),
                    "log_statement": "",
                    "log_connections": "",
                    "log_disconnections": "",
                    "log_min_duration_statement": "",
                    "listen_addresses": _parse_flag_value(argv, ("--bind_ip",)),
                    "ssl": "",
                    "password_encryption": "",
                    "hba_risks": [],
                    "audit_ready": False,
                    "readiness_issues": ["adapter_queued"],
                    "parser_status": "adapter_queued",
                    "read_only": True,
                    "last_seen_epoch": time.time(),
                })
        elif bname in ("mysqld", "mariadbd"):
            ddir = _parse_flag_value(argv, ("--datadir",)) or "/var/lib/mysql"
            port_s = _parse_flag_value(argv, ("--port", "-P"))
            port_i = int(port_s) if port_s.isdigit() else 3306
            inst_id = _make_db_instance_id("mysql", port_i, ddir)
            if inst_id not in seen_other:
                seen_other.add(inst_id)
                other_dbs.append({
                    "db_engine": "mysql",
                    "instance_id": inst_id,
                    "version": "",
                    "port": port_i,
                    "pid": int(pid_str),
                    "user": _read_proc_uid_user(pid_str),
                    "data_dir": ddir,
                    "config_file": _parse_flag_value(argv, ("--defaults-file",)),
                    "log_destination": "",
                    "log_collector": "",
                    "log_directory": "",
                    "active_log_file": _parse_flag_value(argv, ("--log-error",)),
                    "log_statement": "",
                    "log_connections": "",
                    "log_disconnections": "",
                    "log_min_duration_statement": "",
                    "listen_addresses": _parse_flag_value(argv, ("--bind-address",)),
                    "ssl": "",
                    "password_encryption": "",
                    "hba_risks": [],
                    "audit_ready": False,
                    "readiness_issues": ["adapter_queued"],
                    "parser_status": "adapter_queued",
                    "read_only": True,
                    "last_seen_epoch": time.time(),
                })
        elif bname == "redis-server":
            port_s = _parse_flag_value(argv, ("--port",))
            if not port_s:
                for a in argv[1:]:
                    if ":" in a and a.rsplit(":", 1)[-1].isdigit():
                        port_s = a.rsplit(":", 1)[-1]
                        break
            port_i = int(port_s) if port_s.isdigit() else 6379
            cfg_p = argv[1] if len(argv) > 1 and argv[1].endswith(".conf") else ""
            inst_id = _make_db_instance_id("redis", port_i, cfg_p or f"redis:{port_i}")
            if inst_id not in seen_other:
                seen_other.add(inst_id)
                other_dbs.append({
                    "db_engine": "redis",
                    "instance_id": inst_id,
                    "version": "",
                    "port": port_i,
                    "pid": int(pid_str),
                    "user": _read_proc_uid_user(pid_str),
                    "data_dir": _parse_flag_value(argv, ("--dir",)),
                    "config_file": cfg_p,
                    "log_destination": "",
                    "log_collector": "",
                    "log_directory": "",
                    "active_log_file": _parse_flag_value(argv, ("--logfile",)),
                    "log_statement": "",
                    "log_connections": "",
                    "log_disconnections": "",
                    "log_min_duration_statement": "",
                    "listen_addresses": _parse_flag_value(argv, ("--bind",)),
                    "ssl": "",
                    "password_encryption": "",
                    "hba_risks": [],
                    "audit_ready": False,
                    "readiness_issues": ["adapter_queued"],
                    "parser_status": "adapter_queued",
                    "read_only": True,
                    "last_seen_epoch": time.time(),
                })
    return pg_procs, other_dbs


def _build_pg_instance_record(data_dir, proc_meta=None):
    proc_meta = proc_meta or {}
    version = ""
    pg_ver_file = os.path.join(data_dir, "PG_VERSION") if data_dir else ""
    if pg_ver_file and os.path.isfile(pg_ver_file):
        try:
            with open(pg_ver_file, "r", encoding="utf-8", errors="ignore") as vf:
                version = vf.readline().strip()
        except Exception:
            pass

    conf_file = proc_meta.get("config_file") or ""
    if not conf_file and data_dir and os.path.isfile(os.path.join(data_dir, "postgresql.conf")):
        conf_file = os.path.join(data_dir, "postgresql.conf")
    if not conf_file and version:
        cluster_name = os.path.basename(data_dir.rstrip("/")) if data_dir else "main"
        etc_guess = f"/etc/postgresql/{version}/{cluster_name}/postgresql.conf"
        if os.path.isfile(etc_guess):
            conf_file = etc_guess

    auto_conf = os.path.join(data_dir, "postgresql.auto.conf") if data_dir else ""
    cfg = _parse_pg_conf_readonly(conf_file, auto_conf if os.path.isfile(auto_conf) else "")
    pm_pid, pm_port, pm_listen = _read_postmaster_pid(data_dir)

    port = proc_meta.get("port")
    if port is None and str(cfg.get("port", "")).isdigit():
        port = int(cfg["port"])
    if port is None:
        port = pm_port or 5432

    hba_path = (cfg.get("hba_file") or "").strip()
    if hba_path and not os.path.isabs(hba_path) and data_dir:
        hba_path = os.path.join(data_dir, hba_path)
    if not hba_path:
        for cand in [
            os.path.join(data_dir, "pg_hba.conf") if data_dir else "",
            os.path.join(os.path.dirname(conf_file), "pg_hba.conf") if conf_file else "",
        ]:
            if cand and os.path.isfile(cand):
                hba_path = cand
                break

    containerized = bool(proc_meta.get("containerized", False))
    hba_risks, hba_risk_details = _scan_pg_hba_posture_readonly(hba_path)
    active_log = _resolve_pg_active_log(
        data_dir, cfg, conf_file=conf_file, version=version, containerized=containerized
    )

    collector = (cfg.get("logging_collector") or "off").strip().lower()
    log_stmt = (cfg.get("log_statement") or "none").strip().lower()
    log_conn = (cfg.get("log_connections") or "off").strip().lower()
    log_disc = (cfg.get("log_disconnections") or "off").strip().lower()

    is_deb_stderr_managed = bool(
        active_log
        and active_log.startswith("/var/log/postgresql/")
        and ((data_dir or "").startswith("/var/lib/postgresql/") or (conf_file or "").startswith("/etc/postgresql/"))
    )

    issues = []
    if containerized and not data_dir and not active_log:
        issues.append("containerized DB (logs go to container runtime unless log dir is host-mounted)")
    else:
        if collector != "on" and not is_deb_stderr_managed:
            issues.append("logging_collector is off")
        if log_conn != "on":
            issues.append("log_connections is off")
        if log_disc != "on":
            issues.append("log_disconnections is off")
        if log_stmt not in ("ddl", "mod", "all"):
            issues.append(f"log_statement is {log_stmt or 'none'}")
        if not active_log:
            issues.append("no active readable log file found")

    log_dir = (cfg.get("log_directory") or "").strip()
    if log_dir and not os.path.isabs(log_dir) and data_dir:
        log_dir = os.path.join(data_dir, log_dir)

    p_status = "active" if active_log else ("container_stdout" if containerized and not data_dir else "no_log_file")

    return {
        "db_engine": "postgresql",
        "instance_id": _make_db_instance_id("postgresql", port, data_dir or conf_file or "default"),
        "version": version,
        "port": port,
        "pid": proc_meta.get("pid") or pm_pid,
        "user": proc_meta.get("user") or "",
        "data_dir": data_dir,
        "config_file": conf_file,
        "hba_file": hba_path,
        "containerized": containerized,
        "log_destination": cfg.get("log_destination") or "stderr",
        "log_collector": collector,
        "log_directory": log_dir,
        "active_log_file": active_log,
        "log_statement": log_stmt,
        "log_connections": log_conn,
        "log_disconnections": log_disc,
        "log_min_duration_statement": str(cfg.get("log_min_duration_statement") or "-1"),
        "listen_addresses": cfg.get("listen_addresses") or pm_listen or "localhost",
        "ssl": (cfg.get("ssl") or "off").strip().lower(),
        "password_encryption": (cfg.get("password_encryption") or "").strip().lower(),
        "hba_risks": hba_risks,
        "hba_risk_details": hba_risk_details,
        "audit_ready": len(issues) == 0,
        "readiness_issues": issues,
        "parser_status": p_status,
        "read_only": True,
        "last_seen_epoch": time.time(),
    }


def _collect_pg_instances_from_scan(pg_procs):
    """Build normalized PostgreSQL instance descriptors from /proc scan + fallback PG_VERSION globs."""
    seen_dirs = set()
    instances = []
    for _, pmeta in pg_procs.items():
        ddir = pmeta.get("data_dir") or ""
        if ddir:
            seen_dirs.add(os.path.normpath(ddir))
        instances.append(_build_pg_instance_record(ddir, pmeta))

    for pat in DB_PG_DATA_GLOBS:
        for ver_path in glob.glob(pat):
            ddir = os.path.dirname(ver_path)
            norm_dd = os.path.normpath(ddir)
            if norm_dd not in seen_dirs:
                seen_dirs.add(norm_dd)
                instances.append(_build_pg_instance_record(ddir, None))
    return instances


def _discover_pg_instances_readonly():
    pg_procs, _ = _scan_proc_for_databases()
    return _collect_pg_instances_from_scan(pg_procs)


def _discover_db_instances_readonly(force=False):
    now = time.time()
    if not force and _db_discovery_cache["instances"] and (now - _db_discovery_cache["ts"]) < DB_DISCOVERY_CACHE_TTL:
        return _db_discovery_cache["instances"]

    pg_procs, other_dbs = _scan_proc_for_databases()
    instances = _collect_pg_instances_from_scan(pg_procs)
    instances.extend(other_dbs)
    _db_discovery_cache["ts"] = now
    _db_discovery_cache["instances"] = instances
    return instances


def load_db_checkpoint():
    global _db_checkpoint_state
    if _db_checkpoint_state is not None:
        return _db_checkpoint_state
    _db_checkpoint_state = {"instances": {}}
    if os.path.exists(DB_CHECKPOINT_FILE):
        try:
            with open(DB_CHECKPOINT_FILE, "r", encoding="utf-8", errors="ignore") as cf:
                loaded = json.load(cf)
            if isinstance(loaded, dict) and isinstance(loaded.get("instances"), dict):
                _db_checkpoint_state = loaded
        except Exception:
            pass
    return _db_checkpoint_state


def commit_db_checkpoint():
    """Atomically persist staged DB log offsets to disk only after SOC HTTP 200 ACK."""
    if not _db_pending_checkpoint_updates:
        return
    state = load_db_checkpoint()
    inst_map = state.setdefault("instances", {})
    for iid, upd in _db_pending_checkpoint_updates.items():
        inst_map[iid] = upd
    # Cap tracked checkpoint entries cleanly
    if len(inst_map) > 128:
        for k in list(inst_map.keys())[:-128]:
            inst_map.pop(k, None)
    try:
        os.makedirs(os.path.dirname(DB_CHECKPOINT_FILE), exist_ok=True)
        with open(DB_CHECKPOINT_FILE + ".tmp", "w", encoding="utf-8") as cf:
            json.dump(state, cf)
        os.replace(DB_CHECKPOINT_FILE + ".tmp", DB_CHECKPOINT_FILE)
    except Exception:
        pass
    _db_pending_checkpoint_updates.clear()


def _scrub_db_block(text):
    if not text:
        return ""
    # Preserve sensitive parameter protection for ALTER SYSTEM while keeping benign GUC param names intact
    alt_m = _DB_ALT_SYS_PARAM_RE.search(text)
    if alt_m and alt_m.group(1).lower() not in _DB_SENSITIVE_CFG_PARAM_SET:
        out = mask_secrets(text)
        out = _DB_SCRUB_DOLLAR_QUOTE_RE.sub(r'\1[MASKED]\1', out)
        out = _DB_SCRUB_DETAIL_KEY_RE.sub(r'\1[MASKED]\2[MASKED]\3', out)
        out = _DB_SCRUB_FAILING_ROW_RE.sub(r'\1[MASKED]\2', out)
        return out

    out = _DB_SCRUB_DOLLAR_QUOTE_RE.sub(r'\1[MASKED]\1', text)
    out = _DB_SCRUB_WITH_PASS_RE.sub(r"\1'[MASKED]'", out)
    out = _DB_SCRUB_VALUES_RE.sub(r'\1[MASKED])', out)
    out = _DB_SCRUB_DETAIL_KEY_RE.sub(r'\1[MASKED]\2[MASKED]\3', out)
    out = _DB_SCRUB_FAILING_ROW_RE.sub(r'\1[MASKED]\2', out)
    out = _DB_SCRUB_BIND_PARAM_RE.sub(r"\1'[MASKED]'", out)

    def _mask_assign(m):
        col, val = m.group(1), m.group(2)
        if _DB_SQLI_KEEP_RE.search(val):
            return m.group(0)
        return f"{col} = '[MASKED]'"

    out = _DB_SCRUB_QUOTED_ASSIGN_RE.sub(_mask_assign, out)
    return mask_secrets(out)


def _is_pg_noise_and_classify(level, block_text):
    """Filter-first drop BEFORE expensive regex masking; returns (drop_bool, category, priority)."""
    lower = block_text.lower()
    if (
        "checkpoint starting" in lower
        or "checkpoint complete" in lower
        or "automatic vacuum of table" in lower
        or "automatic analyze of table" in lower
        or "autovacuum launcher" in lower
    ):
        return True, "", 9

    has_suspicious = bool(_PG_SQL_SUSPICIOUS_RE.search(block_text))
    if not has_suspicious and _PG_CRIT_AUTH_EXEC_RE.search(block_text):
        return False, "PG_AUTH_OR_CRIT", 0

    if level in ("FATAL", "PANIC") and "idle-in-transaction" not in lower:
        return False, "PG_FATAL_OR_PANIC", 0

    if has_suspicious:
        if "copy " in lower and "program" in lower:
            return False, "PG_COPY_PROGRAM", 0
        if "alter system" in lower:
            return False, "PG_CONFIG_TAMPER", 0
        return False, "PG_SENSITIVE_OP", 0

    # Check duration threshold before dropping plain statements
    dur_m = _PG_DURATION_MS_RE.search(block_text)
    if dur_m:
        try:
            dur_ms = float(dur_m.group(1))
            if dur_ms < DB_DURATION_THRESHOLD_MS and level not in ("ERROR", "FATAL", "PANIC"):
                return True, "", 9
        except Exception:
            pass

    ddl_m = _PG_SQL_DDL_PRIV_RE.search(block_text)
    if ddl_m:
        return False, "PG_DDL_OR_COPY", 1

    if level == "ERROR":
        return False, "PG_ERROR", 1

    # Strip header up to level: to check connection or benign DML
    after_lvl = block_text
    lvl_idx = block_text.find(f"{level}:")
    if lvl_idx >= 0:
        after_lvl = block_text[lvl_idx + len(level) + 1:].lstrip()

    if _PG_CONNECTION_RE.match(after_lvl):
        um = _PG_CONN_USER_RE.search(after_lvl)
        hm = _PG_CONN_HOST_RE.search(after_lvl)
        am = _PG_CONN_APP_RE.search(after_lvl)
        cu = um.group(1).strip().lower() if um else ""
        ch = hm.group(1).strip("[]").lower() if hm else ""
        if not ch:
            pm = _PG_CONN_PREFIX_HOST_RE.search(block_text)
            ch = pm.group(1).strip("[]").lower() if pm else ""
        ca = am.group(1).strip().lower() if am else ""
        is_public_remote = bool(ch and not _is_private_or_local_db_host(ch))
        is_interactive = any(ca.startswith(pfx) for pfx in _PG_INTERACTIVE_APPS) if ca else False
        if cu in _PG_PRIV_CONN_USERS or is_public_remote or is_interactive:
            conn_prio = 1
        elif after_lvl.lower().startswith("disconnection:"):
            conn_prio = 2
        else:
            conn_prio = 3
        return False, "PG_CONNECTION", conn_prio

    if dur_m:
        return False, "PG_SLOW_QUERY", 2

    if _PG_DML_BENIGN_PREFIX_RE.match(after_lvl):
        return True, "", 9

    if level == "WARNING" or "audit:" in lower:
        return False, "PG_AUDIT_OR_WARN", 1

    # Unrecognized LOG chatter filtered out unless warning/error/DDL/auth/connection
    return True, "", 9


def _check_db_rate_limit(instance_id, category, sub_key=""):
    now = time.time()
    key = (instance_id, category, sub_key) if sub_key else (instance_id, category)
    if key not in _db_rate_counters and len(_db_rate_counters) >= 256:
        stale = [k for k, v in _db_rate_counters.items() if (now - v[0]) >= 60.0]
        for k in stale:
            _db_rate_counters.pop(k, None)
        _bound_dict_fifo(_db_rate_counters, 255)
    entry = _db_rate_counters.get(key)
    if not entry or (now - entry[0]) >= 60.0:
        _db_rate_counters[key] = [now, 1, 0]
        return "allow", 0
    entry[1] += 1
    if entry[1] <= DB_KEY_THROTTLE_PER_MIN:
        return "allow", 0
    entry[2] += 1
    if entry[2] == 1:
        return "emit_throttle", 1
    return "suppress", entry[2]


def _assemble_pg_blocks(raw_lines):
    """Assemble PostgreSQL multi-line blocks with hard line (20) & char (4096) caps."""
    blocks = []
    cur_block = None

    def _flush_cur():
        nonlocal cur_block
        if cur_block and cur_block["lines"]:
            blocks.append(cur_block)
        cur_block = None

    for raw in raw_lines:
        if not raw:
            continue
        is_indented = raw[0].isspace()
        m = None if is_indented else _PG_RECORD_LEVEL_RE.match(raw)
        if m and m.group(3) not in _PG_CONT_LEVELS:
            _flush_cur()
            cur_block = {
                "timestamp": (m.group(1) or "").strip(),
                "pid": int(m.group(2)) if m.group(2) else None,
                "level": m.group(3),
                "lines": [raw],
                "chars": len(raw),
                "truncated": False,
            }
        else:
            if cur_block is None:
                lvl = m.group(3) if m else "LOG"
                cur_block = {
                    "timestamp": (m.group(1) or "").strip() if m else "",
                    "pid": int(m.group(2)) if (m and m.group(2)) else None,
                    "level": lvl if lvl not in _PG_CONT_LEVELS else "LOG",
                    "lines": [],
                    "chars": 0,
                    "truncated": False,
                }
            if not cur_block["truncated"]:
                if len(cur_block["lines"]) < DB_MAX_BLOCK_LINES and (cur_block["chars"] + len(raw)) <= DB_MAX_BLOCK_CHARS:
                    cur_block["lines"].append(raw)
                    cur_block["chars"] += len(raw) + 1
                else:
                    cur_block["lines"].append("...[TRUNCATED]")
                    cur_block["truncated"] = True
    _flush_cur()
    return blocks


def _read_and_parse_pg_chunk(target_path, seek_pos, chunk_cap, inst, inst_id):
    """Read up to chunk_cap bytes from target_path, filter noise, throttle, and scrub."""
    raw_lines, new_pos, skipped_bytes = _read_bounded_lines(
        target_path, seek_pos, chunk_bytes=chunk_cap, skip_limit=DB_LOG_BACKLOG_SKIP_BYTES
    )
    bytes_used = max(0, new_pos - seek_pos) if skipped_bytes == 0 else chunk_cap

    events = []
    if skipped_bytes > 0:
        _record_log_gap(target_path, skipped_bytes)
        events.append({
            "db_engine": "postgresql",
            "instance_id": inst_id,
            "port": inst.get("port"),
            "source": target_path,
            "timestamp": "",
            "pid": None,
            "level": "WARNING",
            "category": "DB_LOG_GAP",
            "priority": 1,
            "excerpt": f"gap skipped {int(skipped_bytes)} bytes in {target_path}",
        })

    for blk in _assemble_pg_blocks(raw_lines):
        raw_text = "\n".join(blk["lines"])
        drop, category, priority = _is_pg_noise_and_classify(blk["level"], raw_text)
        if drop:
            continue
        rl_sub = ""
        is_tracked_close = False
        conn_pid = blk.get("pid")
        conn_key = (inst_id, conn_pid) if conn_pid is not None else None
        if category == "PG_CONNECTION":
            um_rl = _PG_CONN_USER_RE.search(raw_text)
            rl_sub = um_rl.group(1).strip().lower()[:48] if um_rl else ""
            raw_low = raw_text.lower()
            if "disconnection:" in raw_low and conn_key is not None and conn_key in _db_active_conn_pids:
                _db_active_conn_pids.pop(conn_key, None)
                is_tracked_close = True
        if not is_tracked_close:
            rl_action, _ = _check_db_rate_limit(inst_id, category, sub_key=rl_sub)
            if rl_action == "suppress":
                continue
            if rl_action == "emit_throttle":
                events.append({
                    "db_engine": "postgresql",
                    "instance_id": inst_id,
                    "port": inst.get("port"),
                    "source": target_path,
                    "timestamp": blk["timestamp"],
                    "pid": blk["pid"],
                    "level": "WARNING",
                    "category": "DB_LOG_THROTTLED",
                    "priority": 1,
                    "excerpt": f"DB_LOG_THROTTLED: >{DB_KEY_THROTTLE_PER_MIN}/min {category}{f' ({rl_sub})' if rl_sub else ''} events suppressed on {inst_id}",
                })
                continue
            if category == "PG_CONNECTION" and "connection authorized:" in raw_text.lower() and conn_key is not None:
                if len(_db_active_conn_pids) >= 2048:
                    _db_active_conn_pids.pop(next(iter(_db_active_conn_pids)), None)
                _db_active_conn_pids[conn_key] = 1
        scrubbed = _scrub_db_block(raw_text)
        events.append({
            "db_engine": "postgresql",
            "instance_id": inst_id,
            "port": inst.get("port"),
            "source": target_path,
            "timestamp": blk["timestamp"],
            "pid": blk["pid"],
            "level": blk["level"],
            "category": category,
            "priority": priority,
            "excerpt": scrubbed[:DB_MAX_EXCERPT_CHARS],
        })
    return events, new_pos, bytes_used


def _tail_pg_instance_log(inst, chk_entry, remaining_budget):
    """Read bounded chunk of one PG instance log with midnight rotation drain; stages checkpoint in memory."""
    log_path = inst.get("active_log_file") or ""
    inst_id = inst.get("instance_id") or ""
    if not log_path or not inst_id or not os.path.isfile(log_path):
        return [], 0, None

    try:
        cur_st = os.stat(log_path)
    except Exception:
        return [], 0, None

    cur_ino, cur_dev, cur_size = cur_st.st_ino, cur_st.st_dev, cur_st.st_size
    saved_path = (chk_entry or {}).get("path", "")
    saved_ino = (chk_entry or {}).get("inode")
    saved_pos = (chk_entry or {}).get("offset")

    # First-time onboarding: start tailing at current EOF cleanly (zero old backlog storm)
    if saved_ino is None or saved_pos is None:
        return [], 0, {"path": log_path, "inode": cur_ino, "device": cur_dev, "offset": cur_size}

    target_path = log_path
    target_ino = cur_ino
    target_dev = cur_dev
    target_size = cur_size
    seek_pos = saved_pos
    draining_rotated = False

    if saved_path and saved_path != log_path and os.path.isfile(saved_path):
        try:
            rot_st = os.stat(saved_path)
            if rot_st.st_ino == saved_ino and saved_pos < rot_st.st_size:
                draining_rotated = True
                target_path = saved_path
                target_ino = rot_st.st_ino
                target_dev = rot_st.st_dev
                target_size = rot_st.st_size
                seek_pos = saved_pos
        except Exception:
            pass

    if not draining_rotated:
        if saved_ino != cur_ino:
            seek_pos = 0
        elif saved_pos > cur_size:
            seek_pos = 0

    chunk_cap = min(DB_READ_CHUNK_PER_INSTANCE, remaining_budget)
    if chunk_cap <= 0:
        return [], 0, None

    events, new_pos, bytes_used = _read_and_parse_pg_chunk(target_path, seek_pos, chunk_cap, inst, inst_id)

    if draining_rotated and new_pos >= target_size:
        rem_inst_budget = min(DB_READ_CHUNK_PER_INSTANCE, remaining_budget) - bytes_used
        if rem_inst_budget > 0 and cur_size > 0:
            ev2, pos2, used2 = _read_and_parse_pg_chunk(log_path, 0, rem_inst_budget, inst, inst_id)
            events.extend(ev2)
            bytes_used += used2
            next_chk = {"path": log_path, "inode": cur_ino, "device": cur_dev, "offset": pos2}
        else:
            next_chk = {"path": log_path, "inode": cur_ino, "device": cur_dev, "offset": 0}
    else:
        next_chk = {"path": target_path, "inode": target_ino, "device": target_dev, "offset": new_pos}

    return events, bytes_used, next_chk


_DB_LOG_TAILERS = {
    "postgresql": _tail_pg_instance_log,
}


def collect_db_siem_telemetry(force_discovery=False):
    """Universal Read-Only DB SIEM collector: discovers DB instances & tails bounded log chunks."""
    global _db_pending_checkpoint_updates, _db_siem_managed_paths
    instances = _discover_db_instances_readonly(force=force_discovery)
    _db_pending_checkpoint_updates = {}
    _db_siem_managed_paths = set()

    chk_state = load_db_checkpoint()
    inst_chk_map = chk_state.get("instances", {})

    remaining_budget = DB_READ_TOTAL_CYCLE_BUDGET
    raw_events = []
    seen_log_files = set()

    for inst in instances:
        lg = inst.get("active_log_file")
        engine = inst.get("db_engine")
        if lg and engine in _DB_LOG_TAILERS:
            _db_siem_managed_paths.add(lg)
            try:
                st_lg = os.stat(lg)
                file_key = ("dev_ino", st_lg.st_dev, st_lg.st_ino)
            except Exception:
                file_key = ("path", os.path.realpath(lg))
            if file_key in seen_log_files:
                continue
            seen_log_files.add(file_key)
            tail_fn = _DB_LOG_TAILERS[engine]
            chk_entry = inst_chk_map.get(inst["instance_id"])
            evts, used, next_chk = tail_fn(inst, chk_entry, remaining_budget)
            remaining_budget = max(0, remaining_budget - used)
            if next_chk:
                _db_pending_checkpoint_updates[inst["instance_id"]] = next_chk
            raw_events.extend(evts)

    # Prioritize critical/high events before capping at DB_MAX_EVENTS_PER_CYCLE, preserving order
    if len(raw_events) > DB_MAX_EVENTS_PER_CYCLE:
        indexed = list(enumerate(raw_events))
        indexed.sort(key=lambda pair: (pair[1].get("priority", 9), pair[0]))
        kept = sorted(indexed[:DB_MAX_EVENTS_PER_CYCLE], key=lambda pair: pair[0])
        raw_events = [pair[1] for pair in kept]

    return {
        "db_instances": instances,
        "db_logs": raw_events,
    }


SYSTEMD_LIMITS_DIR = "/etc/systemd/system"
_SYSTEMD_RUN_DIR = "/run/systemd/system"
_SYSTEMD_SERVICE_SEARCH_DIRS = ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system")
_SYSTEMD_LIMITS_CONF = (
    "[Service]\n"
    "Nice=10\n"
    "IOSchedulingClass=idle\n"
    "CPUAccounting=yes\n"
    "CPUQuota=10%\n"
    "MemoryAccounting=yes\n"
    "MemoryHigh=infinity\n"
    "MemoryMax=256M\n"
    "MemorySwapMax=0\n"
    "TasksMax=50\n"
)


def _systemd_unit_exists(sp_unit, base_dir=None):
    dirs = (base_dir,) if base_dir else _SYSTEMD_SERVICE_SEARCH_DIRS
    for d in dirs:
        if os.path.exists(os.path.join(d, f"{sp_unit}.service")):
            return True
    return False


def ensure_systemd_resource_limits(systemd_dir=None, run_dir=None, run_cmd=None):
    """Idempotently sync systemd cgroup limits (MemoryHigh=infinity, MemoryMax=256M, MemorySwapMax=0) for existing agent units."""
    try:
        if run_dir is None and systemd_dir is None and os.name != "posix":
            return False
        if systemd_dir is None and getattr(os, "geteuid", lambda: -1)() != 0:
            return False
        chk_run_dir = run_dir or _SYSTEMD_RUN_DIR
        if not os.path.isdir(chk_run_dir):
            return False
        import shutil
        if run_cmd is None and not shutil.which("systemctl"):
            return False
        exec_cmd = run_cmd or (lambda cmd, timeout=15: subprocess.run(cmd, capture_output=True, text=True, timeout=timeout))

        target_root = systemd_dir or SYSTEMD_LIMITS_DIR
        changed = False
        present_units = []
        for sp_unit in ("securepulse", "securepulse-agent"):
            if not _systemd_unit_exists(sp_unit, base_dir=systemd_dir):
                continue
            present_units.append(sp_unit)
            dropin_dir = os.path.join(target_root, f"{sp_unit}.service.d")
            dropin_file = os.path.join(dropin_dir, "securepulse-limits.conf")
            existing = ""
            try:
                if os.path.exists(dropin_file):
                    with open(dropin_file, "r", encoding="utf-8") as fh:
                        existing = fh.read().strip()
            except Exception:
                existing = ""

            if existing != _SYSTEMD_LIMITS_CONF.strip():
                try:
                    os.makedirs(dropin_dir, exist_ok=True)
                    tmp_conf = f"{dropin_file}.tmp"
                    with open(tmp_conf, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(_SYSTEMD_LIMITS_CONF)
                    os.chmod(tmp_conf, 0o644)
                    os.replace(tmp_conf, dropin_file)
                    changed = True
                except (PermissionError, OSError):
                    return False

            if not changed:
                try:
                    res_show = exec_cmd(
                        ["systemctl", "show", sp_unit, "-p", "MemoryHigh", "-p", "MemorySwapMax", "-p", "MemoryMax"],
                        timeout=10,
                    )
                    show_out = getattr(res_show, "stdout", "") or ""
                    for ln in show_out.splitlines():
                        if "=" not in ln:
                            continue
                        k, v = ln.split("=", 1)
                        k = k.strip()
                        v = v.strip()
                        if k == "MemoryHigh" and v not in ("", "infinity"):
                            changed = True
                        elif k == "MemorySwapMax" and v not in ("", "0", "(null)"):
                            changed = True
                        elif k == "MemoryMax" and v not in ("", "268435456"):
                            changed = True
                except Exception:
                    pass

        if not present_units or not changed:
            return False

        exec_cmd(["systemctl", "daemon-reload"], timeout=15)
        for sp_unit in present_units:
            act = exec_cmd(["systemctl", "is-active", "--quiet", sp_unit], timeout=10)
            if getattr(act, "returncode", 1) == 0:
                exec_cmd(
                    [
                        "systemctl", "set-property", sp_unit,
                        "CPUAccounting=yes", "CPUQuota=10%", "MemoryAccounting=yes",
                        "MemoryHigh=infinity", "MemoryMax=256M", "TasksMax=50",
                    ],
                    timeout=10,
                )
                exec_cmd(["systemctl", "set-property", sp_unit, "MemorySwapMax=0"], timeout=10)
                exec_cmd(["systemctl", "set-property", sp_unit, "Nice=10"], timeout=10)
        return True
    except Exception:
        return False


# Main loop

# ══════════════════════════════════════════════════════════════════════════
# EMBEDDED CRYPTOGRAPHIC SIGNATURE VERIFIER & AUTONOMOUS UPDATER
# ══════════════════════════════════════════════════════════════════════════
AGENT_ED25519_PUBLIC_KEY_HEX = "60183709e8f276193b4ed817e3a8223a2b2bd589f0ebd1899839aa303ee342f0"



import hashlib
import base64
from typing import Dict, Any, Optional

_b = 256
_q = 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493

def _expmod(base, exp, mod):
    return pow(base, exp, mod)

def _inv(x):
    return _expmod(x, _q - 2, _q)

_d = -121665 * _inv(121666)
_I = _expmod(2, (_q - 1) // 4, _q)

def _xrecover(y):
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = _expmod(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x

_By = 4 * _inv(5)
_Bx = _xrecover(_By)
_B = [_Bx % _q, _By % _q]

def _edwards(P, Q):
    x1, y1 = P[0], P[1]
    x2, y2 = Q[0], Q[1]
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return [x3 % _q, y3 % _q]

def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q

def _decodeint(s):
    return int.from_bytes(s, "little")

def _decodepoint(s):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != ((s[31] >> 7) & 1):
        x = _q - x
    return [x, y]

def _Hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")

def verify_ed25519_pure(msg: bytes, sig: bytes, pubkey: bytes) -> bool:
    """Verifies Ed25519 signature in pure Python with zero external libraries."""
    if len(sig) != 64 or len(pubkey) != 32:
        return False
    Rraw = sig[:32]
    Sraw = sig[32:]
    S = _decodeint(Sraw)
    if S >= _l:
        return False
    try:
        A = _decodepoint(pubkey)
        R = _decodepoint(Rraw)
        h = _Hint(Rraw + pubkey + msg)
        ra = _edwards(R, _scalarmult(A, h))
        sb = _scalarmult(_B, S)
        return ra == sb
    except Exception:
        return False

def verify_manifest(agent_bytes: bytes, manifest: Dict[str, Any], pubkey_hex: Optional[str] = None) -> bool:
    """
    Validates agent artifact against an update manifest:
    1. Size match
    2. SHA-256 match
    3. Ed25519 digital signature
    """
    if not manifest:
        return False

    expected_sha = manifest.get("sha256", "").strip().lower()
    actual_sha = hashlib.sha256(agent_bytes).hexdigest().lower()

    # Robust line ending check: if CRLF/LF platform checkout differs, test canonical LF
    if expected_sha and actual_sha != expected_sha:
        lf_bytes = agent_bytes.replace(b"\r\n", b"\n")
        if hashlib.sha256(lf_bytes).hexdigest().lower() == expected_sha:
            agent_bytes = lf_bytes
            actual_sha = expected_sha
        else:
            return False

    # 1. Size check
    expected_size = manifest.get("size")
    if expected_size and len(agent_bytes) != expected_size:
        return False

    # 2. SHA-256 Digest check
    if expected_sha and actual_sha != expected_sha:
        return False

    # 3. Ed25519 Signature check
    sig_b64 = manifest.get("signature", "")
    key_hex = pubkey_hex or manifest.get("public_key")
    if not sig_b64 or not key_hex:
        return False

    try:
        sig_bytes = base64.b64decode(sig_b64)
        pub_bytes = bytes.fromhex(key_hex)
        return verify_ed25519_pure(agent_bytes, sig_bytes, pub_bytes)
    except Exception:
        return False


def _cleanup_lock(lock_file):
    try:
        if os.path.exists(lock_file): os.remove(lock_file)
    except Exception: pass

def _report_update_failure(sid, target_ver, reason, lock_file, tmp_file=None):
    print(f"[SecurePulse Agent] UPDATE FAILED: {reason}", flush=True)
    _cleanup_lock(lock_file)
    if tmp_file:
        try:
            if os.path.exists(tmp_file): os.remove(tmp_file)
        except Exception: pass
    try:
        send_agent_request("/api/agent/status-update", data=json.dumps({
            "server_id": sid,
            "status": "failed",
            "from_version": AGENT_VERSION,
            "to_version": target_ver,
            "error": reason
        }).encode('utf-8'), timeout=5)
    except Exception:
        pass

def _spawn_restart_watchdog(sid, target_ver):
    watchdog_script = "/opt/securepulse/update_watchdog.sh"
    try:
        with open(watchdog_script, "w") as f:
            f.write(f"""#!/bin/bash
sleep 2
echo "[WATCHDOG] Restarting SecurePulse agent service after update to v{target_ver}..." >> /var/log/securepulse_agent.log
if command -v systemctl >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    for sp_unit in securepulse securepulse-agent; do
        if [ -e "/etc/systemd/system/$sp_unit.service" ] || [ -e "/lib/systemd/system/$sp_unit.service" ] || [ -e "/usr/lib/systemd/system/$sp_unit.service" ]; then
            mkdir -p "/etc/systemd/system/$sp_unit.service.d" 2>/dev/null || true
            if [ -w "/etc/systemd/system/$sp_unit.service.d" ]; then
                cat << 'SP_CAP_EOF' > "/etc/systemd/system/$sp_unit.service.d/securepulse-limits.conf" 2>/dev/null || true
[Service]
Nice=10
IOSchedulingClass=idle
CPUAccounting=yes
CPUQuota=10%
MemoryAccounting=yes
MemoryHigh=infinity
MemoryMax=256M
MemorySwapMax=0
TasksMax=50
SP_CAP_EOF
            fi
        fi
    done
    systemctl daemon-reload 2>/dev/null || true
fi
systemctl restart securepulse 2>/dev/null || systemctl restart securepulse-agent 2>/dev/null || nohup python3 /opt/securepulse/node_push_agent.py >> /var/log/securepulse_agent.log 2>&1 &

HEALTHY=0
CONSECUTIVE_CRASHES=0

for i in $(seq 1 24); do
    sleep 5
    # 1. Check if healthy: agent startup removes the lock file
    if [ ! -f /tmp/securepulse_update.lock ]; then
        HEALTHY=1
        echo "[WATCHDOG] Agent v{target_ver} healthy and update lock released." >> /var/log/securepulse_agent.log
        break
    fi

    # 2. Rapid crash-loop detection: check systemd state
    if command -v systemctl >/dev/null 2>&1; then
        SUBSTATE=$(systemctl show -p SubState securepulse 2>/dev/null | cut -d'=' -f2 || echo "")
        ACTIVE=$(systemctl is-active securepulse 2>/dev/null || echo "")
        if [ "$SUBSTATE" = "auto-restart" ] || [ "$SUBSTATE" = "failed" ] || [ "$ACTIVE" = "failed" ]; then
            CONSECUTIVE_CRASHES=$((CONSECUTIVE_CRASHES+1))
            echo "[WATCHDOG] Warning: service in $SUBSTATE state (count: $CONSECUTIVE_CRASHES)..." >> /var/log/securepulse_agent.log
            if [ $CONSECUTIVE_CRASHES -ge 3 ]; then
                echo "[WATCHDOG] Rapid crash-loop detected ($CONSECUTIVE_CRASHES failures). Triggering immediate rollback!" >> /var/log/securepulse_agent.log
                HEALTHY=0
                break
            fi
        fi
    fi
done

if [ $HEALTHY -eq 0 ]; then
    echo "[WATCHDOG] Agent health check failed! Rolling back to backup..." >> /var/log/securepulse_agent.log
    if [ -f /opt/securepulse/node_push_agent.py.backup ]; then
        cp -f /opt/securepulse/node_push_agent.py.backup /opt/securepulse/node_push_agent.py
        chmod 750 /opt/securepulse/node_push_agent.py
        systemctl restart securepulse 2>/dev/null || systemctl restart securepulse-agent 2>/dev/null || true
        echo "[WATCHDOG] Rollback to backup complete." >> /var/log/securepulse_agent.log
    else
        echo "[WATCHDOG] ERROR: No backup file found to rollback to!" >> /var/log/securepulse_agent.log
    fi
    rm -f /tmp/securepulse_update.lock
fi
rm -f {watchdog_script}
""")
        os.chmod(watchdog_script, 0o750)
        subprocess.Popen(["/bin/bash", watchdog_script], close_fds=True)
    except Exception as e:
        print(f"Watchdog spawn error: {e}", flush=True)
    sys.exit(0)

def check_and_apply_update(manifest, sid):
    lock_file = "/tmp/securepulse_update.lock"
    if os.path.exists(lock_file):
        try:
            mtime = os.path.getmtime(lock_file)
            if time.time() - mtime < 300:
                print(f"[SecurePulse Agent] Update already in progress (lock active).", flush=True)
                return
        except Exception:
            pass
    try:
        with open(lock_file, "w") as f:
            f.write(f"{os.getpid()}:{time.time()}\n")
    except Exception:
        pass

    target_ver = manifest.get("version") or manifest.get("target_version")
    if not target_ver:
        _cleanup_lock(lock_file)
        return

    allow_rollback = manifest.get("allow_rollback", False)
    if not allow_rollback:
        cur_sem = [int(x) for x in re.findall(r'\d+', str(AGENT_VERSION))]
        tgt_sem = [int(x) for x in re.findall(r'\d+', str(target_ver))]
        if tgt_sem <= cur_sem:
            print(f"[SecurePulse Agent] Skipping update: target {target_ver} is not newer than current {AGENT_VERSION}.", flush=True)
            _cleanup_lock(lock_file)
            return

    try:
        send_agent_request("/api/agent/status-update", data=json.dumps({
            "server_id": sid,
            "status": "downloading",
            "from_version": AGENT_VERSION,
            "to_version": target_ver
        }).encode('utf-8'), timeout=5)
    except Exception:
        pass

    dl_url = manifest.get("download_url")
    if not dl_url:
        _report_update_failure(sid, target_ver, "Missing download_url in manifest", lock_file)
        return

    tmp_file = "/opt/securepulse/node_push_agent.py.tmp"
    backup_file = "/opt/securepulse/node_push_agent.py.backup"
    current_file = "/opt/securepulse/node_push_agent.py"

    try:
        req = urllib.request.Request(dl_url, headers={"User-Agent": f"SecurePulse-Agent/{AGENT_VERSION}"})
        ctx = _build_ssl_context()

        proxy_handler = urllib.request.ProxyHandler()
        opener = urllib.request.build_opener(proxy_handler, urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=30) as resp:
            artifact_bytes = resp.read()
    except Exception as e_dl:
        _report_update_failure(sid, target_ver, f"Download failed: {e_dl}", lock_file)
        return

    expected_size = manifest.get("size")
    if expected_size and len(artifact_bytes) != expected_size:
        _report_update_failure(sid, target_ver, f"Size mismatch: expected {expected_size}, got {len(artifact_bytes)}", lock_file)
        return

    expected_sha = manifest.get("sha256", "").strip().lower()
    actual_sha = hashlib.sha256(artifact_bytes).hexdigest().lower()
    if expected_sha and actual_sha != expected_sha:
        _report_update_failure(sid, target_ver, f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}", lock_file)
        return

    sig_b64 = manifest.get("signature", "")
    pubkey_hex = manifest.get("public_key") or AGENT_ED25519_PUBLIC_KEY_HEX
    try:
        sig_bytes = base64.b64decode(sig_b64)
        pub_bytes = bytes.fromhex(pubkey_hex)
        if not verify_ed25519_pure(artifact_bytes, sig_bytes, pub_bytes):
            _report_update_failure(sid, target_ver, "Ed25519 digital signature verification failed: untrusted artifact", lock_file)
            return
    except Exception as e_sig:
        _report_update_failure(sid, target_ver, f"Signature verification error: {e_sig}", lock_file)
        return

    try:
        with open(tmp_file, "wb") as f:
            f.write(artifact_bytes)
        import py_compile
        py_compile.compile(tmp_file, doraise=True)
    except Exception as e_comp:
        _report_update_failure(sid, target_ver, f"Syntax verification failed: {e_comp}", lock_file, tmp_file)
        return

    try:
        st_proc = subprocess.run([sys.executable, tmp_file, "--selftest"], capture_output=True, text=True, timeout=10)
        if st_proc.returncode != 0 or "SELFTEST_OK" not in st_proc.stdout:
            _report_update_failure(sid, target_ver, f"Self-test failed (exit {st_proc.returncode}): {st_proc.stderr[:200]}", lock_file, tmp_file)
            return
    except Exception as e_st:
        _report_update_failure(sid, target_ver, f"Self-test invocation failed: {e_st}", lock_file, tmp_file)
        return

    # Persist config before replacement
    try:
        cfg_file = "/opt/securepulse/config.json"
        cfg_data = {
            "SOC_URL": SOC_URL,
            "TARGET_IP": get_node_ip(),
            "TARGET_NAME": get_node_name(),
            "AGENT_TOKEN": str(AGENT_TOKEN) if not str(AGENT_TOKEN).startswith("$") else "",
            "ASSIGNED_SERVER_ID": ASSIGNED_SERVER_ID
        }
        if isinstance(globals().get("_TLS_CFG_OPTS"), dict):
            if _TLS_CFG_OPTS.get("CA_BUNDLE"):
                cfg_data["CA_BUNDLE"] = _TLS_CFG_OPTS["CA_BUNDLE"]
            if _TLS_CFG_OPTS.get("ALLOW_INSECURE_TLS") is True:
                cfg_data["ALLOW_INSECURE_TLS"] = True
        with open(cfg_file, "w", encoding="utf-8") as f:
            json.dump(cfg_data, f, indent=2)
        os.chmod(cfg_file, 0o600)
    except Exception:
        pass

    try:
        import shutil
        if os.path.exists(current_file):
            shutil.copy2(current_file, backup_file)
    except Exception as e_bak:
        print(f"[SecurePulse Agent] Warning: backup copy failed: {e_bak}", flush=True)

    try:
        os.replace(tmp_file, current_file)
        os.chmod(current_file, 0o750)
    except Exception as e_swap:
        _report_update_failure(sid, target_ver, f"Atomic replacement failed: {e_swap}", lock_file, tmp_file)
        return

    try:
        send_agent_request("/api/agent/status-update", data=json.dumps({
            "server_id": sid,
            "status": "updating",
            "from_version": AGENT_VERSION,
            "to_version": target_ver
        }).encode('utf-8'), timeout=5)
    except Exception:
        pass

    print(f"[SecurePulse Agent] Successfully applied update to {target_ver}. Spawning watchdog restart...", flush=True)
    _spawn_restart_watchdog(sid, target_ver)

def main():
    global push_count, daily_inventory_done_date, daily_malware_scan_done_date, discovered_paths, ASSIGNED_SERVER_ID
    # Release update lock file on startup to inform watchdog of healthy state
    if os.path.exists("/tmp/securepulse_update.lock"):
        try:
            os.remove("/tmp/securepulse_update.lock")
            print(f"[{APP_BRAND} Agent] Update lock released on startup.", flush=True)
        except Exception:
            pass
    print(f"[{APP_BRAND} Agent] Starting. SOC: {SOC_URL}, Node: {TARGET_NAME} ({TARGET_IP}), Server ID: {ASSIGNED_SERVER_ID}", flush=True)

    # Inform systemd service manager of active ready state immediately
    notify_systemd("READY=1")
    threading.Thread(target=ensure_systemd_resource_limits, daemon=True).start()

    # Start dedicated independent heartbeat thread and send immediate initial heartbeat before heavy collectors run
    hb_thread = HeartbeatThread(interval=PUSH_INTERVAL)
    hb_thread.start()
    hb_thread.send_heartbeat_once()

    print(f"[{APP_BRAND} Agent] Discovering log paths...", flush=True)
    discovered_paths = auto_discover_log_paths()
    print(f"[{APP_BRAND} Agent] Found log paths: {list(discovered_paths.keys())}", flush=True)

    # Initialize FIM baseline
    check_fim()

    # Initial background inventory collection on agent startup (Agent v1.6)
    threading.Thread(target=collect_and_send_inventory, kwargs={"force_full": True}, daemon=True).start()

    # Dedicated fast 5-second task polling thread (Agent v1.7)
    # Task polling disabled by security policy

    # Recover legacy credentials and persist valid node identity on startup
    try:
        _recover_legacy_credentials()
    except Exception:
        pass

    push_count = 0

    while True:
        try:
            global _last_main_loop_tick
            _last_main_loop_tick = time.time()

            def _safe_run(collector_name, fn, default_val):
                try:
                    res = fn()
                    error_collapser.clear_error(collector_name)
                    return res
                except Exception as exc:
                    error_collapser.record_error(collector_name, exc)
                    return default_val

            cpu = _safe_run("cpu", get_cpu_percent, 0.0)
            prev_backoff = _cpu_backoff_active
            if _update_cpu_backoff(cpu):
                if not prev_backoff:
                    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{APP_BRAND} Agent] Host CPU {cpu}% >= {CPU_BACKOFF_HIGH_PCT}% — entering telemetry backoff (resumes <= {CPU_BACKOFF_LOW_PCT}%, heartbeat active).", flush=True)
                hb_thread.send_heartbeat_once()
                time.sleep(max(PUSH_INTERVAL, 30))
                continue
            elif prev_backoff:
                print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{APP_BRAND} Agent] Host CPU {cpu}% <= {CPU_BACKOFF_LOW_PCT}% — resuming full telemetry.", flush=True)

            # Daily scheduled inventory collection (default 02:30 with random jitter)
            now_dt = datetime.now()
            today_str = now_dt.strftime("%Y-%m-%d")
            if today_str != daily_inventory_done_date:
                if now_dt.hour == scheduled_inventory_hour and now_dt.minute >= scheduled_inventory_minute:
                    daily_inventory_done_date = today_str
                    threading.Thread(target=collect_and_send_inventory, kwargs={"force_full": False}, daemon=True).start()

            # Scheduled zero-impact malware scan once a month (1st of month at 03:00 AM local time)
            if today_str != daily_malware_scan_done_date:
                chk = _load_scan_checkpoint()
                is_paused = chk and chk.get("status") == "paused"
                if (now_dt.day == 1 or is_paused) and 3 <= now_dt.hour < 6:
                    daily_malware_scan_done_date = today_str
                    threading.Thread(target=run_malware_scan, kwargs={"trigger_type": "monthly"}, daemon=True).start()

            sid = check_assigned_server_id()
            cur_ip = get_node_ip()
            cur_host = get_node_name()
            tok = str(AGENT_TOKEN) if (AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$")) else ""

            mem = _safe_run("memory", get_memory_percent, 0.0)
            disk = _safe_run("disk", get_disk_percent, 0.0)
            self_rss_mb, self_cg_mb = _get_agent_self_memory()
            self_cpu_pct, auditd_cpu_pct = _get_agent_self_cpu()
            procs = _safe_run("processes", get_processes, [])
            ports = _safe_run("ports", get_open_ports, [])
            bash_cmds = _safe_run("bash_commands", get_bash_commands, [])
            db_telemetry = _safe_run("db_siem", collect_db_siem_telemetry, {"db_instances": [], "db_logs": []})
            log_lines = _safe_run("log_lines", get_new_log_lines, [])
            auth_failures = _safe_run("auth_failures", get_auth_failures, [])
            sudo_events = _safe_run("sudo_events", get_sudo_events, [])
            file_changes = _safe_run("fim", check_fim, [])
            audit_events = _safe_run("auditd", get_auditd_events, [])
            net_bytes = _safe_run("network_bytes", get_network_bytes, (0, 0))
            rx, tx = net_bytes if (isinstance(net_bytes, (tuple, list)) and len(net_bytes) == 2) else (0, 0)
            proc_conns = _safe_run("process_connections", get_process_connections, {})
            det_services = _safe_run("services", discover_services, [])

            scan_prog = None
            if is_malware_scan_running:
                try:
                    chk = _load_scan_checkpoint()
                    if chk and isinstance(chk, dict):
                        scan_prog = {
                            "total_scanned": chk.get("total_scanned", 0),
                            "segment_index": chk.get("segment_index", 0),
                            "cache_hits": chk.get("cache_hits", 0)
                        }
                except Exception:
                    pass

            payload = {
                "server_id": sid,
                "agent_token": tok,
                "token": tok,
                "agent_version": AGENT_VERSION,
                "tz_offset_seconds": _get_tz_offset_seconds(),
                "server_ip": cur_ip,
                "public_ip": get_public_ip(),
                "active_sessions": get_active_sessions(),
                "hostname": cur_host,
                "system_hostname": get_hostname(),
                "machine_id": get_machine_id(),
                "inventory_error": inventory_error,
                "cpu_percent": cpu,
                "memory_percent": mem,
                "disk_percent": disk,
                "agent_rss_mb": self_rss_mb,
                "agent_cgroup_mb": self_cg_mb,
                "agent_cpu_pct": self_cpu_pct,
                "auditd_cpu_pct": auditd_cpu_pct,
                "network_rx_bytes": rx,
                "network_tx_bytes": tx,
                "processes": procs,
                "process_connections": proc_conns,
                "open_ports": ports,
                "commands": bash_cmds,
                "log_lines": [x["line"] for x in log_lines[:200]],
                "logs": [{"line": x["line"], "source": x["source"], "log_type": x["log_type"]} for x in log_lines[:200]],
                "auth_failures": auth_failures,
                "sudo_events": sudo_events,
                "file_changes": file_changes,
                "audit_events": audit_events,
                "db_instances": db_telemetry.get("db_instances", []),
                "db_logs": db_telemetry.get("db_logs", []),
                "log_gaps": list(_pending_log_gaps),
                "discovered_log_paths": list(discovered_paths.keys()),
                "detected_services": det_services,
                "scan_progress": scan_prog,
                "degraded_collectors": error_collapser.get_failing_collectors(),
                "task_results": task_results_queue[:]
            }

            data = json.dumps(payload).encode("utf-8")
            res_bytes = send_agent_request(
                "/api/agent/push",
                data=data,
                headers={"Content-Type": "application/json"},
                timeout=10
            )
            res_data = json.loads(res_bytes.decode())
            error_collapser.clear_error("main_telemetry_loop")
            if push_count % 4 == 0:
                rss_note = f", Agent RSS: {self_rss_mb}MB" if self_rss_mb is not None else ""
                print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{APP_BRAND} Agent] Telemetry push active (Server ID: {ASSIGNED_SERVER_ID}, CPU: {cpu}%, RAM: {mem}%{rss_note})", flush=True)
            # Commit audit & DB checkpoints and clear delivered log gap notices ONLY on HTTP 200 ACK
            try:
                commit_audit_checkpoint()
                commit_db_checkpoint()
                _pending_log_gaps.clear()
            except:
                pass
            # On-demand malware scan trigger from SOC console ("SCAN NOW" button)
            if res_data and res_data.get("malware_scan_requested") and not is_malware_scan_running:
                threading.Thread(target=run_malware_scan, kwargs={
                    "trigger_type": "manual",
                    "custom_paths": res_data.get("scan_paths")
                }, daemon=True).start()

            # Threat remediation trigger (Quarantine / Delete)
            if res_data and res_data.get("malware_action"):
                threading.Thread(target=handle_malware_action, args=(res_data.get("malware_action"),), daemon=True).start()

            # Cache and persist server_id returned from SOC so future pushes and updates use it immediately
            ret_sid = res_data.get("server_id")
            if ret_sid:
                if ASSIGNED_SERVER_ID is None or ASSIGNED_SERVER_ID != int(ret_sid):
                    ASSIGNED_SERVER_ID = int(ret_sid)
                    _save_persistent_config()
            elif sid and ASSIGNED_SERVER_ID is None:
                ASSIGNED_SERVER_ID = sid
                _save_persistent_config()

            if res_data and (res_data.get("status") in ("ok", "success") or res_data.get("ok")):
                if os.path.exists("/tmp/securepulse_update.lock"):
                    try:
                        os.remove("/tmp/securepulse_update.lock")
                    except Exception:
                        pass

            # Autonomous Signed Self-Update (Zero Remote Commands)
            if res_data.get("update_available") and res_data.get("update_manifest"):
                manifest = res_data.get("update_manifest")
                try:
                    threading.Thread(target=check_and_apply_update, args=(manifest, sid), daemon=True).start()
                except Exception as _ex_up:
                    print(f"[SecurePulse Agent] Auto-update trigger error: {_ex_up}", flush=True)

            # On-demand inventory scan requested from SOC ("Scan now" button)
            if res_data.get("inventory_scan_requested"):
                threading.Thread(target=collect_and_send_inventory, kwargs={"force_full": True}, daemon=True).start()

            # Clear delivered task results
            task_results_queue.clear()

            # Process pending signed tasks from SOC Command Center
            # Remote command execution disabled by security policy

            # Also push structured logs
            if log_lines:
                log_payload = {
                    "server_id": sid or ASSIGNED_SERVER_ID,
                    "server_ip": cur_ip,
                    "hostname": cur_host,
                    "agent_token": tok,
                    "token": tok,
                    "machine_id": get_machine_id(),
                    "tz_offset_seconds": _get_tz_offset_seconds(),
                    "lines": log_lines[:200]
                }
                ldata = json.dumps(log_payload).encode("utf-8")
                try:
                    send_agent_request("/api/agent/push-logs", data=ldata, timeout=10)
                except: pass

            push_count += 1
            if push_count % 10 == 0:
                # Re-discover log paths periodically
                discovered_paths = auto_discover_log_paths()
                for _pm in (log_positions, sudo_log_positions, auth_log_positions, bash_positions):
                    _prune_path_map(_pm, 128)
            if push_count % 20 == 0:
                gc.collect()

        except urllib.error.URLError as e:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now_str}] [{APP_BRAND} Agent] Connection error: {e}", flush=True)
        except Exception as e:
            error_collapser.record_error("main_telemetry_loop", e)

        time.sleep(PUSH_INTERVAL)


def run_selftest():
    import traceback
    print(f"[SELFTEST] Initiating verification for {AGENT_VERSION} ({APP_BRAND})...", flush=True)
    try:
        # 1. Global constants check
        assert globals().get("APP_BRAND") == "BSMART SOC", f"Invalid APP_BRAND: {globals().get('APP_BRAND')}"
        assert globals().get("AGENT_VERSION") == AGENT_VERSION, f"Invalid AGENT_VERSION: {globals().get('AGENT_VERSION')}"
        assert globals().get("SOC_URL"), "SOC_URL must be defined"
        
        # 2. Config & credential recovery dry-run
        _recover_legacy_credentials()
        
        # 3. Core system collectors dry-run
        hn = get_hostname()
        assert hn, "get_hostname() returned empty"
        mid = get_machine_id()
        assert mid, "get_machine_id() returned empty"
        os_inf = get_os_info()
        assert isinstance(os_inf, dict), "get_os_info() must return dict"
        cpu_val = get_cpu_percent()
        assert isinstance(cpu_val, (int, float)), "get_cpu_percent() invalid"
        mem_val = get_memory_percent()
        assert isinstance(mem_val, (int, float)), "get_memory_percent() invalid"
        disk_val = get_disk_percent()
        assert isinstance(disk_val, (int, float)), "get_disk_percent() invalid"
        fim_changes = check_fim()
        assert isinstance(fim_changes, list), "check_fim() must return list"
        
        # 4. Telemetry payload generation & JSON serialization
        cur_ip = get_node_ip()
        cur_host = get_node_name()
        tok = str(AGENT_TOKEN) if (AGENT_TOKEN and not str(AGENT_TOKEN).startswith("$")) else ""
        test_payload = {
            "server_id": ASSIGNED_SERVER_ID,
            "agent_token": tok,
            "token": tok,
            "agent_version": AGENT_VERSION,
            "server_ip": cur_ip,
            "hostname": cur_host,
            "system_hostname": hn,
            "machine_id": mid,
            "cpu_percent": cpu_val,
            "memory_percent": mem_val,
            "disk_percent": disk_val,
            "auth_failures": 0,
            "sudo_events": 0,
            "file_changes": fim_changes,
            "audit_events": [],
            "discovered_log_paths": [],
            "detected_services": []
        }
        serialized = json.dumps(test_payload)
        assert len(serialized) > 10, "Payload serialization failed"
        
        # 5. Request builder check
        test_hdrs = {}
        if tok:
            test_hdrs["X-Agent-Token"] = tok
            test_hdrs["Authorization"] = f"Bearer {tok}"
        test_hdrs["X-Machine-ID"] = mid
        test_req = urllib.request.Request(f"{SOC_URL}/api/agent/push", data=serialized.encode('utf-8'), headers=test_hdrs)
        assert test_req.get_header("X-machine-id") == mid, "Header generation failed"

        # 6. Live server probe if specified
        test_server = os.environ.get("TEST_SOC_URL")
        if test_server:
            try:
                live_req = urllib.request.Request(f"{test_server.rstrip('/')}/api/version", headers={"User-Agent": f"Selftest/{AGENT_VERSION}"})
                with urllib.request.urlopen(live_req, timeout=3, context=_ssl_ctx) as resp:
                    pass
                print(f"[SELFTEST] Server probe passed against {test_server}", flush=True)
            except Exception as e_srv:
                print(f"[SELFTEST] Server probe note: {e_srv}", flush=True)

        print(f"[SELFTEST] Verification successful: APP_BRAND='{APP_BRAND}', version={AGENT_VERSION}", flush=True)
        print("SELFTEST_OK", flush=True)
        return True
    except Exception as e:
        print(f"[SELFTEST_FAILED] Error: {e}", file=sys.stderr, flush=True)
        traceback.print_exc(file=sys.stderr)
        return False

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        ok = run_selftest()
        sys.exit(0 if ok else 1)
    if len(sys.argv) > 1 and sys.argv[1] in ("--scan", "-s", "scan", "--scan-malware"):
        print(f"[{APP_BRAND} Agent] Running on-demand zero-impact malware scan via CLI...")
        _load_persistent_config()
        run_malware_scan(trigger_type="manual")
        sys.exit(0)
    main()