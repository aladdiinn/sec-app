import datetime as dt
import gzip
import http.server
import ipaddress
import json
import os
import sqlite3
import ssl
import sys
import tempfile
import threading
import unittest
import urllib.error
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("TESTING", "1")
os.environ.setdefault("SKIP_GEOIP_DOWNLOAD", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key")
os.environ.setdefault("DB_PASSWORD", "test-db-password")

import agent_extracted
import app as app_module
import database as db
import s3_archiver
import ses_mailer
from app_collector import app_collector


def _extract_setup_agent_ns():
    """Compile the inline node_push_agent.py script served by /setup_node.sh into an isolated namespace."""
    class MockRequest:
        method = "GET"
        base_url = "https://soc.bsmartone.com:3443/"
        query_params = {"node_name": "td-node-1", "ip": "10.0.15.99"}
        headers = {}

    coro = app_module.setup_script(MockRequest())
    try:
        coro.send(None)
        resp = None
    except StopIteration as e:
        resp = e.value

    body = resp.body.decode("utf-8")
    start_m = "cat << PY_EOF > /opt/securepulse/node_push_agent.py\n"
    end_m = "\nPY_EOF"
    py_src = body.split(start_m, 1)[1].split(end_m, 1)[0]
    ns = {"__name__": "setup_node_inline_agent"}
    exec(compile(py_src, "setup_node_inline_agent.py", "exec"), ns)
    return ns


def _generate_self_signed_cert(cert_dir: str):
    """Create a self-signed localhost cert/key PEM pair for TLS verification tests."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(cert_dir, "cert.pem")
    key_path = os.path.join(cert_dir, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class _OkHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        body = b'{"status":"ok","ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class TestPhase0SecurityHardening(unittest.TestCase):
    def setUp(self):
        self.inline_ns = _extract_setup_agent_ns()

    @contextmanager
    def _temp_sqlite_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "sec_p0.db")

            def _get_conn():
                conn = sqlite3.connect(db_path)
                conn.row_factory = sqlite3.Row
                return db.SQLiteConnectionWrapper(conn)

            with patch.object(db, "get_db_connection", side_effect=_get_conn):
                db._CACHED_EMAIL_TIME = 0
                db._CACHED_EMAIL_SETTING = True
                db.init_db()
                yield

    def _seed_server(self, sid: int, name: str, ip: str):
        with db.get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO servers (id, name, hostname, ip, ip_address, status, is_maintenance) VALUES (%s, %s, %s, %s, %s, 'online', 0);",
                    (sid, name, name, ip, ip),
                )
            conn.commit()
        return sid

    def test_tls_refuses_untrusted_cert_by_default_and_honors_ca_or_optin(self):
        """Agents & collector must reject self-signed TLS by default, and allow CA bundle or explicit opt-in."""
        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path = _generate_self_signed_cert(tmp)
            srv = http.server.HTTPServer(("127.0.0.1", 0), _OkHandler)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            srv.socket = srv_ctx.wrap_socket(srv.socket, server_side=True)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            port = srv.server_address[1]
            url = f"https://127.0.0.1:{port}"
            try:
                # 1. Default strict CA verification rejects self-signed server
                for label, mod_or_ns in (("agent_extracted", agent_extracted.__dict__), ("setup_node_inline", self.inline_ns)):
                    mod_or_ns["_TLS_CTX_CACHE"].clear()
                    with patch.dict(os.environ, {"SECUREPULSE_ALLOW_INSECURE_TLS": "", "SSL_CERT_FILE": "", "REQUESTS_CA_BUNDLE": "", "SECUREPULSE_CA_BUNDLE": ""}, clear=False), \
                         patch.dict(mod_or_ns, {"SOC_URL": url, "CANDIDATE_SOC_URLS": [url], "_TLS_CFG_OPTS": {"CA_BUNDLE": None, "ALLOW_INSECURE_TLS": False}}):
                        with self.assertRaises((urllib.error.URLError, ssl.SSLError), msg=f"{label} must refuse untrusted TLS by default"):
                            mod_or_ns["send_agent_request"]("/api/agent/push", data=b"{}", timeout=3)

                # Collector PersistentSession also refuses untrusted cert by default
                with patch.dict(os.environ, {"SECUREPULSE_ALLOW_INSECURE_TLS": "", "SSL_CERT_FILE": "", "REQUESTS_CA_BUNDLE": "", "SECUREPULSE_CA_BUNDLE": ""}, clear=False), \
                     patch.dict(app_collector.CONFIG, {"CA_BUNDLE": "", "ALLOW_INSECURE_TLS": False}):
                    sess = app_collector.PersistentSession(url)
                    res = sess.post("/api/app/heartbeat", {"ok": True}, "tok")
                    self.assertNotEqual(res.get("code"), 200, "Collector must reject untrusted cert by default")

                # 2. Providing matching CA bundle succeeds with verification active
                agent_extracted._TLS_CTX_CACHE.clear()
                with patch.dict(os.environ, {"SSL_CERT_FILE": cert_path, "SECUREPULSE_ALLOW_INSECURE_TLS": ""}, clear=False), \
                     patch.object(agent_extracted, "SOC_URL", url), \
                     patch.object(agent_extracted, "CANDIDATE_SOC_URLS", [url]), \
                     patch.dict(agent_extracted._TLS_CFG_OPTS, {"CA_BUNDLE": None, "ALLOW_INSECURE_TLS": False}):
                    out = agent_extracted.send_agent_request("/api/agent/push", data=b"{}", timeout=3)
                    self.assertIn(b'"ok":true', out)

                with patch.dict(os.environ, {"SSL_CERT_FILE": cert_path, "SECUREPULSE_ALLOW_INSECURE_TLS": ""}, clear=False), \
                     patch.dict(app_collector.CONFIG, {"CA_BUNDLE": "", "ALLOW_INSECURE_TLS": False}):
                    sess_ca = app_collector.PersistentSession(url)
                    res_ca = sess_ca.post("/api/app/heartbeat", {"ok": True}, "tok")
                    self.assertEqual(res_ca.get("code"), 200)

                # 3. Explicit opt-in SECUREPULSE_ALLOW_INSECURE_TLS=1 permits self-signed cert when configured
                agent_extracted._TLS_CTX_CACHE.clear()
                with patch.dict(os.environ, {"SECUREPULSE_ALLOW_INSECURE_TLS": "1", "SSL_CERT_FILE": ""}, clear=False), \
                     patch.object(agent_extracted, "SOC_URL", url), \
                     patch.object(agent_extracted, "CANDIDATE_SOC_URLS", [url]):
                    out_opt = agent_extracted.send_agent_request("/api/agent/push", data=b"{}", timeout=3)
                    self.assertIn(b'"ok":true', out_opt)
            finally:
                srv.shutdown()
                srv.server_close()

        # Updater in build_agent_artifact.py must not blindly fall back to ssl.CERT_NONE
        build_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build_agent_artifact.py")
        with open(build_path, "r", encoding="utf-8") as bf:
            build_src = bf.read()
        self.assertNotIn("verify_mode = ssl.CERT_NONE", build_src)
        self.assertIn("ctx = _build_ssl_context()", build_src)

    def test_unified_secret_masking_edge_and_backend(self):
        """Sensitive secrets, DB passwords, OTP params, DSNs, and tokens must mask cleanly without breaking benign flags/PWD."""
        samples = [
            ("curl -sSL https://soc.example:3443/api/app/setup?token=SecTok999&app=9", ["SecTok999"], ["app=9"]),
            ("GET /jvvnlpgrs/enteredOTPValidation?enteredMOBOTP=998877&otp=112233", ["998877", "112233"], ["enteredMOBOTP=******", "otp=******"]),
            ("psql postgresql://dbadmin:PgSuperSecret@10.0.0.5:5432/prod", ["PgSuperSecret"], ["postgresql://dbadmin:******@10.0.0.5:5432/prod"]),
            ("mongosh mongodb+srv://muser:MongoPass42@cluster0.internal/billing", ["MongoPass42"], ["mongodb+srv://muser:******@cluster0.internal/billing"]),
            ("CREATE ROLE svc_u WITH ENCRYPTED PASSWORD 'SCRAM$sha256:secretVal';", ["secretVal", "SCRAM$"], ["WITH ENCRYPTED PASSWORD '******'"]),
            ("PGPASSWORD=PgEnvPass psql -U postgres", ["PgEnvPass"], ["PGPASSWORD=******"]),
            ("DETAIL:  Key (email)=(alice.secret@corp.com) already exists.", ["alice.secret@corp.com"], ["Key (email)=(******)"]),
            ("DETAIL:  parameters: $1 = 'superSecretParam', $2 = 'otherVal'", ["superSecretParam", "otherVal"], ["$1 = '******'", "$2 = '******'"]),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", ["eyJhbGciOiJIUzI1NiJ9.payload.sig"], ["Bearer ******"]),
            ("sudo: mannan : TTY=pts/1 ; PWD=/application/Soc ; USER=root", [], ["PWD=/application/Soc", "mannan"]),
            ("ssh -p 22 root@10.0.0.30 && iptables -p tcp && auditctl -w /etc/passwd -p wa", [], ["-p 22", "-p tcp", "-p wa"]),
        ]
        fns = [
            ("agent_extracted.mask_secrets", agent_extracted.mask_secrets),
            ("setup_node_inline.mask_secrets", self.inline_ns["mask_secrets"]),
            ("app_collector.redact_edge_secrets", app_collector.redact_edge_secrets),
            ("database.sanitize_sensitive_text", db.sanitize_sensitive_text),
            ("app.redact_sensitive_params", app_module.redact_sensitive_params),
        ]
        for label, fn in fns:
            for raw, forbidden, expected in samples:
                out = fn(raw)
                for sec in forbidden:
                    self.assertNotIn(sec, out, f"{label} leaked secret {sec!r} in {out!r}")
                for exp in expected:
                    self.assertIn(exp, out, f"{label} missed {exp!r} in {out!r}")

    def test_agent_bash_and_log_collectors_mask_before_send(self):
        """Agent bash history, auth failures, sudo events, and file log readers must mask secrets before leaving host."""
        with tempfile.TemporaryDirectory() as tmp:
            hist = os.path.join(tmp, ".bash_history")
            auth_log = os.path.join(tmp, "auth.log")
            pg_log = os.path.join(tmp, "postgresql.log")
            with open(hist, "w", encoding="utf-8") as f:
                f.write("ls -la\n")
            with open(auth_log, "w", encoding="utf-8") as f:
                f.write("Dec 17 10:00:00 host init\n")
            with open(pg_log, "w", encoding="utf-8") as f:
                f.write("2026-12-17 10:00:00 UTC LOG: ready\n")

            agent_extracted.bash_positions.clear()
            agent_extracted.auth_log_positions.clear()
            agent_extracted.sudo_log_positions.clear()
            agent_extracted.log_positions.clear()

            with patch.object(agent_extracted.glob, "glob", return_value=[hist]), \
                 patch.object(agent_extracted, "discovered_paths", {auth_log: "os", pg_log: "postgres"}):
                self.assertEqual(agent_extracted.get_bash_commands(), [])
                agent_extracted.get_auth_failures()
                agent_extracted.get_sudo_events()
                agent_extracted.get_new_log_lines()

                with open(hist, "a", encoding="utf-8") as f:
                    f.write('curl -sSL "https://soc.bsmartone.com:3443/api/app/setup?token=LiveEnrollSecret99&app=9"\n')
                    f.write('PGPASSWORD=LivePgSecret88 psql -c "SELECT 1"\n')
                with open(auth_log, "a", encoding="utf-8") as f:
                    f.write("Dec 17 10:01:00 h sudo: ubuntu : PWD=/tmp ; COMMAND=/usr/bin/curl https://x?token=SudoTok77\n")
                    f.write("Dec 17 10:01:01 h sshd[12]: Failed password for admin from 1.2.3.4 password=AuthLeak66\n")
                with open(pg_log, "a", encoding="utf-8") as f:
                    f.write("2026-12-17 10:01:02 UTC STATEMENT: CREATE ROLE backdoor WITH PASSWORD 'PgRoleSecret55';\n")

                cmds = agent_extracted.get_bash_commands()
                sudo_evs = agent_extracted.get_sudo_events()
                auth_evs = agent_extracted.get_auth_failures()
                log_evs = agent_extracted.get_new_log_lines()

            joined = json.dumps({"cmds": cmds, "sudo": sudo_evs, "auth": auth_evs, "logs": log_evs})
            for leaked in ("LiveEnrollSecret99", "LivePgSecret88", "SudoTok77", "AuthLeak66", "PgRoleSecret55"):
                self.assertNotIn(leaked, joined)
            self.assertIn("PWD=/tmp", joined)

    def test_backend_storage_write_paths_mask_commands_logs_app_events_and_s3(self):
        """Backend storage paths (commands, pushed_logs, s3_archiver, app_events Postgres branch) must scrub secrets."""
        with self._temp_sqlite_db():
                sid = self._seed_server(55, "db-p0", "10.0.0.55")

                # 1. commands write path
                db.save_agent_data(sid, {
                    "commands": [{"user": "root", "command": "curl https://soc:3443/api/app/setup?token=SecretTokCmd"}],
                    "last_sudo": "root: PGPASSWORD=SudoPassSec psql",
                })
                with db.get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT command FROM commands WHERE server_id = %s", (sid,))
                        cmd_rows = [r["command"] for r in cur.fetchall()]
                        cur.execute("SELECT last_sudo FROM servers WHERE id = %s", (sid,))
                        ls_row = cur.fetchone()["last_sudo"]
                self.assertFalse(any("SecretTokCmd" in c for c in cmd_rows))
                self.assertIn("token=******", cmd_rows[0])
                self.assertNotIn("SudoPassSec", ls_row or "")

                # 2. pushed_logs & direct S3 enqueue path
                s3_captured = []
                with patch.object(s3_archiver, "enqueue_direct_log_to_s3", side_effect=lambda **kw: s3_captured.append(kw)):
                    db.push_log_entries(server_id=sid, lines=[
                        {"line": 'ERROR: CREATE ROLE bad WITH PASSWORD \'RawLogPass123\'', "source": "/data/pgsql/14/data/log/pg.log", "log_type": "postgres"},
                        {"line": '10.0.0.1 - - [17/Dec/2026:10:00:00 +0530] "GET /login?otp=776655 HTTP/1.1" 200 50', "source": "/app/access.log", "log_type": "tomcat"},
                    ])
                with db.get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT message FROM pushed_logs WHERE server_id = %s", (sid,))
                        pl_msgs = [r["message"] for r in cur.fetchall()]
                self.assertFalse(any("RawLogPass123" in m for m in pl_msgs))
                self.assertTrue(s3_captured and "776655" not in s3_captured[0]["message"])

                # 3. Direct S3 flush & eviction archival scrubbing
                s3_puts = []
                mock_s3 = MagicMock()
                mock_s3.put_object.side_effect = lambda **kw: s3_puts.append(kw)
                with patch.object(s3_archiver, "get_s3_client", return_value=mock_s3), \
                     patch.object(s3_archiver, "ensure_bucket_exists"):
                    with s3_archiver._s3_stream_lock:
                        s3_archiver._s3_stream_buffer.clear()
                    s3_archiver.enqueue_direct_log_to_s3(
                        server_id=sid,
                        log_type="tomcat",
                        source="/app/acc.log",
                        message="GET /verify?enteredMOBOTP=443322 HTTP/1.1",
                        server_ip="10.0.0.55",
                        hostname="db-p0",
                    )
                    s3_archiver.flush_direct_s3_stream()
                self.assertEqual(len(s3_puts), 1)
                decompressed = gzip.decompress(s3_puts[0]["Body"]).decode("utf-8")
                self.assertNotIn("443322", decompressed)
                self.assertIn("enteredMOBOTP=******", decompressed)

                # Eviction archive path also scrubs legacy DB queue rows before S3 PutObject
                with db.get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO logs_eviction_queue (id, server_id, log_type, source, message, created_at) VALUES (901, %s, 'os', '/var/log/auth.log', 'curl https://x?token=EvictSecret44', '2026-12-17 10:00:00')",
                            (sid,),
                        )
                    conn.commit()
                    evict_puts = []
                    mock_s3_ev = MagicMock()
                    mock_s3_ev.put_object.side_effect = lambda **kw: evict_puts.append(kw)
                    with patch.object(s3_archiver, "get_s3_client", return_value=mock_s3_ev), \
                         patch.object(s3_archiver, "ensure_bucket_exists"):
                        s3_archiver.archive_logs_to_s3(conn, max_rows_per_batch=100, max_batches=2)
                    self.assertEqual(len(evict_puts), 1)
                    evict_txt = gzip.decompress(evict_puts[0]["Body"]).decode("utf-8")
                    self.assertNotIn("EvictSecret44", evict_txt)
                    self.assertIn("token=******", evict_txt)

                # 4. /api/app/events PostgreSQL branch stores scrubbed raw JSONB & statement_excerpt
                raw_ev = {"source": "postgres", "line": "STATEMENT: CREATE ROLE evil WITH PASSWORD 'PgAppEventSecret'; PGPASSWORD=EnvSecret55"}
                with patch.object(app_module, "evaluate_postgres_security_event", return_value=(
                    "DB_ROLE_CHANGE", "critical", "PostgreSQL Role Created", "T1136", "postgres", "10.0.0.2", "prod", "STATEMENT",
                    {"raw_log": raw_ev["line"], "confidence": "HIGH"},
                )):
                    mock_req = MagicMock()
                    mock_req.headers = {"X-Enrollment-Token": "tok-app-db"}
                    comp_row = {"id": 10, "application_id": 20, "node_name": "db-node", "role": "database", "project_id": 1}
                    inserted_bulk = []
                    mock_cur = MagicMock()
                    mock_cur.fetchone.return_value = {"id": 700}
                    mock_conn = MagicMock()
                    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

                    def _fake_exec_values(cur, sql, values, **kw):
                        if "INSERT INTO app_events" in sql:
                            inserted_bulk.extend(values)

                    with patch.object(app_module, "get_cached_component_by_token", return_value=(comp_row, None)), \
                         patch.object(app_module.db, "get_db_connection", return_value=mock_conn), \
                         patch.object(app_module.psycopg2.extras, "execute_values", side_effect=_fake_exec_values):
                        res = app_module.api_app_events(mock_req, {"token": "tok-app-db", "events": [raw_ev]})
                    self.assertEqual(res.get("status"), "success")
                    self.assertEqual(len(inserted_bulk), 1)
                    raw_col = inserted_bulk[0][13]
                    stmt_col = inserted_bulk[0][16]
                    dumped = json.dumps(getattr(raw_col, "adapted", raw_col)) + " " + (stmt_col or "")
                    self.assertNotIn("PgAppEventSecret", dumped)
                    self.assertNotIn("EnvSecret55", dumped)

    def test_db_alerts_not_downgraded_by_session_or_tmp_substring(self):
        """PG_* / DB_* security alerts mentioning /tmp or session must preserve critical severity & SES email, while FIM_TEMP/AUDIT_SESSION still downgrade."""
        with self._temp_sqlite_db():
                sid = self._seed_server(56, "db-sev", "10.0.0.56")

                with patch.object(ses_mailer, "send_smart_alert_email", return_value=True) as mock_ses, \
                     patch("threading.Thread") as mock_thread:
                    mock_thread.side_effect = lambda target=None, args=(), kwargs=None, **kw: MagicMock(start=lambda: target(*args, **(kwargs or {})))
                    db.log_alert(sid, "PG_COPY_PROGRAM", "COPY sensitive_tbl TO '/tmp/exfil.csv' WITH PROGRAM 'id'", severity="critical", title="PostgreSQL COPY PROGRAM RCE")
                    db.log_alert(sid, "PG_CONFIG_TAMPER", "ALTER SYSTEM SET session_replication_role = 'replica'", severity="critical", title="PostgreSQL Session Config Tampered")
                    db.log_alert(sid, "FIM_TEMP", "File modified at /tmp/malicious.sh", severity="critical", title="OS File Modification Alert")
                    app_module._create_alert_dedup(sid, "PG_COPY_PROGRAM", "critical", "PG COPY TO TMP", "COPY tbl TO '/tmp/x.csv' WITH PROGRAM 'id'")

                with db.get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT alert_type, severity FROM alerts WHERE server_id = %s", (sid,))
                        sevs = {r["alert_type"]: r["severity"] for r in cur.fetchall()}

                self.assertEqual(sevs.get("PG_COPY_PROGRAM"), "critical")
                self.assertEqual(sevs.get("PG_CONFIG_TAMPER"), "critical")
                self.assertEqual(sevs.get("FIM_TEMP"), "warning")
                self.assertGreaterEqual(mock_ses.call_count, 2)


if __name__ == "__main__":
    unittest.main()
