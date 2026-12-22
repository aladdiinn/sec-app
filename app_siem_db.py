import os
import logging
import threading
from datetime import datetime, timezone, timedelta
import psycopg2
import psycopg2.extras

logger = logging.getLogger("security_monitor.app_siem_db")

import re

def _siem_ensure_cols(conn, cur, table_name: str, columns: list, schema_snapshot=None):
    """Add missing columns only when not already present in schema_snapshot metadata."""
    tbl_low = table_name.lower()
    existing_cols = schema_snapshot.get("columns", {}) if isinstance(schema_snapshot, dict) else {}
    for col, col_type in columns:
        col_low = col.lower()
        if schema_snapshot is not None and (tbl_low, col_low) in existing_cols:
            continue
        try:
            cur.execute(f"ALTER TABLE {table_name} ADD COLUMN IF NOT EXISTS {col} {col_type};")
            conn.commit()
            if schema_snapshot is not None:
                existing_cols[(tbl_low, col_low)] = {}
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass


def _siem_ensure_indexes(conn, cur, statements: list, schema_snapshot=None):
    """Create indexes only when missing from schema_snapshot['indexes']."""
    existing_idxs = schema_snapshot.get("indexes", set()) if isinstance(schema_snapshot, dict) else None
    idx_pat = re.compile(r'CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?("?)([A-Za-z_][A-Za-z0-9_]*)\1', re.IGNORECASE)
    for stmt in statements:
        m = idx_pat.search(stmt)
        idx_name = m.group(2).lower() if m else ""
        if existing_idxs is not None and idx_name and idx_name in existing_idxs:
            continue
        try:
            cur.execute(stmt)
            conn.commit()
            if existing_idxs is not None and idx_name:
                existing_idxs.add(idx_name)
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass


def init_app_siem_schema(conn, schema_snapshot=None):
    """
    Additive & Idempotent initialization of Application SIEM tables,
    partitioned app_events table, composite indexes, and helper functions.
    Safe to run repeatedly without acquiring redundant table locks.
    """
    if not conn:
        logger.warning("No database connection provided to init_app_siem_schema.")
        return False

    existing_tables = schema_snapshot.get("tables", set()) if isinstance(schema_snapshot, dict) else None

    with conn.cursor() as cur:
        # 1. applications table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS applications (
                id SERIAL PRIMARY KEY,
                name VARCHAR(255) NOT NULL UNIQUE,
                primary_url VARCHAR(512) NOT NULL,
                environment VARCHAR(50) DEFAULT 'Production',
                description TEXT,
                status VARCHAR(50) DEFAULT 'WAITING',
                project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
                settings JSONB DEFAULT '{}'::jsonb,
                created_by VARCHAR(100),
                created_at TIMESTAMPTZ DEFAULT NOW(),
                updated_at TIMESTAMPTZ DEFAULT NOW()
            );
        """)

        # Idempotent column check for applications
        _siem_ensure_cols(conn, cur, "applications", [
            ("environment", "VARCHAR(50) DEFAULT 'Production'"),
            ("description", "TEXT"),
            ("status", "VARCHAR(50) DEFAULT 'WAITING'"),
            ("project_id", "INTEGER REFERENCES projects(id) ON DELETE SET NULL"),
            ("settings", "JSONB DEFAULT '{}'::jsonb"),
            ("created_by", "VARCHAR(100)"),
            ("created_at", "TIMESTAMPTZ DEFAULT NOW()"),
            ("updated_at", "TIMESTAMPTZ DEFAULT NOW()"),
            ("is_read", "BOOLEAN DEFAULT FALSE"),
            ("read_at", "TIMESTAMPTZ"),
            ("open_high_events", "INTEGER DEFAULT 0"),
            ("open_critical_events", "INTEGER DEFAULT 0"),
            ("open_security_events_cnt", "INTEGER DEFAULT 0")
        ], schema_snapshot=schema_snapshot)

        # 2. application_components table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS application_components (
                id SERIAL PRIMARY KEY,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                role VARCHAR(50) NOT NULL,
                node_name VARCHAR(255) NOT NULL,
                node_ip VARCHAR(100) NOT NULL,
                machine_id VARCHAR(128),
                linked_server_id INTEGER REFERENCES servers(id) ON DELETE SET NULL,
                token_hash VARCHAR(128) NOT NULL UNIQUE,
                enrollment_token VARCHAR(128),
                enrollment_expires_at TIMESTAMPTZ,
                collector_version VARCHAR(50),
                status VARCHAR(50) DEFAULT 'WAITING',
                last_seen TIMESTAMPTZ,
                last_event_at TIMESTAMPTZ,
                config_readiness JSONB DEFAULT '{}'::jsonb,
                drops_counter BIGINT DEFAULT 0,
                events_counter BIGINT DEFAULT 0,
                clock_offset_ms INTEGER DEFAULT 0,
                enabled BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
        """)

        _siem_ensure_cols(conn, cur, "application_components", [
            ("machine_id", "VARCHAR(128)"),
            ("linked_server_id", "INTEGER REFERENCES servers(id) ON DELETE SET NULL"),
            ("enrollment_token", "VARCHAR(128)"),
            ("enrollment_expires_at", "TIMESTAMPTZ"),
            ("collector_version", "VARCHAR(50)"),
            ("status", "VARCHAR(50) DEFAULT 'WAITING'"),
            ("last_seen", "TIMESTAMPTZ"),
            ("last_event_at", "TIMESTAMPTZ"),
            ("config_readiness", "JSONB DEFAULT '{}'::jsonb"),
            ("drops_counter", "BIGINT DEFAULT 0"),
            ("events_counter", "BIGINT DEFAULT 0"),
            ("clock_offset_ms", "INTEGER DEFAULT 0"),
            ("enabled", "BOOLEAN DEFAULT TRUE"),
            ("target_port", "VARCHAR(20)"),
            ("target_db_name", "VARCHAR(100)"),
            ("last_heartbeat", "TIMESTAMPTZ"),
            ("monitored_files", "JSONB DEFAULT '[]'::jsonb")
        ], schema_snapshot=schema_snapshot)

        # 3. app_events table (Partitioned by Day)
        if existing_tables is None or "app_events" not in existing_tables:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS app_events (
                    id BIGSERIAL,
                    event_time TIMESTAMPTZ NOT NULL,
                    received_time TIMESTAMPTZ DEFAULT NOW(),
                    application_id INTEGER NOT NULL,
                    component_id INTEGER NOT NULL,
                    node VARCHAR(255),
                    source_type VARCHAR(50),
                    event_type VARCHAR(50) NOT NULL,
                    client_ip VARCHAR(100),
                    is_trusted_proxy BOOLEAN DEFAULT FALSE,
                    raw_client_ip VARCHAR(100),
                    user_name VARCHAR(255),
                    user_role VARCHAR(100),
                    session_hash VARCHAR(64),
                    method VARCHAR(16),
                    url_path TEXT,
                    query_masked TEXT,
                    status_code INTEGER,
                    bytes_sent BIGINT,
                    duration_ms INTEGER,
                    user_agent TEXT,
                    db_user VARCHAR(100),
                    db_name VARCHAR(100),
                    db_object TEXT,
                    statement_excerpt TEXT,
                    severity VARCHAR(30) DEFAULT 'info',
                    parse_status VARCHAR(30) DEFAULT 'parsed',
                    dedup_key VARCHAR(128),
                    status VARCHAR(50) DEFAULT 'open',
                    closed_by VARCHAR(100),
                    closed_at TIMESTAMPTZ,
                    closed_note TEXT,
                    raw JSONB,
                    PRIMARY KEY (id, event_time)
                ) PARTITION BY RANGE (event_time);
            """)

        # Create default partition for events falling outside specific day ranges
        if existing_tables is None or "app_events_default" not in existing_tables:
            try:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS app_events_default
                    PARTITION OF app_events DEFAULT;
                """)
            except Exception as e_def:
                logger.debug(f"Partition default creation note: {e_def}")

        # Ensure rolling daily partitions exist ahead of time
        now_dt = datetime.now(timezone.utc)
        created_parts = ensure_upcoming_app_events_partitions(
            conn, days_ahead=30, days_back=7, existing_tables=existing_tables, cur=cur
        )
        if created_parts and existing_tables is not None:
            for offset in range(-7, 31):
                day_start = (now_dt + timedelta(days=offset)).replace(hour=0, minute=0, second=0, microsecond=0)
                existing_tables.add(f"app_events_y{day_start.strftime('%Y_m%m_d%d')}".lower())

        # Idempotent column check for app_events (MUST RUN BEFORE INDEX CREATION)
        _siem_ensure_cols(conn, cur, "app_events", [
            ("status", "VARCHAR(50) DEFAULT 'open'"),
            ("closed_by", "VARCHAR(100)"),
            ("closed_at", "TIMESTAMPTZ"),
            ("closed_note", "TEXT"),
            ("evidence_data", "JSONB DEFAULT '{}'::jsonb"),
            ("confidence", "VARCHAR(16) DEFAULT 'MEDIUM'"),
            ("verdict", "VARCHAR(32) DEFAULT 'unreviewed'"),
            ("verdict_reason", "TEXT"),
            ("verdict_by", "VARCHAR(100)"),
            ("verdict_at", "TIMESTAMPTZ")
        ], schema_snapshot=schema_snapshot)

        # Indexes on partitioned table
        _siem_ensure_indexes(conn, cur, [
            "CREATE INDEX IF NOT EXISTS idx_app_events_app_time ON app_events (application_id, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_ip ON app_events (application_id, client_ip, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_user ON app_events (application_id, user_name, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_session ON app_events (application_id, session_hash, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_type ON app_events (application_id, event_type, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_sev ON app_events (application_id, severity, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_comp_time ON app_events (component_id, event_time DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_dedup ON app_events (dedup_key);",
            "CREATE INDEX IF NOT EXISTS idx_app_events_status ON app_events (application_id, status);",
            "CREATE INDEX IF NOT EXISTS idx_app_incidents_app_stat ON app_incidents (application_id, status, severity);"
        ], schema_snapshot=schema_snapshot)

        # 4. app_rules table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS app_rules (
                id SERIAL PRIMARY KEY,
                name VARCHAR(255) NOT NULL UNIQUE,
                description TEXT,
                rule_type VARCHAR(50) NOT NULL,
                severity VARCHAR(30) NOT NULL,
                mitre_technique_id VARCHAR(50),
                mitre_tactic VARCHAR(100),
                enabled BOOLEAN DEFAULT TRUE,
                application_id INTEGER REFERENCES applications(id) ON DELETE CASCADE,
                threshold INTEGER DEFAULT 1,
                window_seconds INTEGER DEFAULT 60,
                conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
                required_data VARCHAR(100),
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
        """)

        # 5. app_incidents & app_incident_events
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS app_incidents (
                    id SERIAL PRIMARY KEY,
                    application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                    title VARCHAR(255) NOT NULL,
                    attacker_key VARCHAR(255) NOT NULL,
                    attacker_type VARCHAR(50) DEFAULT 'ip',
                    client_ip VARCHAR(100),
                    user_name VARCHAR(255),
                    session_hash VARCHAR(64),
                    severity VARCHAR(30) NOT NULL,
                    status VARCHAR(50) DEFAULT 'Open',
                    first_event_at TIMESTAMPTZ NOT NULL,
                    last_event_at TIMESTAMPTZ NOT NULL,
                    events_count INTEGER DEFAULT 1,
                    stages_count INTEGER DEFAULT 1,
                    mitre_tactics JSONB DEFAULT '[]'::jsonb,
                    owner VARCHAR(100),
                    notes TEXT,
                    closed_by VARCHAR(100),
                    closed_at TIMESTAMPTZ,
                    closed_note TEXT,
                    audit_id INTEGER,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                );
            """)
            conn.commit()
        except Exception:
            conn.rollback()

        _siem_ensure_cols(conn, cur, "app_incidents", [
            ("closed_by", "VARCHAR(100)"),
            ("closed_at", "TIMESTAMPTZ"),
            ("closed_note", "TEXT")
        ], schema_snapshot=schema_snapshot)

        _siem_ensure_indexes(conn, cur, [
            "CREATE INDEX IF NOT EXISTS idx_app_incidents_app ON app_incidents (application_id, last_event_at DESC);",
            "CREATE INDEX IF NOT EXISTS idx_app_incidents_status ON app_incidents (application_id, status);",
            "CREATE INDEX IF NOT EXISTS idx_app_incidents_attacker ON app_incidents (application_id, attacker_key, status);"
        ], schema_snapshot=schema_snapshot)

        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS app_user_status (
                    id SERIAL PRIMARY KEY,
                    application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                    identifier VARCHAR(255) NOT NULL,
                    status VARCHAR(50) DEFAULT 'open',
                    closed_by VARCHAR(100),
                    closed_at TIMESTAMPTZ,
                    closed_note TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    updated_at TIMESTAMPTZ DEFAULT NOW(),
                    UNIQUE (application_id, identifier)
                );
                CREATE INDEX IF NOT EXISTS idx_app_user_status_app ON app_user_status (application_id, identifier);
                CREATE INDEX IF NOT EXISTS idx_app_user_status_status ON app_user_status (application_id, status);
            """)
            conn.commit()
        except Exception:
            conn.rollback()

        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS app_incident_events (
                    id SERIAL PRIMARY KEY,
                    incident_id INTEGER NOT NULL REFERENCES app_incidents(id) ON DELETE CASCADE,
                    event_time TIMESTAMPTZ NOT NULL,
                    node_name VARCHAR(255) NOT NULL,
                    role VARCHAR(50) NOT NULL,
                    rule_name VARCHAR(255) NOT NULL,
                    mitre_technique VARCHAR(50),
                    step_summary TEXT NOT NULL,
                    raw_event_id BIGINT,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_app_inc_events_inc ON app_incident_events (incident_id, event_time ASC);
            """)
            conn.commit()
        except Exception:
            conn.rollback()

        # 6. app_suppressions
        cur.execute("""
            CREATE TABLE IF NOT EXISTS app_suppressions (
                id SERIAL PRIMARY KEY,
                application_id INTEGER REFERENCES applications(id) ON DELETE CASCADE,
                rule_id INTEGER REFERENCES app_rules(id) ON DELETE CASCADE,
                rule_name VARCHAR(255),
                target_pattern TEXT NOT NULL,
                source_ip VARCHAR(64) DEFAULT '',
                is_global BOOLEAN DEFAULT FALSE,
                reason TEXT NOT NULL,
                expires_at TIMESTAMPTZ,
                created_by VARCHAR(100),
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
        """)

        # 7. app_baselines
        cur.execute("""
            CREATE TABLE IF NOT EXISTS app_baselines (
                id SERIAL PRIMARY KEY,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                baseline_type VARCHAR(50) NOT NULL,
                metric_name VARCHAR(100) NOT NULL,
                stats JSONB NOT NULL DEFAULT '{}'::jsonb,
                learning_complete BOOLEAN DEFAULT FALSE,
                updated_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE (application_id, baseline_type, metric_name)
            );
        """)

        # 8. project_apps link table
        cur.execute("""
            CREATE TABLE IF NOT EXISTS project_apps (
                id SERIAL PRIMARY KEY,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                assigned_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE (project_id, application_id)
            );
        """)

        # 9. app_users_synced table (Identity & Privilege state)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS app_users_synced (
                id SERIAL PRIMARY KEY,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                username VARCHAR(255) NOT NULL,
                role VARCHAR(100),
                is_enabled BOOLEAN DEFAULT TRUE,
                created_at_db TIMESTAMPTZ,
                last_login_db TIMESTAMPTZ,
                first_seen_in_soc TIMESTAMPTZ DEFAULT NOW(),
                last_seen_in_soc TIMESTAMPTZ,
                observed_tier VARCHAR(50) DEFAULT 'PUBLIC',
                flags JSONB DEFAULT '[]'::jsonb,
                UNIQUE (application_id, username)
            );

            CREATE INDEX IF NOT EXISTS idx_app_users_app_user ON app_users_synced (application_id, username);
        """)

        # 10. Starter Application Rules
        starter_rules = [
            ("Brute Force on Login URL", "Detects high volume of failed login attempts targeting the login URL.", "threshold", "critical", "T1110", "Credential Access", 10, 60, {"event_type": "auth_failure"}, "needs login_url"),
            ("Password Spraying", "Multiple distinct usernames targeted from a single IP address.", "threshold", "critical", "T1110.003", "Credential Access", 5, 120, {"event_type": "auth_failure", "group_by": "client_ip", "distinct": "user_name"}, None),
            ("Credential Stuffing", "High rate of login attempts using various IPs targeting specific accounts.", "threshold", "critical", "T1110.004", "Credential Access", 10, 300, {"event_type": "auth_failure", "group_by": "user_name", "distinct": "client_ip"}, None),
            ("Login Success After Failures", "Successful login immediately following multiple failed authentication attempts from the same source.", "sequence", "high", "T1078", "Defense Evasion", 1, 180, {"seq": ["auth_failure", "auth_success"]}, None),
            ("Unknown User Authentication", "Successful authentication for a username not present in the synced users catalog.", "identity", "critical", "T1078.001", "Persistence", 1, 60, {"flag": "UNKNOWN_USER"}, "needs users table"),
            ("Disabled or Deleted Account Activity", "Authentication or session activity from an account flagged as inactive, deleted, or disabled.", "identity", "critical", "T1078.003", "Persistence", 1, 60, {"flag": "DISABLED_ACCOUNT"}, "needs users table"),
            ("Privilege Tier Violation", "User accessing a RESTRICTED area without having the required role or observed authorization.", "identity", "high", "T1068", "Privilege Escalation", 1, 60, {"tier": "RESTRICTED"}, "needs privilege tiers"),
            ("Single Session Multi-IP Concurrency", "A single session token hash used concurrently from two distinct geographic IP addresses.", "pattern", "high", "T1539", "Credential Access", 2, 300, {"group_by": "session_hash", "distinct": "client_ip"}, None),
            ("SQL Injection Attack Pattern", "Detected common SQL injection syntax and signatures in URL path, query parameter, or headers.", "pattern", "critical", "T1190", "Initial Access", 1, 60, {"pattern": "sqli"}, None),
            ("Cross-Site Scripting (XSS)", "Detected script injection markers (<script>, javascript:, onerror=) in web request parameters.", "pattern", "high", "T1190", "Initial Access", 1, 60, {"pattern": "xss"}, None),
            ("Path Traversal Attempt", "Detected directory traversal sequence (../, %2e%2e) attempting unauthorized file system access.", "pattern", "critical", "T1083", "Discovery", 1, 60, {"pattern": "traversal"}, None),
            ("Log4Shell / JNDI Injection", "Detected JNDI lookup strings (${jndi:ldap, ${jndi:rmi) in request payload or headers.", "pattern", "critical", "T1190", "Initial Access", 1, 60, {"pattern": "jndi"}, None),
            ("Web Shell Upload & Execution", "File upload endpoint access immediately followed by a request to a newly created script (.jsp, .war).", "sequence", "critical", "T1505.003", "Persistence", 1, 120, {"seq": ["file_upload", "jsp_exec"]}, None),
            ("Database Role / Privilege Change", "ALTER ROLE, GRANT, or CREATE ROLE executed directly in the database.", "pattern", "critical", "T1098", "Persistence", 1, 60, {"event_type": "db_role_change"}, "needs pgaudit"),
            ("Unauthorized DDL Execution", "DROP TABLE, TRUNCATE, or ALTER TABLE executed outside designated maintenance windows.", "pattern", "critical", "T1485", "Impact", 1, 60, {"event_type": "db_ddl"}, "needs pgaudit"),
            ("Direct Users Table Tampering", "Modification (INSERT/UPDATE/DELETE) on the users or credentials table by an unapproved database user.", "pattern", "critical", "T1565.001", "Impact", 1, 60, {"event_type": "db_write", "target": "users_table"}, "needs pgaudit"),
            ("Mass Data Exfiltration / COPY TO", "Database COPY TO statement or exceptionally high row count export detected.", "threshold", "critical", "T1005", "Exfiltration", 1, 60, {"event_type": "db_read", "operation": "COPY_TO"}, "needs pgaudit"),
            ("Component Silent / Deadman Alert", "Collector has ceased sending heartbeats or telemetry for over 10 minutes.", "absence", "high", "T1562.001", "Defense Evasion", 1, 600, {"absence_seconds": 600}, None)
        ]

        for r_name, r_desc, r_type, r_sev, r_mitre_id, r_mitre_tac, r_thresh, r_win, r_cond, r_req in starter_rules:
            try:
                cur.execute("""
                    INSERT INTO app_rules (name, description, rule_type, severity, mitre_technique_id, mitre_tactic, threshold, window_seconds, conditions, required_data, enabled)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE)
                    ON CONFLICT (name) DO NOTHING;
                """, (r_name, r_desc, r_type, r_sev, r_mitre_id, r_mitre_tac, r_thresh, r_win, psycopg2.extras.Json(r_cond), r_req))
            except Exception:
                pass

            # Reset unintended maintenance mode on applications so they alert and appear properly
        try:
            cur.execute("""
                UPDATE applications 
                SET status = 'ACTIVE', 
                    settings = CASE 
                        WHEN settings ? 'maintenance_mode' THEN settings - 'maintenance_mode' 
                        ELSE settings 
                    END
                WHERE status = 'MAINT' OR (settings ? 'maintenance_mode' AND (settings->>'maintenance_mode')::boolean = TRUE);
            """)
        except Exception:
            pass

        # 6. app_detection_allowlists & rule_feedback
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS app_detection_allowlists (
                    id SERIAL PRIMARY KEY,
                    application_id INTEGER REFERENCES applications(id) ON DELETE CASCADE,
                    pattern_type VARCHAR(50) NOT NULL,
                    pattern_value TEXT NOT NULL,
                    owner VARCHAR(100),
                    reason TEXT NOT NULL,
                    expires_at TIMESTAMPTZ,
                    hit_count INTEGER DEFAULT 0,
                    last_hit_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                CREATE TABLE IF NOT EXISTS rule_feedback (
                    id SERIAL PRIMARY KEY,
                    rule_name VARCHAR(255) NOT NULL,
                    target_type VARCHAR(32) NOT NULL,
                    target_id INTEGER NOT NULL,
                    verdict VARCHAR(32) NOT NULL,
                    reason TEXT NOT NULL,
                    analyst_user VARCHAR(100) NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
            """)
            conn.commit()
        except Exception:
            conn.rollback()

        _siem_ensure_cols(conn, cur, "app_detection_allowlists", [
            ("hit_count", "INTEGER DEFAULT 0"),
            ("last_hit_at", "TIMESTAMPTZ"),
            ("expires_at", "TIMESTAMPTZ"),
        ], schema_snapshot=schema_snapshot)
    logger.info("Application SIEM database schema initialized successfully.")
    if os.environ.get("TESTING") != "1" and hasattr(conn, "info"):
        start_app_threat_backfill_async()

    return True


_APP_THREAT_BACKFILL_LOCK = threading.Lock()
_APP_THREAT_BACKFILL_STARTED = False


def increment_application_threat_counts(conn, app_id: int, crit_cnt: int = 0, high_cnt: int = 0, sec_cnt: int = 0):
    """Atomically increment cached open threat counters on applications without scanning app_events."""
    if not conn or not app_id or (crit_cnt <= 0 and high_cnt <= 0 and sec_cnt <= 0):
        return
    has_pg = hasattr(conn, "info")
    with conn.cursor() as cur:
        try:
            if has_pg:
                cur.execute("SAVEPOINT sp_app_threat_cnt;")
            cur.execute("""
                UPDATE applications
                SET open_critical_events = COALESCE(open_critical_events, 0) + %s,
                    open_high_events = COALESCE(open_high_events, 0) + %s,
                    open_security_events_cnt = COALESCE(open_security_events_cnt, 0) + %s
                WHERE id = %s;
            """, (int(crit_cnt), int(high_cnt), int(sec_cnt), int(app_id)))
            if has_pg:
                cur.execute("RELEASE SAVEPOINT sp_app_threat_cnt;")
        except Exception:
            if has_pg:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_app_threat_cnt;")
                except Exception:
                    pass


def refresh_application_threat_counts(conn, app_id: int = None, timeout_ms: int = 2500):
    """
    Recompute cached open security event counters on applications using exact lowercase
    severity equality (leveraging idx_app_events_sev) over the last 7 days.
    Safe for per-app event close/reopen and background startup backfill.
    """
    if not conn:
        return
    is_pg = hasattr(conn, "info")
    try:
        with conn.cursor() as cur:
            if app_id is not None:
                app_ids = [int(app_id)]
            else:
                cur.execute("SELECT id FROM applications ORDER BY id ASC;")
                app_ids = [int(r["id"] if isinstance(r, dict) else r[0]) for r in (cur.fetchall() or [])]

            for aid in app_ids:
                try:
                    if is_pg and timeout_ms:
                        cur.execute(f"SET LOCAL statement_timeout = '{int(timeout_ms)}ms';")
                    cur.execute("""
                        SELECT
                            COUNT(*) FILTER (WHERE severity = 'critical') AS crit_cnt,
                            COUNT(*) FILTER (WHERE severity = 'high') AS high_cnt,
                            COUNT(*) AS sec_cnt
                        FROM app_events
                        WHERE application_id = %s
                          AND event_time >= NOW() - INTERVAL '7 days'
                          AND severity IN ('critical', 'high', 'medium')
                          AND (status IS NULL OR status = 'open' OR status = '');
                    """, (aid,))
                    row = cur.fetchone() or {}
                    crit_c = int((row.get("crit_cnt") if isinstance(row, dict) else row[0]) or 0)
                    high_c = int((row.get("high_cnt") if isinstance(row, dict) else row[1]) or 0)
                    sec_c = int((row.get("sec_cnt") if isinstance(row, dict) else row[2]) or 0)
                    cur.execute("""
                        UPDATE applications
                        SET open_critical_events = %s,
                            open_high_events = %s,
                            open_security_events_cnt = %s
                        WHERE id = %s;
                    """, (crit_c, high_c, sec_c, aid))
                    conn.commit()
                except Exception as ex_aid:
                    logger.debug(f"App threat counter refresh skipped for app {aid}: {ex_aid}")
                    try:
                        conn.rollback()
                    except Exception:
                        pass
    except Exception as ex_ref:
        logger.debug(f"refresh_application_threat_counts skipped: {ex_ref}")


def start_app_threat_backfill_async():
    """Run one-time non-blocking background sync of open_high_events/open_critical_events."""
    global _APP_THREAT_BACKFILL_STARTED
    with _APP_THREAT_BACKFILL_LOCK:
        if _APP_THREAT_BACKFILL_STARTED:
            return
        _APP_THREAT_BACKFILL_STARTED = True

    def _worker():
        conn_bg = None
        try:
            import database as db
            conn_bg = db.get_db_connection()
            if conn_bg and hasattr(conn_bg, "info"):
                refresh_application_threat_counts(conn_bg, app_id=None, timeout_ms=2500)
        except Exception as ex_bg:
            logger.debug(f"Background app threat backfill note: {ex_bg}")
        finally:
            if conn_bg:
                try:
                    conn_bg.close()
                except Exception:
                    pass

    threading.Thread(target=_worker, daemon=True, name="app-threat-backfill").start()


def ensure_upcoming_app_events_partitions(conn, days_ahead=14, days_back=0, existing_tables=None, cur=None):
    """Ensure rolling daily app_events partitions exist so events never spill into app_events_default."""
    if not conn:
        return 0
    created = 0

    def _run_with_cur(active_cur):
        nonlocal created
        raw = getattr(active_cur, "cursor", active_cur)
        if "sqlite" in type(raw).__module__.lower():
            return 0
        if existing_tables is None:
            active_cur.execute("SELECT to_regclass('app_events') AS tbl;")
            reg_row = active_cur.fetchone()
            reg_val = reg_row.get("tbl") if isinstance(reg_row, dict) else (reg_row[0] if reg_row else None)
            if not reg_val:
                return 0
            active_cur.execute("""
                SELECT inhrelid::regclass::text AS part_name
                FROM pg_inherits
                WHERE inhparent = 'app_events'::regclass;
            """)
            existing_set = set()
            for r in (active_cur.fetchall() or []):
                pn = (r.get("part_name") if isinstance(r, dict) else r[0] if r else "").replace('"', '').strip().lower()
                if pn:
                    existing_set.add(pn)
        else:
            existing_set = existing_tables

        now_dt = datetime.now(timezone.utc)
        for offset in range(-max(0, int(days_back or 0)), max(1, int(days_ahead or 14)) + 1):
            day_start = (now_dt + timedelta(days=offset)).replace(hour=0, minute=0, second=0, microsecond=0)
            day_end = day_start + timedelta(days=1)
            part_name = f"app_events_y{day_start.strftime('%Y_m%m_d%d')}"
            if part_name.lower() in existing_set:
                continue
            try:
                active_cur.execute(f"""
                    CREATE TABLE IF NOT EXISTS {part_name}
                    PARTITION OF app_events
                    FOR VALUES FROM ('{day_start.isoformat()}') TO ('{day_end.isoformat()}');
                """)
                existing_set.add(part_name.lower())
                created += 1
            except Exception as e_part:
                logger.debug(f"Partition {part_name} creation note: {e_part}")
                try:
                    conn.rollback()
                except Exception:
                    pass
        if created > 0 and hasattr(conn, "commit"):
            try:
                conn.commit()
            except Exception:
                pass
        return created

    try:
        if cur is not None:
            return _run_with_cur(cur)
        with conn.cursor() as local_cur:
            return _run_with_cur(local_cur)
    except Exception as e:
        logger.debug(f"[STORAGE-RETENTION] ensure_upcoming_app_events_partitions note: {e}")
        return created


def purge_expired_app_events_partitions(conn, retention_days=90):
    """
    Automatically drops daily app_events partitions older than retention_days.
    Instantly reclaims 100% of the disk space without blocking PostgreSQL,
    cleans aged spillover in app_events_default, and pre-creates upcoming partitions.
    """
    if not conn:
        return []
    import re
    dropped = []
    ret_days = max(1, int(retention_days or 90))
    cutoff_date = datetime.now(timezone.utc).date() - timedelta(days=ret_days)
    try:
        with conn.cursor() as cur:
            raw = getattr(cur, "cursor", cur)
            if "sqlite" in type(raw).__module__.lower():
                return []

            # Query all inherited partitions of app_events
            cur.execute("""
                SELECT inhrelid::regclass::text AS part_name
                FROM pg_inherits
                WHERE inhparent = 'app_events'::regclass;
            """)
            rows = cur.fetchall()
            has_default_part = False
            for r in (rows or []):
                p_name = (r.get("part_name") if isinstance(r, dict) else r[0] if r else "").replace('"', '').strip()
                if p_name.lower() == "app_events_default":
                    has_default_part = True
                    continue
                # Format: app_events_yYYYY_mMM_dDD
                m = re.match(r'^app_events_y(\d{4})_m(\d{2})_d(\d{2})$', p_name)
                if m:
                    try:
                        p_year, p_month, p_day = int(m.group(1)), int(m.group(2)), int(m.group(3))
                        p_date = datetime(p_year, p_month, p_day, tzinfo=timezone.utc).date()
                        if p_date < cutoff_date:
                            cur.execute(f"DROP TABLE IF EXISTS {p_name};")
                            dropped.append(p_name)
                            logger.info(f"[STORAGE-RETENTION] Auto-dropped expired partition {p_name} (older than {ret_days} days). Disk space reclaimed.")
                    except Exception as parse_e:
                        logger.warning(f"[STORAGE-RETENTION] Error parsing partition {p_name}: {parse_e}")

            # Clean aged rows that ever spilled into app_events_default without wiping current/unexpired rows
            if has_default_part:
                for _ in range(10):
                    try:
                        cur.execute("""
                            DELETE FROM app_events_default
                            WHERE id IN (
                                SELECT id FROM app_events_default
                                WHERE event_time < NOW() - make_interval(days => %s)
                                LIMIT 5000
                            );
                        """, (ret_days,))
                        def_cnt = cur.rowcount if hasattr(cur, "rowcount") and cur.rowcount else 0
                        conn.commit()
                        if def_cnt < 5000:
                            break
                    except Exception as def_e:
                        logger.debug(f"app_events_default prune note: {def_e}")
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        break

            conn.commit()
            # Keep upcoming daily partitions populated even across long-running uptime (>30d)
            ensure_upcoming_app_events_partitions(conn, days_ahead=14, days_back=0, cur=cur)
    except Exception as e:
        logger.error(f"[STORAGE-RETENTION] Error in purge_expired_app_events_partitions: {e}")
        try:
            conn.rollback()
        except Exception:
            pass
    return dropped


def auto_prune_and_compact_app_events(conn, batch_size=2000, max_batches=8, pushed_retention_days=None):
    """
    Safely purges routine INFO access lines (HTTP 2xx/3xx, DB_LOG)
    from active app_events partitions in bounded non-blocking batches, and trims aged pushed_logs.
    Runs strictly in the background retention leader thread.
    """
    if not conn:
        return 0
    deleted_count = 0
    try:
        import time
        with conn.cursor() as cur:
            raw = getattr(cur, "cursor", cur)
            is_sqlite = "sqlite" in type(raw).__module__.lower()

            # 1. Bounded batch deletion of routine INFO logs (prevents sustained CPU spikes)
            for _ in range(max_batches):
                if is_sqlite:
                    break
                cur.execute("""
                    DELETE FROM app_events
                    WHERE (id, event_time) IN (
                        SELECT id, event_time
                        FROM app_events
                        WHERE severity = 'info'
                          AND (status_code IS NULL OR status_code < 400)
                          AND event_type IN ('HTTP_ACCESS', 'HTTP_REQUEST', 'DB_LOG')
                        LIMIT %s
                    );
                """, (batch_size,))
                cnt = cur.rowcount if hasattr(cur, 'rowcount') and cur.rowcount > 0 else 0
                conn.commit()
                deleted_count += cnt
                if cnt < batch_size:
                    break
                time.sleep(0.25)

            # 2. Keep pushed_logs capped to recent records in bounded chunks (default 7 days)
            try:
                if pushed_retention_days is None:
                    pushed_ret_days = max(1, int(os.getenv("PUSHED_LOGS_RETENTION_DAYS", "7")))
                else:
                    pushed_ret_days = max(1, int(pushed_retention_days))
                for _ in range(25):
                    if is_sqlite:
                        cur.execute("""
                            DELETE FROM pushed_logs
                            WHERE id IN (
                                SELECT id FROM pushed_logs
                                WHERE created_at < datetime('now', %s)
                                LIMIT 10000
                            );
                        """, (f"-{pushed_ret_days} days",))
                    else:
                        cur.execute("""
                            DELETE FROM pushed_logs
                            WHERE id IN (
                                SELECT id FROM pushed_logs
                                WHERE created_at < NOW() - make_interval(days => %s)
                                LIMIT 10000
                            );
                        """, (pushed_ret_days,))
                    pl_cnt = cur.rowcount if hasattr(cur, 'rowcount') and cur.rowcount else 0
                    conn.commit()
                    if pl_cnt < 10000:
                        break
                    time.sleep(0.15)
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass

        if deleted_count > 0:
            logger.info(f"[STORAGE-RETENTION] Automated cleanup freed {deleted_count} routine event rows.")
    except Exception as e:
        logger.error(f"[STORAGE-RETENTION] Error in auto_prune_and_compact_app_events: {e}")
        try:
            conn.rollback()
        except Exception:
            pass
    return deleted_count

def delete_old_app_events(conn, retention_days=90, batch_size=5000):
    """
    Deletes events older than retention_days in batches of batch_size.
    Designed for non-blocking background cleanup.
    Returns total deleted count.
    """
    if not conn:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    total_deleted = 0
    with conn.cursor() as cur:
        while True:
            cur.execute("""
                DELETE FROM app_events
                WHERE (id, event_time) IN (
                    SELECT id, event_time
                    FROM app_events
                    WHERE event_time < %s
                    LIMIT %s
                );
            """, (cutoff, batch_size))
            deleted = cur.rowcount
            total_deleted += deleted
            if deleted < batch_size:
                break
    return total_deleted

import secrets
import hashlib

def create_application(conn, name: str, primary_url: str, environment: str = "Production", description: str = "", project_id: int = None, settings: dict = None, created_by: str = "system", status: str = "WAITING"):
    """Creates a new application record and optional project mapping."""
    if not conn:
        return None
    if project_id is None:
        try:
            import database as db
            project_id = db.get_unassigned_project_id()
        except Exception:
            pass
    settings_json = psycopg2.extras.Json(settings or {})
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO applications (name, primary_url, environment, description, status, project_id, settings, created_by, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW(), NOW())
                ON CONFLICT (name) DO UPDATE 
                SET primary_url = EXCLUDED.primary_url,
                    environment = EXCLUDED.environment,
                    description = EXCLUDED.description,
                    project_id = COALESCE(EXCLUDED.project_id, applications.project_id),
                    updated_at = NOW()
                RETURNING id, name, primary_url, environment, description, status, project_id, settings, created_at;
            """, (name, primary_url, environment, description, status, project_id, settings_json, created_by))
            app = dict(cur.fetchone())

            if project_id:
                try:
                    cur.execute("""
                        INSERT INTO project_apps (project_id, application_id)
                        VALUES (%s, %s)
                        ON CONFLICT (project_id, application_id) DO NOTHING;
                    """, (project_id, app['id']))
                except Exception as e:
                    logger.error(f"Error associating app {app['id']} with project {project_id}: {e}")

            conn.commit()
            return app
    except Exception as e:
        logger.error(f"Error in create_application: {e}")
        try: conn.rollback()
        except: pass
        return None

def format_time_ago(dt):
    if not dt:
        return "never"
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    diff = (now - dt).total_seconds()
    if diff < 10:
        return "Just Now"
    if diff < 60:
        return f"{int(diff)} s ago"
    if diff < 3600:
        return f"{int(diff // 60)} min ago"
    if diff < 86400:
        return f"{int(diff // 3600)} h ago"
    return f"{int(diff // 86400)} d ago"

def get_applications(conn, project_id=None, status_filter=None):
    """
    Returns list of applications enriched with:
    - Component reporting counts (e.g. '3/3' or '0/2')
    - Events per minute (over last 5 min)
    - Open incidents count
    - Last event time ago
    - Dynamic status (NORMAL, TROUBLE, CRITICAL, DOWN, MAINT, WAITING)
    - Project name
    """
    if not conn:
        return []
    
    with conn.cursor() as cur:
        params = []
        where_clauses = ["1=1"]
        # Without approval an app does not appear in Total Apps (like server assets)
        if not status_filter or status_filter.lower() not in ('all_including_pending', 'pending_approval', 'pending'):
            where_clauses.append("a.status != 'PENDING_APPROVAL'")

        # Project scoping filter
        if project_id is not None:
            if isinstance(project_id, list):
                if project_id:
                    where_clauses.append("a.project_id = ANY(%s)")
                    params.append(project_id)
                else:
                    where_clauses.append("1=0")
            else:
                try:
                    import database as db
                    if db.is_unassigned_project(project_id):
                        u_id = db.get_unassigned_project_id()
                        if u_id is not None:
                            where_clauses.append("(a.project_id = %s OR a.project_id IS NULL OR a.project_id = 0)")
                            params.append(u_id)
                        else:
                            where_clauses.append("(a.project_id IS NULL OR a.project_id = 0)")
                    else:
                        where_clauses.append("a.project_id = %s")
                        params.append(int(project_id))
                except Exception:
                    where_clauses.append("a.project_id = %s")
                    params.append(int(project_id))

        sql = f"""
            SELECT 
                a.id, a.name, a.primary_url, a.environment, a.description, a.status,
                a.project_id, a.settings, a.created_by, a.created_at, a.updated_at,
                COALESCE(a.is_read, FALSE) as is_read, a.read_at,
                p.name as project_name,
                COUNT(c.id) as total_components,
                COUNT(c.id) FILTER (WHERE c.last_seen >= NOW() - INTERVAL '10 minutes') as reporting_components,
                MAX(c.last_seen) as last_seen_component,
                MAX(c.last_event_at) as last_event_at,
                (
                    SELECT COUNT(*) 
                    FROM app_incidents inc 
                    WHERE inc.application_id = a.id AND LOWER(inc.status) IN ('open', 'investigating')
                ) as open_incidents,
                (
                    SELECT COUNT(*) FILTER (WHERE LOWER(inc2.severity) = 'critical')
                    FROM app_incidents inc2 
                    WHERE inc2.application_id = a.id AND LOWER(inc2.status) IN ('open', 'investigating')
                ) as critical_incidents,
                (
                    SELECT COUNT(*) FILTER (WHERE LOWER(inc3.severity) = 'high')
                    FROM app_incidents inc3 
                    WHERE inc3.application_id = a.id AND LOWER(inc3.status) IN ('open', 'investigating')
                ) as high_incidents,
                COALESCE(a.open_security_events_cnt, 0) as open_security_events,
                COALESCE(a.open_critical_events, 0) as critical_security_events,
                COALESCE(a.open_high_events, 0) as high_security_events,
                COALESCE(ROUND(ev_stats.ev_cnt::numeric / 5.0, 0), 0) as events_per_min
            FROM applications a
            LEFT JOIN projects p ON a.project_id = p.id
            LEFT JOIN application_components c ON a.id = c.application_id AND c.enabled = TRUE
            LEFT JOIN (
                SELECT application_id, COUNT(*) AS ev_cnt
                FROM app_events
                WHERE event_time >= NOW() - INTERVAL '5 minutes'
                GROUP BY application_id
            ) ev_stats ON ev_stats.application_id = a.id
            WHERE {" AND ".join(where_clauses)}
            GROUP BY a.id, p.name, ev_stats.ev_cnt
            ORDER BY a.name ASC;
        """
        try:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
        except Exception as ex_fetch:
            logger.warning(f"Fast get_applications fallback triggered: {ex_fetch}")
            try:
                if hasattr(conn, "rollback"):
                    conn.rollback()
            except Exception:
                pass
            try:
                cur.execute(f"SELECT a.*, p.name as project_name FROM applications a LEFT JOIN projects p ON a.project_id = p.id WHERE {' AND '.join(where_clauses)} ORDER BY a.name ASC;", tuple(params))
                rows = cur.fetchall()
            except Exception:
                rows = []

        result = []
        now_utc = datetime.now(timezone.utc)
        for r in rows:
            item = dict(r)
            total_comp = int(item.get("total_components") or 0)
            rep_comp = int(item.get("reporting_components") or 0)
            crit_inc = int(item.get("critical_incidents") or 0)
            high_inc = int(item.get("high_incidents") or 0)
            open_inc = int(item.get("open_incidents") or 0)
            open_sec_ev = int(item.get("open_security_events") if item.get("open_security_events") is not None else (item.get("open_security_events_cnt") or 0))
            crit_sec = int(item.get("critical_security_events") if item.get("critical_security_events") is not None else (item.get("open_critical_events") or 0))
            high_sec = int(item.get("high_security_events") if item.get("high_security_events") is not None else (item.get("open_high_events") or 0))
            item["open_security_events"] = open_sec_ev
            item["critical_events"] = crit_sec
            item["high_events"] = high_sec
            effective_threat_count = open_inc if open_inc > 0 else open_sec_ev
            item["open_threats_count"] = effective_threat_count
            last_ev = item.get("last_event_at")
            
            # Format last event time strictly from real events
            if last_ev:
                item["last_event_formatted"] = format_time_ago(last_ev)
            else:
                item["last_event_formatted"] = "never"

            item["components_ratio"] = f"{rep_comp}/{total_comp}"
            item["events_per_min"] = int(item.get("events_per_min") or 0)
            item["open_incidents"] = open_inc

            # Stale check (> 5 mins since last event)
            is_stale = False
            if last_ev:
                if last_ev.tzinfo is None:
                    last_ev_tz = last_ev.replace(tzinfo=timezone.utc)
                else:
                    last_ev_tz = last_ev
                is_stale = (now_utc - last_ev_tz).total_seconds() > 300

            # Evaluate Unified Status & Telemetry Banner
            settings = item.get("settings")
            if not isinstance(settings, dict):
                settings = {}
            is_maint = settings.get("maintenance_mode", False) or item.get("status") == "MAINT"

            if crit_inc > 0 or crit_sec > 0:
                dyn_status = "CRITICAL"
                status_color = "r"
                crit_cnt = max(crit_inc, crit_sec)
                status_desc = f"{crit_cnt} Open critical threat{'s' if crit_cnt>1 else ''}"
                telemetry_banner = f"CRITICAL {crit_cnt} Threat(s) | Breach / Exploit Confirmed"
            elif high_inc > 0 or high_sec > 0 or open_inc > 0 or open_sec_ev > 0:
                dyn_status = "TROUBLE"
                status_color = "a"
                high_cnt = max(high_inc, high_sec)
                if high_cnt > 0:
                    status_desc = f"{high_cnt} Open HIGH alert{'s' if high_cnt>1 else ''}"
                    telemetry_banner = f"TROUBLE {high_cnt} Open HIGH Threat / Exception Alert(s)"
                else:
                    status_desc = f"{effective_threat_count} Open Threat{'s' if effective_threat_count>1 else ''}"
                    telemetry_banner = "TROUBLE Security Threat / Anomaly Detected"
            elif is_maint:
                dyn_status = "MAINT"
                status_color = "b"
                status_desc = "Maintenance mode active"
                telemetry_banner = "MAINTENANCE Scheduled Maintenance Window"
            elif not last_ev:
                # App has never sent an event: Awaiting first event in grey, UP state
                dyn_status = "UP"
                status_color = "m"
                status_desc = "Awaiting first event"
                telemetry_banner = "AWAITING FIRST EVENT"
            elif is_stale:
                dyn_status = "TROUBLE"
                status_color = "a"
                time_str = format_time_ago(last_ev)
                status_desc = f"No telemetry for {time_str}"
                telemetry_banner = f"NO TELEMETRY: last event {time_str}"
            elif rep_comp == 0 and total_comp > 0:
                dyn_status = "DOWN"
                status_color = "r"
                status_desc = "All components offline"
                telemetry_banner = "OFFLINE / SILENT Telemetry disconnected"
            elif rep_comp < total_comp and total_comp > 0:
                dyn_status = "TROUBLE"
                status_color = "a"
                status_desc = f"{total_comp - rep_comp} component(s) silent"
                telemetry_banner = f"TROUBLE {total_comp - rep_comp} component(s) silent"
            else:
                dyn_status = "UP"
                status_color = "ok"
                status_desc = "Application Telemetry Active"
                telemetry_banner = "NORMAL Application Telemetry Active"

            item["computed_status"] = dyn_status
            item["dynamic_status"] = dyn_status
            item["status_color"] = status_color
            item["status_desc"] = status_desc
            item["telemetry_banner"] = telemetry_banner

            # Apply status filter if specified
            if status_filter and status_filter.lower() not in ('all', 'all_including_pending'):
                if dyn_status.lower() != status_filter.lower():
                    continue

            result.append(item)

        return result

def get_application_by_id(conn, app_id: int):
    """Retrieves full application details with components, enriched metrics & live status."""
    if not conn:
        return None
    with conn.cursor() as cur:
        cur.execute("""
            SELECT a.*, p.name as project_name,
                   (
                       SELECT COUNT(*) 
                       FROM app_incidents inc 
                       WHERE inc.application_id = a.id AND inc.status IN ('Open', 'Investigating')
                   ) as open_incidents,
                   (
                       SELECT COUNT(*) FILTER (WHERE inc2.severity = 'critical')
                       FROM app_incidents inc2 
                       WHERE inc2.application_id = a.id AND inc2.status IN ('Open', 'Investigating')
                   ) as critical_incidents,
                   (
                       SELECT COUNT(*) FILTER (WHERE inc3.severity = 'high')
                       FROM app_incidents inc3 
                       WHERE inc3.application_id = a.id AND inc3.status IN ('Open', 'Investigating')
                   ) as high_incidents,
                   (
                       SELECT COALESCE(ROUND(COUNT(*)::numeric / 5.0, 0), 0)
                       FROM app_events ev
                       WHERE ev.application_id = a.id AND ev.event_time >= NOW() - INTERVAL '5 minutes'
                   ) as events_per_min,
                   COALESCE(
                       (SELECT MAX(c2.last_event_at) FROM application_components c2 WHERE c2.application_id = a.id),
                       (SELECT MAX(ev2.event_time) FROM app_events ev2 WHERE ev2.application_id = a.id AND ev2.event_time >= NOW() - INTERVAL '7 days')
                   ) as last_event_at
            FROM applications a
            LEFT JOIN projects p ON a.project_id = p.id
            WHERE a.id = %s;
        """, (app_id,))
        row = cur.fetchone()
        if not row:
            return None
        app = dict(row)

        last_ev = app.get("last_event_at")
        app["events_per_min"] = int(app.get("events_per_min", 0))
        app["open_incidents"] = int(app.get("open_incidents", 0))
        app["critical_incidents"] = int(app.get("critical_incidents", 0))
        app["high_incidents"] = int(app.get("high_incidents", 0))
        app["last_event_formatted"] = format_time_ago(last_ev) if last_ev else "never"

        cur.execute("""
            SELECT c.*, s.hostname as linked_server_hostname, s.ip as linked_server_ip,
                   COALESCE(
                       c.last_event_at,
                       (SELECT MAX(event_time) FROM app_events ev WHERE ev.component_id = c.id AND ev.event_time >= NOW() - INTERVAL '7 days')
                   ) as component_last_event_at
            FROM application_components c
            LEFT JOIN servers s ON c.linked_server_id = s.id
            WHERE c.application_id = %s
            ORDER BY c.role DESC, c.node_name ASC;
        """, (app_id,))
        raw_components = cur.fetchall()
        now_utc = datetime.now(timezone.utc)
        components = []
        for raw_c in raw_components:
            c = dict(raw_c)
            # Evaluate component live status strictly based on real events
            c_last_ev = c.get("component_last_event_at") or c.get("last_event_at")
            if not c_last_ev:
                c["status"] = "AWAITING FIRST EVENT"
            else:
                if c_last_ev.tzinfo is None:
                    c_ev_tz = c_last_ev.replace(tzinfo=timezone.utc)
                else:
                    c_ev_tz = c_last_ev
                sec_ago = (now_utc - c_ev_tz).total_seconds()
                if sec_ago <= 300: # received event within last 5 minutes
                    c["status"] = "RECEIVING"
                else:
                    c["status"] = "SILENT"
            components.append(c)
        app["components"] = components
        return app

def update_application(conn, app_id: int, **kwargs):
    """Updates application settings or attributes."""
    if not conn or not kwargs:
        return False
    set_clauses = []
    params = []
    for k, v in kwargs.items():
        if k == 'settings' and isinstance(v, dict):
            set_clauses.append("settings = %s")
            params.append(psycopg2.extras.Json(v))
        else:
            set_clauses.append(f"{k} = %s")
            params.append(v)
    set_clauses.append("updated_at = NOW()")
    params.append(app_id)

    with conn.cursor() as cur:
        cur.execute(f"UPDATE applications SET {', '.join(set_clauses)} WHERE id = %s RETURNING id;", tuple(params))
        res = cur.fetchone()
        try:
            conn.commit()
        except Exception:
            pass
        return bool(res)

def delete_application(conn, app_id: int):
    """Deletes application record and cleans up associated events, components, and approvals."""
    if not conn:
        return False
    with conn.cursor() as cur:
        try:
            cur.execute("SELECT enrollment_token FROM application_components WHERE application_id = %s AND enrollment_token IS NOT NULL AND enrollment_token != '';", (app_id,))
            tokens = [r["enrollment_token"] for r in cur.fetchall() if r.get("enrollment_token")]
            for tok in tokens:
                cur.execute("DELETE FROM approvals WHERE agent_token = %s;", (tok,))
            cur.execute("DELETE FROM application_components WHERE application_id = %s;", (app_id,))
            cur.execute("DELETE FROM app_events WHERE application_id = %s;", (app_id,))
        except Exception as e:
            logger.warning(f"Note deleting events/approvals for app {app_id}: {e}")
        cur.execute("DELETE FROM applications WHERE id = %s RETURNING id;", (app_id,))
        res = cur.fetchone()
        return bool(res)

def add_application_component(conn, app_id: int, role: str, node_name: str, node_ip: str, machine_id: str = None, port: str = None, db_name: str = None):
    """
    Registers a component and generates a 1-time enrollment token expiring in 1 hour.
    Automatically links to existing server asset if machine_id or IP matches.
    Stores target port and database name for precision multi-instance targeting.
    """
    if not conn:
        return None
    
    enrollment_token = secrets.token_hex(16)
    token_hash = hashlib.sha256(enrollment_token.encode()).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    config_readiness = psycopg2.extras.Json({"port": port, "db_name": db_name})

    with conn.cursor() as cur:
        # Check if matching server exists to link
        linked_srv_id = None
        if machine_id:
            cur.execute("SELECT id FROM servers WHERE (hostname = %s OR ip = %s) LIMIT 1;", (machine_id, node_ip))
            srv = cur.fetchone()
            if srv:
                linked_srv_id = srv['id']
        if not linked_srv_id and node_ip:
            cur.execute("SELECT id FROM servers WHERE ip = %s LIMIT 1;", (node_ip,))
            srv = cur.fetchone()
            if srv:
                linked_srv_id = srv['id']

        # Ensure columns exist
        try:
            cur.execute("ALTER TABLE application_components ADD COLUMN IF NOT EXISTS target_port VARCHAR(20);")
            cur.execute("ALTER TABLE application_components ADD COLUMN IF NOT EXISTS target_db_name VARCHAR(100);")
        except Exception:
            pass

        cur.execute("""
            INSERT INTO application_components (
                application_id, role, node_name, node_ip, machine_id, linked_server_id,
                token_hash, enrollment_token, enrollment_expires_at, target_port, target_db_name,
                config_readiness, status, created_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'PENDING_APPROVAL', NOW())
            RETURNING id, application_id, role, node_name, node_ip, linked_server_id, enrollment_token, status, target_port, target_db_name;
        """, (app_id, role, node_name, node_ip, machine_id, linked_srv_id, token_hash, enrollment_token, expires_at, str(port) if port else None, db_name, config_readiness))
        comp = dict(cur.fetchone())
        return comp

def get_application_components(conn, app_id: int):
    """Returns all components for an application."""
    if not conn:
        return []
    with conn.cursor() as cur:
        cur.execute("""
            SELECT c.*, s.hostname as server_hostname
            FROM application_components c
            LEFT JOIN servers s ON c.linked_server_id = s.id
            WHERE c.application_id = %s
            ORDER BY c.role DESC, c.node_name ASC;
        """, (app_id,))
        return [dict(r) for r in cur.fetchall()]

def delete_application_component(conn, app_id: int, comp_id: int):
    """Deletes an application component and revokes associated approvals."""
    if not conn:
        return False
    with conn.cursor() as cur:
        try:
            cur.execute("SELECT enrollment_token FROM application_components WHERE id = %s AND application_id = %s;", (comp_id, app_id))
            comp = cur.fetchone()
            if comp and comp.get("enrollment_token"):
                cur.execute("DELETE FROM approvals WHERE agent_token = %s;", (comp["enrollment_token"],))
        except Exception as e:
            logger.warning(f"Note revoking approval for component {comp_id}: {e}")
        cur.execute("DELETE FROM application_components WHERE id = %s AND application_id = %s RETURNING id;", (comp_id, app_id))
        res = cur.fetchone()
        return bool(res)

def update_application_component(conn, app_id: int, comp_id: int, node_name: str, node_ip: str, port: str = None, db_name: str = None, role: str = None):
    """Updates an existing application component details."""
    if not conn:
        return None
    config_readiness = psycopg2.extras.Json({"port": port, "db_name": db_name})
    with conn.cursor() as cur:
        # Check if matching server exists to link
        linked_srv_id = None
        if node_ip:
            cur.execute("SELECT id FROM servers WHERE ip = %s LIMIT 1;", (node_ip,))
            srv = cur.fetchone()
            if srv:
                linked_srv_id = srv['id']

        # Ensure columns exist
        try:
            cur.execute("ALTER TABLE application_components ADD COLUMN IF NOT EXISTS target_port VARCHAR(20);")
            cur.execute("ALTER TABLE application_components ADD COLUMN IF NOT EXISTS target_db_name VARCHAR(100);")
        except Exception:
            pass

        cur.execute("""
            UPDATE application_components
            SET node_name = %s,
                node_ip = %s,
                target_port = %s,
                target_db_name = %s,
                role = COALESCE(%s, role),
                linked_server_id = COALESCE(%s, linked_server_id),
                config_readiness = %s
            WHERE id = %s AND application_id = %s
            RETURNING id, application_id, role, node_name, node_ip, linked_server_id, enrollment_token, status, target_port, target_db_name;
        """, (node_name, node_ip, str(port) if port else None, db_name, role, linked_srv_id, config_readiness, comp_id, app_id))
        row = cur.fetchone()
        return dict(row) if row else None
