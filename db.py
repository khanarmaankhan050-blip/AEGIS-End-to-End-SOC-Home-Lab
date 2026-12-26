import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "soc_platform.db"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_hash TEXT UNIQUE NOT NULL,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                mitre_id TEXT,
                timestamp TEXT,
                hostname TEXT,
                username TEXT,
                source_ip TEXT,
                raw_event TEXT NOT NULL,
                status TEXT DEFAULT 'NEW',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dedup_hashes (
                event_hash TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                seen_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rule_checkpoints (
                rule_id TEXT PRIMARY KEY,
                last_polled_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_uid TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'NEW',
                verdict TEXT DEFAULT 'UNCLASSIFIED',
                assigned_to TEXT DEFAULT 'SOC Analyst',
                alert_id INTEGER,
                containment_notes TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            );

            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                author TEXT DEFAULT 'SOC Analyst',
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id) REFERENCES incidents(id)
            );

            CREATE TABLE IF NOT EXISTS ti_cache (
                indicator TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                source TEXT NOT NULL,
                verdict TEXT NOT NULL,
                raw_json TEXT,
                checked_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS engine_health (
                component TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                details TEXT,
                last_heartbeat TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                target TEXT,
                actor TEXT DEFAULT 'SOC Analyst',
                details TEXT,
                created_at TEXT NOT NULL
            );
            """
        )


def is_seen(event_hash):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM dedup_hashes WHERE event_hash = ?", (event_hash,)
        ).fetchone()
        return row is not None


def record_alert(event_hash, rule, event_dict):
    now = utc_now()
    with get_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO dedup_hashes (event_hash, rule_id, seen_at) VALUES (?, ?, ?)",
            (event_hash, rule["id"], now),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO alerts
            (event_hash, rule_id, rule_name, severity, mitre_id, timestamp, hostname, username, source_ip, raw_event, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_hash,
                rule["id"],
                rule["name"],
                rule["severity"],
                rule.get("mitre_id", ""),
                event_dict.get("_time", now),
                event_dict.get("ComputerName") or event_dict.get("host", ""),
                event_dict.get("User") or event_dict.get("TargetUserName") or event_dict.get("SubjectUserName", ""),
                event_dict.get("IpAddress") or event_dict.get("DestinationIp", ""),
                json.dumps(event_dict),
                now,
            ),
        )


def update_health(component, status, details=""):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO engine_health (component, status, details, last_heartbeat)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(component) DO UPDATE SET
                status = excluded.status,
                details = excluded.details,
                last_heartbeat = excluded.last_heartbeat
            """,
            (component, status, details, utc_now()),
        )


def update_checkpoint(rule_id):
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO rule_checkpoints (rule_id, last_polled_at)
            VALUES (?, ?)
            ON CONFLICT(rule_id) DO UPDATE SET last_polled_at = excluded.last_polled_at
            """,
            (rule_id, utc_now()),
        )


if __name__ == "__main__":
    init_db()
    print(f"[OK] SQLite database initialized at: {DB_PATH}")
