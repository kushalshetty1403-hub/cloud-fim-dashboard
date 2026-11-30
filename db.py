"""SQLite persistence layer for the Cloud File Integrity Monitoring System.

Tables are strictly append-only for auditability: registered_files, scan_runs, change_events.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3
from typing import Iterator


@dataclass(frozen=True)
class ChangeEventRecord:
    """In-memory representation of a change event to persist."""

    object_key: str
    change_type: str  # ADDED | MODIFIED | DELETED
    severity: str     # HIGH | MEDIUM | INFO
    old_hash: str | None
    new_hash: str | None
    detected_at: str


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as an ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@contextmanager
def get_connection(db_path: str) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with WAL mode and foreign keys enabled."""
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str) -> None:
    """Create database tables and indexes if they do not already exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS registered_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                object_key TEXT UNIQUE NOT NULL,
                sha256_baseline TEXT NOT NULL,
                size_bytes INTEGER,
                registered_at TIMESTAMP NOT NULL,
                is_active INTEGER DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TIMESTAMP NOT NULL,
                finished_at TIMESTAMP NOT NULL,
                added_count INTEGER NOT NULL DEFAULT 0,
                modified_count INTEGER NOT NULL DEFAULT 0,
                deleted_count INTEGER NOT NULL DEFAULT 0,
                unchanged_count INTEGER NOT NULL DEFAULT 0,
                trigger TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS change_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                object_key TEXT NOT NULL,
                change_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                old_hash TEXT,
                new_hash TEXT,
                detected_at TIMESTAMP NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scan_runs(id)
            );

            CREATE INDEX IF NOT EXISTS idx_change_events_scan_id ON change_events(scan_id);
            CREATE INDEX IF NOT EXISTS idx_change_events_object_key ON change_events(object_key);
            CREATE INDEX IF NOT EXISTS idx_change_events_detected_at ON change_events(detected_at);
            """
        )


def register_file(
    db_path: str,
    object_key: str,
    sha256_baseline: str,
    size_bytes: int,
    registered_at: str | None = None,
) -> bool:
    """Store a trusted baseline hash if not already registered (never overwrites)."""
    timestamp = registered_at or utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO registered_files
                (object_key, sha256_baseline, size_bytes, registered_at, is_active)
            VALUES (?, ?, ?, ?, 1)
            """,
            (object_key, sha256_baseline, size_bytes, timestamp),
        )
        return cursor.rowcount > 0


def get_registered_files(db_path: str, active_only: bool = True) -> list[dict]:
    """Fetch all registered baseline file records ordered by object_key."""
    where = " WHERE is_active = 1" if active_only else ""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM registered_files{where} ORDER BY object_key ASC"
        ).fetchall()
        return [dict(row) for row in rows]


def get_registered_file_keys(db_path: str) -> set[str]:
    """Return the set of all active registered object keys."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT object_key FROM registered_files WHERE is_active = 1"
        ).fetchall()
        return {row["object_key"] for row in rows}


def record_scan_result(
    db_path: str,
    started_at: str,
    finished_at: str,
    added_count: int,
    modified_count: int,
    deleted_count: int,
    unchanged_count: int,
    trigger: str,
    events: list[ChangeEventRecord],
) -> int:
    """Atomically append a scan_runs record and its associated change_events."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_runs (
                started_at, finished_at, added_count, modified_count,
                deleted_count, unchanged_count, trigger
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                started_at, finished_at, added_count, modified_count,
                deleted_count, unchanged_count, trigger,
            ),
        )
        scan_id = int(cursor.lastrowid)

        if events:
            conn.executemany(
                "INSERT INTO change_events (scan_id, object_key, change_type, severity, "
                "old_hash, new_hash, detected_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (scan_id, ev.object_key, ev.change_type, ev.severity,
                     ev.old_hash, ev.new_hash, ev.detected_at)
                    for ev in events
                ],
            )
        return scan_id


def get_scan_runs(db_path: str, limit: int = 100) -> list[dict]:
    """Return scan runs ordered from newest to oldest."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def get_latest_scan_run(db_path: str) -> dict | None:
    """Return the most recent scan run, or None if no scans have run yet."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None


def get_change_events(
    db_path: str,
    change_type: str | None = None,
    object_key: str | None = None,
    scan_id: int | None = None,
    limit: int = 500,
) -> list[dict]:
    """Query historical change events with optional filters, newest first."""
    clauses: list[str] = []
    params: list[object] = []

    if change_type and change_type != "ALL":
        clauses.append("change_type = ?")
        params.append(change_type)
    if object_key:
        clauses.append("object_key = ?")
        params.append(object_key)
    if scan_id is not None:
        clauses.append("scan_id = ?")
        params.append(scan_id)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM change_events {where_sql} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(row) for row in rows]


def get_monitored_files_overview(db_path: str) -> tuple[list[dict], list[dict]]:
    """Return current status rows for registered files plus latest unregistered ADDED objects."""
    registered = get_registered_files(db_path, active_only=True)
    latest_scan = get_latest_scan_run(db_path)

    latest_events_by_key: dict[str, dict] = {}
    latest_added: list[dict] = []

    if latest_scan:
        for ev in get_change_events(db_path, scan_id=latest_scan["id"], limit=5000):
            if ev["change_type"] == "ADDED":
                latest_added.append(ev)
            else:
                latest_events_by_key[ev["object_key"]] = ev

    monitored_rows: list[dict] = []
    for item in registered:
        key = item["object_key"]
        if latest_scan and item["registered_at"] <= latest_scan["finished_at"]:
            ev = latest_events_by_key.get(key)
            current_status = ev["change_type"] if ev else "UNCHANGED"
            current_hash = ev["new_hash"] if ev else item["sha256_baseline"]
            last_checked = latest_scan["finished_at"]
        else:
            current_status, current_hash, last_checked = "PENDING", None, None

        monitored_rows.append({
            "id": item["id"],
            "object_key": key,
            "sha256_baseline": item["sha256_baseline"],
            "size_bytes": item["size_bytes"],
            "registered_at": item["registered_at"],
            "current_status": current_status,
            "current_hash": current_hash,
            "last_checked": last_checked,
        })

    return monitored_rows, latest_added
