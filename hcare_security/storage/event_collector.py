"""SecurityEventCollector — SQLite-backed event storage with an abstract interface.

The interface is intentionally abstract so that the SQLite backend can be
swapped for Kafka, Kinesis, a SIEM, or a data-lake connector without changing
any agent code.

Production mapping:
    MVP SQLite   →  Apache Kafka / AWS Kinesis / Azure Event Hub
    MVP queries  →  Apache Spark / SIEM query API / Elasticsearch

All agents access events ONLY through this interface.
Agents must NEVER import or query the database directly.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from hcare_security.models.security_event import SecurityEvent


class SecurityEventCollector:
    """Abstract-interface SQLite backend for security event collection.

    Thread safety: SQLite connections are not thread-safe. This class opens
    a new connection per operation. For production, replace with a
    connection-pool-backed implementation.
    """

    def __init__(self, db_path: str = "hcare_security.db") -> None:
        self.db_path = Path(db_path)
        self._ensure_schema()

    # ── Schema management ─────────────────────────────────────────────────

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        """Create the events table if it does not exist (idempotent)."""
        with self._conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id         TEXT PRIMARY KEY,
                    timestamp        TEXT NOT NULL,
                    user_id          TEXT NOT NULL,
                    role             TEXT,
                    department       TEXT,
                    event_type       TEXT NOT NULL,
                    patient_id       TEXT,
                    resource_id      TEXT,
                    action           TEXT,
                    device_id        TEXT,
                    ip_address       TEXT,
                    location         TEXT,
                    user_agent       TEXT,
                    success          INTEGER DEFAULT 1,
                    records_accessed INTEGER DEFAULT 0,
                    files_downloaded INTEGER DEFAULT 0,
                    bytes_transferred INTEGER DEFAULT 0,
                    endpoint         TEXT,
                    session_id       TEXT,
                    metadata         TEXT DEFAULT '{}'
                )
            """)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_user_id ON security_events(user_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_session ON security_events(session_id)"
            )
            conn.commit()

    # ── Write ──────────────────────────────────────────────────────────────

    def collect(self, event: SecurityEvent) -> None:
        """Store a single security event."""
        d = event.to_dict()
        with self._conn() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO security_events (
                    event_id, timestamp, user_id, role, department, event_type,
                    patient_id, resource_id, action, device_id, ip_address,
                    location, user_agent, success, records_accessed,
                    files_downloaded, bytes_transferred, endpoint,
                    session_id, metadata
                ) VALUES (
                    :event_id, :timestamp, :user_id, :role, :department, :event_type,
                    :patient_id, :resource_id, :action, :device_id, :ip_address,
                    :location, :user_agent, :success, :records_accessed,
                    :files_downloaded, :bytes_transferred, :endpoint,
                    :session_id, :metadata
                )
            """, d)
            conn.commit()

    def collect_batch(self, events: list[SecurityEvent]) -> int:
        """Store a batch of events. Returns the count stored."""
        if not events:
            return 0
        rows = [e.to_dict() for e in events]
        with self._conn() as conn:
            conn.executemany("""
                INSERT OR REPLACE INTO security_events (
                    event_id, timestamp, user_id, role, department, event_type,
                    patient_id, resource_id, action, device_id, ip_address,
                    location, user_agent, success, records_accessed,
                    files_downloaded, bytes_transferred, endpoint,
                    session_id, metadata
                ) VALUES (
                    :event_id, :timestamp, :user_id, :role, :department, :event_type,
                    :patient_id, :resource_id, :action, :device_id, :ip_address,
                    :location, :user_agent, :success, :records_accessed,
                    :files_downloaded, :bytes_transferred, :endpoint,
                    :session_id, :metadata
                )
            """, rows)
            conn.commit()
        return len(events)

    # ── Read ───────────────────────────────────────────────────────────────

    def get_events(
        self,
        limit: int = 100,
        offset: int = 0,
        event_type: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Return recent events, optionally filtered by type."""
        with self._conn() as conn:
            if event_type:
                rows = conn.execute(
                    "SELECT * FROM security_events WHERE event_type=? "
                    "ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                    (event_type, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_user_events(
        self,
        user_id: str,
        limit: int = 500,
        event_type: Optional[str] = None,
        since: Optional[datetime] = None,
    ) -> list[dict[str, Any]]:
        """Return events for a specific user."""
        with self._conn() as conn:
            params: list[Any] = [user_id]
            where = "user_id = ?"
            if event_type:
                where += " AND event_type = ?"
                params.append(event_type)
            if since:
                where += " AND timestamp >= ?"
                params.append(since.isoformat())
            params.extend([limit])
            rows = conn.execute(
                f"SELECT * FROM security_events WHERE {where} "
                f"ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def get_session_events(self, session_id: str) -> list[dict[str, Any]]:
        """Return all events in a session."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events WHERE session_id=? ORDER BY timestamp ASC",
                (session_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_events_in_window(
        self,
        user_id: str,
        window_minutes: int = 30,
        before: Optional[datetime] = None,
    ) -> list[dict[str, Any]]:
        """Return events for a user within a time window (most recent first)."""
        before = before or datetime.utcnow()
        since = before - timedelta(minutes=window_minutes)
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events "
                "WHERE user_id=? AND timestamp BETWEEN ? AND ? "
                "ORDER BY timestamp DESC",
                (user_id, since.isoformat(), before.isoformat()),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_download_history(
        self,
        user_id: str,
        days: int = 30,
    ) -> list[dict[str, Any]]:
        """Return file-download events for a user over the past N days."""
        since = datetime.utcnow() - timedelta(days=days)
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events "
                "WHERE user_id=? AND event_type IN ('FILE_DOWNLOAD','FILE_EXPORT') "
                "AND timestamp >= ? ORDER BY timestamp DESC",
                (user_id, since.isoformat()),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_patient_access(
        self,
        user_id: str,
        days: int = 7,
    ) -> list[dict[str, Any]]:
        """Return patient-record-access events for a user over the past N days."""
        since = datetime.utcnow() - timedelta(days=days)
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events "
                "WHERE user_id=? AND event_type='PATIENT_RECORD_ACCESS' "
                "AND timestamp >= ? ORDER BY timestamp ASC",
                (user_id, since.isoformat()),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_events(self, user_id: Optional[str] = None) -> int:
        """Count total stored events (optionally for one user)."""
        with self._conn() as conn:
            if user_id:
                row = conn.execute(
                    "SELECT COUNT(*) as cnt FROM security_events WHERE user_id=?",
                    (user_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) as cnt FROM security_events"
                ).fetchone()
        return row["cnt"] if row else 0

    def clear_user_events(self, user_id: str) -> None:
        """Delete all events for a user (used between test runs)."""
        with self._conn() as conn:
            conn.execute("DELETE FROM security_events WHERE user_id=?", (user_id,))
            conn.commit()

    def clear_all(self) -> None:
        """Delete all events (test helper)."""
        with self._conn() as conn:
            conn.execute("DELETE FROM security_events")
            conn.commit()


__all__ = ["SecurityEventCollector"]
