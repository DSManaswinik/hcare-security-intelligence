"""FeedbackStore — persists human-review decisions and alert records.

Stores:
  - SecurityAlert records (created when an incident is detected)
  - Human-review decisions (confirm / false-positive / resolve)
  - Feedback for future model/rule improvement

Production mapping:
    MVP SQLite  →  PostgreSQL / TimescaleDB / SIEM case management
    Feedback    →  MLflow / feature store for model retraining pipeline

IMPORTANT: The MVP does NOT automatically retrain ML models based on feedback.
Feedback is collected and stored only.  A data scientist would export this
data to calibrate rules and retrain the Isolation Forest model.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from hcare_security.models.incident import Alert, AlertStatus, SecurityIncident


class FeedbackStore:
    """SQLite-backed store for alerts and human-review feedback."""

    def __init__(self, db_path: str = "hcare_security.db") -> None:
        self.db_path = Path(db_path)
        self._ensure_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        with self._conn() as conn:
            # Alerts table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id          TEXT PRIMARY KEY,
                    incident_id       TEXT NOT NULL,
                    created_at        TEXT NOT NULL,
                    threat_type       TEXT NOT NULL,
                    threat_label      TEXT NOT NULL,
                    affected_user     TEXT NOT NULL,
                    affected_user_role TEXT,
                    risk_score        INTEGER NOT NULL,
                    risk_level        TEXT NOT NULL,
                    confidence        REAL NOT NULL,
                    severity          TEXT NOT NULL,
                    evidence_summary  TEXT DEFAULT '[]',
                    recommended_actions TEXT DEFAULT '[]',
                    status            TEXT DEFAULT 'NEW',
                    human_decision    TEXT,
                    decision_reason   TEXT,
                    investigator      TEXT,
                    reviewed_at       TEXT,
                    full_incident     TEXT
                )
            """)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_user ON security_alerts(affected_user)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts(status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alerts_threat ON security_alerts(threat_type)"
            )

            # Feedback table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_feedback (
                    feedback_id      TEXT PRIMARY KEY,
                    alert_id         TEXT NOT NULL,
                    threat_type      TEXT NOT NULL,
                    prediction       TEXT NOT NULL,
                    human_decision   TEXT NOT NULL,
                    confidence       REAL,
                    risk_score       INTEGER,
                    anomaly_score    REAL,
                    detection_method TEXT,
                    reason           TEXT,
                    investigator     TEXT,
                    created_at       TEXT NOT NULL
                )
            """)
            conn.commit()

    # ── Alerts ─────────────────────────────────────────────────────────────

    def save_alert(self, alert: Alert, incident: Optional[SecurityIncident] = None) -> None:
        """Persist an alert record."""
        with self._conn() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO security_alerts (
                    alert_id, incident_id, created_at, threat_type, threat_label,
                    affected_user, affected_user_role, risk_score, risk_level,
                    confidence, severity, evidence_summary, recommended_actions,
                    status, human_decision, decision_reason, investigator,
                    reviewed_at, full_incident
                ) VALUES (
                    :alert_id, :incident_id, :created_at, :threat_type, :threat_label,
                    :affected_user, :affected_user_role, :risk_score, :risk_level,
                    :confidence, :severity, :evidence_summary, :recommended_actions,
                    :status, :human_decision, :decision_reason, :investigator,
                    :reviewed_at, :full_incident
                )
            """, {
                "alert_id": alert.alert_id,
                "incident_id": alert.incident_id,
                "created_at": alert.created_at,
                "threat_type": alert.threat_type,
                "threat_label": alert.threat_label,
                "affected_user": alert.affected_user,
                "affected_user_role": alert.affected_user_role,
                "risk_score": alert.risk_score,
                "risk_level": alert.risk_level,
                "confidence": alert.confidence,
                "severity": alert.severity,
                "evidence_summary": json.dumps(alert.evidence_summary),
                "recommended_actions": json.dumps(alert.recommended_actions),
                "status": alert.status,
                "human_decision": alert.human_decision,
                "decision_reason": alert.decision_reason,
                "investigator": alert.investigator,
                "reviewed_at": alert.reviewed_at,
                "full_incident": incident.model_dump_json() if incident else None,
            })
            conn.commit()

    def get_alert(self, alert_id: str) -> Optional[dict[str, Any]]:
        """Return a single alert by ID."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM security_alerts WHERE alert_id=?", (alert_id,)
            ).fetchone()
        if row is None:
            return None
        return self._deserialize_alert(dict(row))

    def get_all_alerts(
        self,
        limit: int = 50,
        status: Optional[str] = None,
        threat_type: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Return alerts, optionally filtered."""
        where_clauses = []
        params: list[Any] = []
        if status:
            where_clauses.append("status = ?")
            params.append(status)
        if threat_type:
            where_clauses.append("threat_type = ?")
            params.append(threat_type)
        where = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM security_alerts {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._deserialize_alert(dict(r)) for r in rows]

    def update_alert_status(
        self,
        alert_id: str,
        status: str,
        decision: Optional[str] = None,
        reason: Optional[str] = None,
        investigator: Optional[str] = None,
    ) -> bool:
        """Update the review status of an alert."""
        with self._conn() as conn:
            result = conn.execute("""
                UPDATE security_alerts
                SET status=?, human_decision=?, decision_reason=?,
                    investigator=?, reviewed_at=?
                WHERE alert_id=?
            """, (
                status, decision, reason, investigator,
                datetime.utcnow().isoformat(), alert_id,
            ))
            conn.commit()
            return result.rowcount > 0

    def get_dashboard_stats(self) -> dict[str, Any]:
        """Return aggregated stats for the security dashboard."""
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) as cnt FROM security_alerts").fetchone()["cnt"]
            active = conn.execute(
                "SELECT COUNT(*) as cnt FROM security_alerts WHERE status NOT IN ('RESOLVED','FALSE_POSITIVE')"
            ).fetchone()["cnt"]
            high = conn.execute(
                "SELECT COUNT(*) as cnt FROM security_alerts WHERE risk_level IN ('HIGH','CRITICAL') AND status NOT IN ('RESOLVED','FALSE_POSITIVE')"
            ).fetchone()["cnt"]
            critical = conn.execute(
                "SELECT COUNT(*) as cnt FROM security_alerts WHERE risk_level='CRITICAL' AND status NOT IN ('RESOLVED','FALSE_POSITIVE')"
            ).fetchone()["cnt"]
            by_threat = conn.execute(
                "SELECT threat_type, COUNT(*) as cnt, MAX(risk_score) as max_risk "
                "FROM security_alerts GROUP BY threat_type"
            ).fetchall()

        return {
            "total_alerts": total,
            "active_alerts": active,
            "high_risk_alerts": high,
            "critical_alerts": critical,
            "by_threat_type": [dict(r) for r in by_threat],
        }

    # ── Feedback ───────────────────────────────────────────────────────────

    def save_feedback(
        self,
        alert_id: str,
        threat_type: str,
        prediction: str,
        human_decision: str,
        confidence: float,
        risk_score: int,
        anomaly_score: float,
        detection_method: str,
        reason: Optional[str] = None,
        investigator: Optional[str] = None,
    ) -> None:
        """Store a human-review feedback record for future model improvement."""
        import uuid
        with self._conn() as conn:
            conn.execute("""
                INSERT INTO security_feedback (
                    feedback_id, alert_id, threat_type, prediction,
                    human_decision, confidence, risk_score, anomaly_score,
                    detection_method, reason, investigator, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                str(uuid.uuid4()), alert_id, threat_type, prediction,
                human_decision, confidence, risk_score, anomaly_score,
                detection_method, reason, investigator,
                datetime.utcnow().isoformat(),
            ))
            conn.commit()

    def get_feedback(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent feedback records."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM security_feedback ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Helpers ────────────────────────────────────────────────────────────

    @staticmethod
    def _deserialize_alert(row: dict[str, Any]) -> dict[str, Any]:
        for field in ("evidence_summary", "recommended_actions"):
            if isinstance(row.get(field), str):
                try:
                    row[field] = json.loads(row[field])
                except (json.JSONDecodeError, TypeError):
                    row[field] = []
        return row


__all__ = ["FeedbackStore"]
