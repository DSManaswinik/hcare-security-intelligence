"""SecurityIncident and Alert models.

A SecurityIncident is the final consolidated output after all agents have run,
the correlation engine has connected events, the risk engine has scored, and
the recommendation engine has proposed actions.

An Alert is the persisted, human-reviewable record stored in SQLite.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from .detection_result import SecurityDetectionResult, SeverityLevel


class AlertStatus(str, Enum):
    """Human-review lifecycle states for an alert."""
    NEW = "NEW"
    UNDER_REVIEW = "UNDER_REVIEW"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"


class CorrelatedEvent(BaseModel):
    """One event in the correlated timeline."""
    timestamp: str
    event_type: str
    user_id: str
    description: str
    risk_contribution: Optional[str] = None


class SimulatedResponse(BaseModel):
    """Record of a simulated (not real) security response action.

    IMPORTANT: These actions are SIMULATED for demonstration only.
    No real users are blocked, no real credentials are revoked,
    no real infrastructure is modified.
    """
    action: str
    simulated: bool = True
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    details: Optional[str] = None


class SecurityIncident(BaseModel):
    """The consolidated output of a full security analysis pipeline run.

    Produced by the ConsolidatorAgent after all other stages have completed.
    This is what gets persisted as an Alert and displayed on the dashboard.
    """

    incident_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())

    # Primary threat
    threat_type: str
    threat_label: str  # Human-readable e.g. "Account Takeover"

    # Affected entities
    affected_user: str
    affected_user_role: Optional[str] = None
    affected_resources: list[str] = Field(default_factory=list)

    # Risk assessment (from RiskEngine)
    risk_score: int = Field(0, ge=0, le=100)
    risk_level: str = "LOW"

    # Detection quality
    confidence: float = Field(0.0, ge=0.0, le=1.0)
    severity: str = SeverityLevel.INFO

    # Evidence (aggregated from all agents)
    evidence: list[str] = Field(default_factory=list)
    signals: list[dict[str, Any]] = Field(default_factory=list)

    # Detection inputs
    agent_results: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Raw detection results from each security agent",
    )
    anomaly_score: float = 0.0
    correlation_strength: float = 0.0
    score_breakdown: dict[str, Any] = Field(default_factory=dict)

    # Timeline
    correlated_events: list[CorrelatedEvent] = Field(default_factory=list)

    # Recommendations (from RecommendationEngine)
    recommended_actions: list[str] = Field(default_factory=list)
    simulated_responses: list[SimulatedResponse] = Field(default_factory=list)

    # Human-readable summary (produced by ConsolidatorAgent / LLM)
    summary: Optional[str] = None

    # Investigation
    status: AlertStatus = AlertStatus.NEW
    investigator: Optional[str] = None
    investigation_notes: Optional[str] = None
    reviewed_at: Optional[str] = None

    class Config:
        use_enum_values = True


class Alert(BaseModel):
    """Lightweight alert record persisted to SQLite and returned by the API.

    This is the dashboard-facing model.  Full details are in SecurityIncident.
    """

    alert_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())

    threat_type: str
    threat_label: str
    affected_user: str
    affected_user_role: Optional[str] = None

    risk_score: int
    risk_level: str
    confidence: float
    severity: str

    evidence_summary: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    status: AlertStatus = AlertStatus.NEW

    # Feedback loop
    human_decision: Optional[str] = None
    decision_reason: Optional[str] = None
    investigator: Optional[str] = None
    reviewed_at: Optional[str] = None

    class Config:
        use_enum_values = True


__all__ = ["SecurityIncident", "Alert", "AlertStatus", "CorrelatedEvent", "SimulatedResponse"]
