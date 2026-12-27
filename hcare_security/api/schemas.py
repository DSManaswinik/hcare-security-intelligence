"""FastAPI request/response schemas for the security API."""
from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, Field


class SimulateRequest(BaseModel):
    """Request body for scenario simulation endpoints."""
    user_id: Optional[str] = None
    base_time: Optional[str] = None          # ISO timestamp override
    days: Optional[int] = None               # For multi-day scenarios


class AlertDecisionRequest(BaseModel):
    """Human review decision for an alert."""
    decision: str = Field(..., description="CONFIRMED, FALSE_POSITIVE, or RESOLVED")
    reason: Optional[str] = Field(None, description="Investigator notes")
    investigator: Optional[str] = Field(None, description="Investigator name/ID")


class DashboardResponse(BaseModel):
    """Security dashboard summary."""
    total_alerts: int
    active_alerts: int
    high_risk_alerts: int
    critical_alerts: int
    total_events_analyzed: int
    by_threat_type: list[dict[str, Any]]
    recent_alerts: list[dict[str, Any]]


class AnalyzeRequest(BaseModel):
    """Trigger ad-hoc analysis for a user."""
    user_id: str
    investigation_window_days: int = Field(30, ge=1, le=365)
