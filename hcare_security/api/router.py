"""FastAPI security router — all /api/security/* endpoints.

Endpoints:
    GET  /api/security/dashboard
    GET  /api/security/events
    GET  /api/security/alerts
    GET  /api/security/alerts/{id}
    POST /api/security/alerts/{id}/confirm
    POST /api/security/alerts/{id}/false-positive
    POST /api/security/alerts/{id}/resolve
    GET  /api/security/users/{id}/behavior
    GET  /api/security/agents
    POST /api/security/analyze
    POST /api/security/simulate/account-takeover
    POST /api/security/simulate/insider-threat
    POST /api/security/simulate/patient-access
    POST /api/security/simulate/data-exfiltration
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from hcare_security.api.schemas import (
    AlertDecisionRequest, AnalyzeRequest, SimulateRequest
)
from hcare_security.config import DB_PATH
from hcare_security.data.event_generator import EventGenerator
from hcare_security.orchestrator.security_orchestrator import get_orchestrator
from hcare_security.storage.event_collector import SecurityEventCollector
from hcare_security.storage.feedback_store import FeedbackStore

logger = logging.getLogger("hcare_security.api")

router = APIRouter(prefix="/api/security", tags=["security"])


def get_collector() -> SecurityEventCollector:
    return SecurityEventCollector(db_path=DB_PATH)


def get_store() -> FeedbackStore:
    return FeedbackStore(db_path=DB_PATH)


# ── Dashboard ──────────────────────────────────────────────────────────────

@router.get("/dashboard")
async def get_dashboard(
    store: FeedbackStore = Depends(get_store),
    collector: SecurityEventCollector = Depends(get_collector),
) -> dict[str, Any]:
    """Security dashboard — aggregated stats and recent alerts."""
    stats = store.get_dashboard_stats()
    recent = store.get_all_alerts(limit=10)
    total_events = collector.count_events()
    return {
        **stats,
        "total_events_analyzed": total_events,
        "recent_alerts": recent,
        "generated_at": datetime.utcnow().isoformat(),
    }


# ── Events ─────────────────────────────────────────────────────────────────

@router.get("/events")
async def get_events(
    limit: int = Query(50, ge=1, le=500),
    event_type: str | None = Query(None),
    collector: SecurityEventCollector = Depends(get_collector),
) -> dict[str, Any]:
    """Return recent security events."""
    events = collector.get_events(limit=limit, event_type=event_type)
    return {"events": events, "count": len(events)}


# ── Alerts ─────────────────────────────────────────────────────────────────

@router.get("/alerts")
async def get_alerts(
    limit: int = Query(50, ge=1, le=200),
    status: str | None = Query(None),
    threat_type: str | None = Query(None),
    store: FeedbackStore = Depends(get_store),
) -> dict[str, Any]:
    """Return security alerts with optional filters."""
    alerts = store.get_all_alerts(limit=limit, status=status, threat_type=threat_type)
    return {"alerts": alerts, "count": len(alerts)}


@router.get("/alerts/{alert_id}")
async def get_alert(
    alert_id: str,
    store: FeedbackStore = Depends(get_store),
) -> dict[str, Any]:
    """Return a single alert with full details."""
    alert = store.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return alert


@router.post("/alerts/{alert_id}/confirm")
async def confirm_alert(
    alert_id: str,
    body: AlertDecisionRequest,
    store: FeedbackStore = Depends(get_store),
) -> dict[str, Any]:
    """Confirm a security alert as a true positive."""
    alert = store.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    ok = store.update_alert_status(
        alert_id, "CONFIRMED", "CONFIRMED",
        body.reason, body.investigator
    )
    store.save_feedback(
        alert_id=alert_id,
        threat_type=alert["threat_type"],
        prediction=alert["threat_type"],
        human_decision="CONFIRMED",
        confidence=float(alert.get("confidence", 0.0)),
        risk_score=int(alert.get("risk_score", 0)),
        anomaly_score=0.0,
        detection_method="rule_based",
        reason=body.reason,
        investigator=body.investigator,
    )
    return {"success": ok, "alert_id": alert_id, "status": "CONFIRMED"}


@router.post("/alerts/{alert_id}/false-positive")
async def mark_false_positive(
    alert_id: str,
    body: AlertDecisionRequest,
    store: FeedbackStore = Depends(get_store),
) -> dict[str, Any]:
    """Mark a security alert as a false positive."""
    alert = store.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    ok = store.update_alert_status(
        alert_id, "FALSE_POSITIVE", "FALSE_POSITIVE",
        body.reason, body.investigator
    )
    store.save_feedback(
        alert_id=alert_id,
        threat_type=alert["threat_type"],
        prediction=alert["threat_type"],
        human_decision="FALSE_POSITIVE",
        confidence=float(alert.get("confidence", 0.0)),
        risk_score=int(alert.get("risk_score", 0)),
        anomaly_score=0.0,
        detection_method="rule_based",
        reason=body.reason,
        investigator=body.investigator,
    )
    return {"success": ok, "alert_id": alert_id, "status": "FALSE_POSITIVE"}


@router.post("/alerts/{alert_id}/resolve")
async def resolve_alert(
    alert_id: str,
    body: AlertDecisionRequest,
    store: FeedbackStore = Depends(get_store),
) -> dict[str, Any]:
    """Resolve a security alert."""
    alert = store.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    ok = store.update_alert_status(
        alert_id, "RESOLVED", "RESOLVED",
        body.reason, body.investigator
    )
    return {"success": ok, "alert_id": alert_id, "status": "RESOLVED"}


# ── Staff ──────────────────────────────────────────────────────────────────

@router.get("/users")
async def list_users(
    store: FeedbackStore = Depends(get_store),
    collector: SecurityEventCollector = Depends(get_collector),
) -> dict[str, Any]:
    """Staff directory with activity and open-alert counts."""
    from hcare_security.data.synthetic_users import get_all_users

    open_alerts: dict[str, int] = {}
    for a in store.get_all_alerts(limit=10_000):
        if a["status"] in ("NEW", "UNDER_REVIEW", "CONFIRMED"):
            open_alerts[a["affected_user"]] = open_alerts.get(a["affected_user"], 0) + 1
    users = []
    for u in get_all_users():
        latest = collector.get_user_events(u.user_id, limit=1)
        users.append({
            "user_id": u.user_id,
            "name": u.name,
            "role": u.role,
            "department": u.department,
            "hours": [u.normal_hours_start, u.normal_hours_end],
            "avg_records_per_day": u.avg_records_per_day,
            "avg_downloads_per_day": u.avg_downloads_per_day,
            "total_events": collector.count_events(u.user_id),
            "last_seen": latest[0]["timestamp"] if latest else None,
            "open_alerts": open_alerts.get(u.user_id, 0),
        })
    return {"users": users, "count": len(users)}


# ── Model evaluation ───────────────────────────────────────────────────────

@router.get("/model")
async def model_report() -> dict[str, Any]:
    """Measured performance: CERT dataset and simulated hospital staff."""
    import json
    from pathlib import Path

    path = Path(__file__).parent.parent.parent / "config" / "model_report.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Model has not been evaluated yet")
    return json.loads(path.read_text(encoding="utf-8"))


# ── User behavior ──────────────────────────────────────────────────────────

@router.get("/users/{user_id}/behavior")
async def get_user_behavior(
    user_id: str,
    collector: SecurityEventCollector = Depends(get_collector),
) -> dict[str, Any]:
    """Return behavioral data for a specific user."""
    from hcare_security.data.synthetic_users import get_user
    from hcare_security.engines.ueba_engine import UEBAEngine

    user_profile = get_user(user_id)
    events = collector.get_user_events(user_id, limit=2000)
    if not user_profile:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found")

    ueba = UEBAEngine()
    result = ueba.analyze(events, user_id, user_profile)
    return {
        "user_id": user_id,
        "user_role": user_profile.role,
        "department": user_profile.department,
        "total_events": len(events),
        "behavior_deviation": result.behavior_deviation,
        "is_anomalous": result.is_anomalous,
        "deviation_details": result.deviation_details,
        "baseline": {
            "avg_records_per_day": user_profile.avg_records_per_day,
            "avg_downloads_per_day": user_profile.avg_downloads_per_day,
            "normal_location": user_profile.normal_location,
            "normal_device": user_profile.normal_device,
        },
    }


# ── Agent registry ─────────────────────────────────────────────────────────

@router.get("/agents")
async def list_agents() -> dict[str, Any]:
    """Return all registered security agents."""
    from hcare_security.agents.registry import SecurityAgentRegistry
    return {
        "agents": SecurityAgentRegistry.list_threats(),
        "count": SecurityAgentRegistry.count(),
    }


# ── Ad-hoc analysis ────────────────────────────────────────────────────────

@router.post("/analyze")
async def analyze_user(body: AnalyzeRequest) -> dict[str, Any]:
    """Run the full security analysis pipeline for a user."""
    orch = get_orchestrator(DB_PATH)
    result = await orch.analyze(
        user_id=body.user_id,
        investigation_window_days=body.investigation_window_days,
    )
    return result


# ── Scenario Simulators ────────────────────────────────────────────────────

@router.post("/simulate/account-takeover")
async def simulate_account_takeover(body: SimulateRequest = SimulateRequest()) -> dict[str, Any]:
    """Simulate an Account Takeover scenario and run the full analysis pipeline."""
    user_id = body.user_id or "DOC001"
    base_time = _parse_base_time(body.base_time)
    events = EventGenerator.account_takeover_scenario(user_id=user_id, base_time=base_time)
    return await _run_scenario(user_id, events, "account_takeover")


@router.post("/simulate/insider-threat")
async def simulate_insider_threat(body: SimulateRequest = SimulateRequest()) -> dict[str, Any]:
    """Simulate an Insider Threat scenario and run the full analysis pipeline."""
    user_id = body.user_id or "NUR001"
    base_time = _parse_base_time(body.base_time)
    days = body.days or 8
    events = EventGenerator.insider_threat_scenario(user_id=user_id, days=days, base_time=base_time)
    return await _run_scenario(user_id, events, "insider_threat")


@router.post("/simulate/patient-access")
async def simulate_patient_access(body: SimulateRequest = SimulateRequest()) -> dict[str, Any]:
    """Simulate an Abnormal Patient Access scenario and run the full analysis pipeline."""
    user_id = body.user_id or "DOC001"
    base_time = _parse_base_time(body.base_time)
    events = EventGenerator.abnormal_patient_access_scenario(user_id=user_id, base_time=base_time)
    return await _run_scenario(user_id, events, "patient_access")


@router.post("/simulate/data-exfiltration")
async def simulate_data_exfiltration(body: SimulateRequest = SimulateRequest()) -> dict[str, Any]:
    """Simulate a Slow Data Exfiltration scenario (30 days) and run the full analysis pipeline."""
    user_id = body.user_id or "ADM001"
    base_time = _parse_base_time(body.base_time)
    days = body.days or 30
    events = EventGenerator.slow_exfiltration_scenario(user_id=user_id, days=days, base_time=base_time)
    return await _run_scenario(user_id, events, "data_exfiltration")


@router.post("/simulate/usb-copy")
async def simulate_usb_copy(body: SimulateRequest = SimulateRequest()) -> dict[str, Any]:
    """Simulate late-night copying of a few files to a USB drive."""
    user_id = body.user_id or "NUR001"
    events = EventGenerator.usb_copy_scenario(user_id=user_id, base_time=_parse_base_time(body.base_time))
    return await _run_scenario(user_id, events, "usb_copy")


@router.post("/simulate/normal")
async def simulate_normal(body: SimulateRequest = SimulateRequest()) -> dict[str, Any]:
    """Simulate an ordinary week. It should not raise an alert."""
    events = EventGenerator.normal_baseline(user_id="DOC001", days=5, base_time=_parse_base_time(body.base_time))
    return await _run_scenario("DOC001", events, "normal")


async def _run_scenario(
    user_id: str,
    events: list[Any],
    scenario_name: str,
) -> dict[str, Any]:
    """Store scenario events and run the full pipeline."""
    orch = get_orchestrator(DB_PATH)
    orch.collector.collect_batch(events)
    # Analyse only this scenario: earlier simulations for the same user are unrelated
    result = await orch.analyze(user_id=user_id, events=events)
    result["scenario"] = scenario_name
    result["events_generated"] = len(events)
    return result


def _parse_base_time(base_time_str: str | None) -> datetime | None:
    if not base_time_str:
        return None
    try:
        return datetime.fromisoformat(base_time_str)
    except ValueError:
        return None


__all__ = ["router"]
