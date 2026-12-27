"""SecurityOrchestrator — the main pipeline coordinator.

Implements the complete HCare Security Intelligence workflow:

    SecurityEvent(s)
        ↓
    UEBAEngine         ← busiest day compared with the user's own baseline
        ↓
    MLEngine           ← trained behaviour models (advisory)
        ↓
    PlannerAgent       ← determines which agents to run
        ↓
    ExecutorAgent      ← runs security agents via registry
        ↓
    CorrelationEngine  ← do the events of the suspicious day fit together?
        ↓
    AnalyzerAgent      ← correlates findings, builds narrative
        ↓
    RiskEngine         ← deterministic risk score
        ↓
    RecommendationEngine ← deterministic policy actions
        ↓
    ConsolidatorAgent  ← final incident + alert
        ↓
    FeedbackStore      ← persists alert for dashboard + review

This orchestrator is intentionally synchronous in its stage sequencing
(unlike the Arivu GraphOrchestrator which is a DAG) because security
analysis is a linear pipeline where each stage depends on the previous.

When merging into Arivu: replace this with ArivuGraphOrchestrator nodes,
mapping each stage to a NodeDefinition.
"""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timedelta
from typing import Any

from hcare_security.data.synthetic_users import get_user
from hcare_security.engines.correlation_engine import CorrelationEngine
from hcare_security.engines.ml_engine import get_ml_engine
from hcare_security.engines.recommendation_engine import RecommendationEngine
from hcare_security.engines.risk_engine import RiskEngine
from hcare_security.engines.threat_selection import select_primary
from hcare_security.engines.ueba_engine import UEBAEngine
from hcare_security.models.incident import Alert, AlertStatus, SecurityIncident
from hcare_security.orchestrator.agents import (
    AnalyzerAgent,
    ConsolidatorAgent,
    ExecutorAgent,
    PlannerAgent,
)
from hcare_security.storage.event_collector import SecurityEventCollector
from hcare_security.storage.feedback_store import FeedbackStore

logger = logging.getLogger("hcare_security.orchestrator")


class SecurityOrchestrator:
    """End-to-end security analysis pipeline.

    Usage:
        orchestrator = SecurityOrchestrator()
        result = await orchestrator.analyze(user_id="DOC001", events=events)
    """

    def __init__(
        self,
        db_path: str = "hcare_security.db",
    ) -> None:
        self.collector = SecurityEventCollector(db_path=db_path)
        self.feedback_store = FeedbackStore(db_path=db_path)
        self.planner = PlannerAgent()
        self.executor = ExecutorAgent()
        self.analyzer = AnalyzerAgent()
        self.consolidator = ConsolidatorAgent()
        self.correlation_engine = CorrelationEngine()
        self.ueba_engine = UEBAEngine()
        self.ml_engine = get_ml_engine()
        self.risk_engine = RiskEngine()
        self.recommendation_engine = RecommendationEngine()

    async def analyze(
        self,
        user_id: str,
        events: list[Any] | None = None,
        investigation_window_days: int = 30,
        persist_alert: bool = True,
    ) -> dict[str, Any]:
        """Run the full security analysis pipeline for a user.

        Args:
            user_id:                  User to analyze
            events:                   Events to analyze (if None, loads from DB)
            investigation_window_days: How many days of history to analyze
            persist_alert:            Whether to save the alert to the DB

        Returns:
            Complete pipeline result dict with all stage outputs.
        """
        workflow_id = uuid.uuid4().hex[:12]
        t_start = time.perf_counter()

        logger.info(
            f"[{workflow_id}] Security analysis started: user={user_id} "
            f"window={investigation_window_days}d"
        )

        # ── Load events from DB if not provided ─────────────────────────────
        if events is None:
            # The window ends at the user's latest event, not at the current time
            events = self.collector.get_user_events(user_id, limit=50_000)
            if events:
                latest = datetime.fromisoformat(events[0]["timestamp"])
                since = (latest - timedelta(days=investigation_window_days)).isoformat()
                events = [e for e in events if e["timestamp"] >= since]
        else:
            # Convert SecurityEvent objects to dicts if needed
            events = [
                e.to_dict() if hasattr(e, "to_dict") else e
                for e in events
            ]

        # ── Load user profile ─────────────────────────────────────────────
        user_profile = get_user(user_id)
        user_profile_dict = user_profile.model_dump() if user_profile else {}

        # ── Stage 1: UEBA baseline ────────────────────────────────────────
        ueba_result = self.ueba_engine.analyze(events, user_id, user_profile)
        logger.info(f"[{workflow_id}] UEBA: deviation={ueba_result.behavior_deviation:.2f}")

        # ── Stage 2: ML anomaly score ─────────────────────────────────────
        ml_result = self.ml_engine.score(events, user_id, user_profile)
        logger.info(f"[{workflow_id}] ML: anomaly_score={ml_result.anomaly_score:.2f}")

        # ── Build shared state (Arivu-style context dict) ─────────────────
        state: dict[str, Any] = {
            "user_id": user_id,
            "events": events,
            "user_profile": user_profile_dict,
            "anomaly_score": ml_result.anomaly_score,
            "behavior_deviation": ueba_result.behavior_deviation,
            "behavior_baseline": ueba_result.deviation_details,
            "usb_model_days": ml_result.usb_model_days,
            "investigation_window_days": investigation_window_days,
            "workflow_id": workflow_id,
        }

        # ── Stage 4: Planner ──────────────────────────────────────────────
        planner_delta = self.planner.run(state)
        state.update(planner_delta)
        logger.info(
            f"[{workflow_id}] Planner: agents={state['planner_output']['agents_planned']}"
        )

        # ── Stage 5: Executor (runs all security agents) ──────────────────
        executor_delta = await self.executor.run(state)
        state.update(executor_delta)
        logger.info(
            f"[{workflow_id}] Executor: {state['executor_output']['agents_run']} agents ran"
        )

        # ── Correlation: do the events of the day in question fit together? ──
        primary = select_primary(state["detection_results"])
        day = primary.get("observed_on") if primary else None
        focus = [e for e in events if str(e["timestamp"])[:10] == day] if day else events
        correlation_result = self.correlation_engine.correlate(focus, user_id)
        state["correlation_strength"] = correlation_result.correlation_strength

        # ── Stage 6: Analyzer ─────────────────────────────────────────────
        analyzer_delta = self.analyzer.run(state)
        state.update(analyzer_delta)
        logger.info(
            f"[{workflow_id}] Analyzer: detected={state['analyzer_output']['threats_detected']}"
        )

        # ── Stage 7: Risk Engine ──────────────────────────────────────────
        detection_results = state.get("detection_results", [])
        all_evidence: list[str] = []
        for r in detection_results:
            if r.get("detected"):
                for e in r.get("evidence", []):
                    if e not in all_evidence:
                        all_evidence.append(e)

        risk_result = self.risk_engine.calculate(
            detection_results=detection_results,
            correlation_strength=correlation_result.correlation_strength,
            behavior_deviation=ueba_result.behavior_deviation,
            anomaly_score=ml_result.anomaly_score,
            user_profile=user_profile,
            evidence=all_evidence,
        )
        state["risk_output"] = {
            "risk_score": risk_result.risk_score,
            "risk_level": risk_result.risk_level,
            "score_breakdown": risk_result.score_breakdown,
            "correlation_strength": risk_result.correlation_strength,
        }
        logger.info(
            f"[{workflow_id}] Risk: score={risk_result.risk_score} level={risk_result.risk_level}"
        )

        # ── Stage 8: Recommendation Engine ───────────────────────────────
        rec_result = self.recommendation_engine.recommend(
            risk_level=risk_result.risk_level,
            risk_score=risk_result.risk_score,
            evidence=all_evidence,
            threat_type=state["analyzer_output"].get("intent", ""),
            user_profile=user_profile,
        )
        state["recommendation_output"] = {
            "risk_level": rec_result.risk_level,
            "actions": rec_result.actions,
            "action_descriptions": rec_result.action_descriptions,
            "simulated_responses": rec_result.simulated_responses,
            "escalation_required": rec_result.escalation_required,
            "create_incident": rec_result.create_incident,
        }
        logger.info(
            f"[{workflow_id}] Recommendation: {rec_result.actions[:3]}... "
            f"(escalate={rec_result.escalation_required})"
        )

        # ── Stage 9: Consolidator ────────────────────────────────────────
        consolidator_delta = await self.consolidator.run(state)
        state.update(consolidator_delta)

        incident: SecurityIncident = state.get("incident")
        alert: Alert = state.get("alert")

        # ── Stage 10: Persist ─────────────────────────────────────────────
        if persist_alert and alert and risk_result.risk_score > 0:
            self.feedback_store.save_alert(alert, incident)
            logger.info(
                f"[{workflow_id}] Alert persisted: {alert.alert_id[:8]} "
                f"threat={alert.threat_type} risk={alert.risk_score}"
            )

        duration_ms = round((time.perf_counter() - t_start) * 1000, 1)
        logger.info(
            f"[{workflow_id}] Pipeline complete in {duration_ms}ms. "
            f"risk={risk_result.risk_score} level={risk_result.risk_level}"
        )

        return {
            "workflow_id": workflow_id,
            "user_id": user_id,
            "duration_ms": duration_ms,
            # Stage outputs
            "planner_output": state.get("planner_output", {}),
            "executor_output": state.get("executor_output", {}),
            "detection_results": detection_results,
            "analyzer_output": state.get("analyzer_output", {}),
            "ueba_result": {
                "behavior_deviation": ueba_result.behavior_deviation,
                "is_anomalous": ueba_result.is_anomalous,
                "deviation_details": ueba_result.deviation_details,
            },
            "ml_result": {
                "anomaly_score": ml_result.anomaly_score,
                "is_anomalous": ml_result.is_anomalous,
                "features_used": ml_result.features_used,
            },
            "correlation_result": {
                "correlation_strength": correlation_result.correlation_strength,
                "event_sequences": correlation_result.event_sequences,
                "correlated_sessions": correlation_result.correlated_sessions,
            },
            "risk_output": state.get("risk_output", {}),
            "recommendation_output": state.get("recommendation_output", {}),
            "consolidator_output": state.get("consolidator_output", {}),
            # Final artifacts
            "incident": incident.model_dump() if incident else None,
            "alert": alert.model_dump() if alert else None,
            "summary": state.get("answer", ""),
        }

    async def ingest_and_analyze(
        self,
        user_id: str,
        events: list[Any],
        investigation_window_days: int = 30,
    ) -> dict[str, Any]:
        """Store events then run the full analysis pipeline."""
        # Store events first
        stored = self.collector.collect_batch(events)
        logger.info(f"Ingested {stored} events for {user_id}")
        # Run analysis on the stored events (loads from DB for full history)
        return await self.analyze(
            user_id=user_id,
            investigation_window_days=investigation_window_days,
        )


# Module-level singleton
_orchestrator: SecurityOrchestrator | None = None


def get_orchestrator(db_path: str = "hcare_security.db") -> SecurityOrchestrator:
    """Return the module-level SecurityOrchestrator singleton."""
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = SecurityOrchestrator(db_path=db_path)
    return _orchestrator


__all__ = ["SecurityOrchestrator", "get_orchestrator"]
