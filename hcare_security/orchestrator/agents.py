"""Lightweight Arivu-style orchestrator agents for the security workflow.

These are standalone implementations that mirror the Arivu agent contracts:
    PlannerAgent    → determines which security agents should run
    ExecutorAgent   → calls the security tools and collects results
    AnalyzerAgent   → correlates multi-agent findings into a coherent analysis
    ConsolidatorAgent → produces the final human-readable security incident

Integration note:
    When this MVP is merged into the real Arivu project, these classes map
    directly to the existing ArivuAgent subclasses (PlannerAgent,
    ExecutorAgent, AnalyzerAgent, ConsolidatorAgent) and can be replaced
    with the real implementations.  The state dict contracts are identical.

CRITICAL DESIGN RULE:
    None of these agents make blocking security decisions.
    Agents reason, correlate, and explain.
    The RiskEngine and RecommendationEngine make the deterministic decisions.
    The LLM (if available) is used only for explanation/summarization.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any

from hcare_security.engines.threat_selection import select_primary

logger = logging.getLogger("hcare_security.orchestrator")


# ── State dict keys (shared across all agents) ─────────────────────────────
# These mirror the Arivu state contract so the pipeline is familiar.
KEY_USER_ID = "user_id"
KEY_EVENTS = "events"
KEY_USER_PROFILE = "user_profile"
KEY_PLAN = "plan"
KEY_PLANNER_OUTPUT = "planner_output"
KEY_EXECUTOR_OUTPUT = "executor_output"
KEY_DETECTION_RESULTS = "detection_results"
KEY_ANALYZER_OUTPUT = "analyzer_output"
KEY_RISK_OUTPUT = "risk_output"
KEY_RECOMMENDATION_OUTPUT = "recommendation_output"
KEY_CONSOLIDATOR_OUTPUT = "consolidator_output"
KEY_INCIDENT = "incident"
KEY_ALERT = "alert"


# ── PlannerAgent ────────────────────────────────────────────────────────────

class PlannerAgent:
    """Determines which security agents should analyze the current events.

    Arivu mapping: mirrors PlannerAgent.run(context) -> {"plan": [...]}

    The Planner reads the SecurityAgentRegistry to discover available agents,
    then uses rule-based heuristics (and optionally an LLM) to decide which
    agents are relevant for the given user's events.

    This is intentionally deterministic for the MVP: all four agents always
    run.  In a more sophisticated implementation, the Planner could skip
    agents that are clearly irrelevant (e.g., skip the exfiltration agent
    if there are zero download events).
    """

    def run(self, state: dict[str, Any]) -> dict[str, Any]:
        """Build the security analysis plan.

        Returns state delta: {"plan": [...], "planner_output": {...}}
        """
        from hcare_security.agents.registry import SecurityAgentRegistry

        user_id = state.get(KEY_USER_ID, "unknown")
        events = state.get(KEY_EVENTS, [])
        available_threats = SecurityAgentRegistry.list_threats()

        # Heuristic: skip agents with no relevant events
        has_login = any(e.get("event_type") == "LOGIN" for e in events)
        has_access = any(e.get("event_type") == "PATIENT_RECORD_ACCESS" for e in events)
        has_download = any(
            e.get("event_type") in ("FILE_DOWNLOAD", "FILE_EXPORT") for e in events
        )

        plan = []
        reasoning_parts = []

        for threat in available_threats:
            ttype = threat["threat_type"]
            include = True
            reason = "included by default"

            if ttype == "ACCOUNT_TAKEOVER":
                include = has_login or has_access
                reason = "login/access events present" if include else "no login events"
            elif ttype == "INSIDER_THREAT":
                include = has_access or has_download
                reason = "record access or download events present" if include else "no access events"
            elif ttype == "ABNORMAL_PATIENT_ACCESS":
                include = has_access
                reason = "patient record access events present" if include else "no patient access events"
            elif ttype in ("DATA_EXFILTRATION", "SLOW_DATA_EXFILTRATION"):
                include = has_download or has_access
                reason = "download or record access events present" if include else "no download events"

            if include:
                plan.append({
                    "agent": ttype,
                    "agent_class": threat["agent_class"],
                    "reason": reason,
                })
                reasoning_parts.append(f"Run {threat['threat_label']}: {reason}")

        planner_output = {
            "thinking": f"Analyzing {len(events)} events for user {user_id}. "
                        f"Selected {len(plan)} of {len(available_threats)} agents.",
            "agents_planned": [p["agent"] for p in plan],
            "reasoning": " | ".join(reasoning_parts),
            "response_strategy": "security_analysis",
            "event_summary": {
                "total_events": len(events),
                "has_login": has_login,
                "has_patient_access": has_access,
                "has_downloads": has_download,
            },
        }

        logger.info(
            f"[Planner] user={user_id} events={len(events)} "
            f"agents_planned={planner_output['agents_planned']}"
        )
        return {KEY_PLAN: plan, KEY_PLANNER_OUTPUT: planner_output}


# ── ExecutorAgent ───────────────────────────────────────────────────────────

class ExecutorAgent:
    """Executes the planner's security analysis plan.

    Arivu mapping: mirrors ExecutorAgent.run(context) → runs tools, collects results.

    For each agent in the plan:
      1. Gets a fresh agent instance from the registry
      2. Calls agent.analyze(events, context)
      3. Collects the SecurityDetectionResult

    The executor is the bridge between the planner's intentions and the
    actual detection logic.  It does NOT interpret results — that's the
    Analyzer's job.
    """

    async def run(self, state: dict[str, Any]) -> dict[str, Any]:
        """Execute all planned security agents.

        Returns state delta: {"detection_results": [...], "executor_output": {...}}
        """
        from hcare_security.agents.registry import SecurityAgentRegistry

        plan = state.get(KEY_PLAN, [])
        events = state.get(KEY_EVENTS, [])
        user_id = state.get(KEY_USER_ID, "unknown")
        user_profile = state.get(KEY_USER_PROFILE)
        anomaly_score = state.get("anomaly_score", 0.0)
        behavior_baseline = state.get("behavior_baseline", {})

        context = {
            "user_id": user_id,
            "user_profile": user_profile,
            "anomaly_score": anomaly_score,
            "behavior_baseline": behavior_baseline,
            "usb_model_days": state.get("usb_model_days", ()),
            "investigation_window_days": state.get("investigation_window_days", 7),
        }

        detection_results = []
        tools_called = []
        errors = []

        for task in plan:
            agent_key = task.get("agent")
            if not agent_key:
                continue
            try:
                agent = SecurityAgentRegistry.get_agent(agent_key)
                result = await agent.analyze_window(events, context)
                detection_results.append(result.model_dump())
                tools_called.append({
                    "agent": agent_key,
                    "detected": result.detected,
                    "confidence": result.confidence,
                    "severity": result.severity,
                    "evidence_count": len(result.evidence),
                })
                logger.info(
                    f"[Executor] {agent_key}: detected={result.detected} "
                    f"confidence={result.confidence:.2f} evidence={result.evidence}"
                )
            except Exception as exc:
                logger.error(f"[Executor] {agent_key} failed: {exc}")
                errors.append({"agent": agent_key, "error": str(exc)})

        executor_output = {
            "status": "success" if not errors else "partial",
            "agents_run": len(tools_called),
            "tools_called": tools_called,
            "errors": errors,
        }

        return {
            KEY_DETECTION_RESULTS: detection_results,
            KEY_EXECUTOR_OUTPUT: executor_output,
        }


# ── AnalyzerAgent ───────────────────────────────────────────────────────────

class AnalyzerAgent:
    """Correlates and interprets findings from all security detection agents.

    Arivu mapping: mirrors AnalyzerAgent.run(context) → {"analyzer_output": {...}}

    The Analyzer receives structured detection results and:
    1. Identifies which threats were detected
    2. Explains WHY signals are related (correlation narrative)
    3. Assesses the overall analysis complexity
    4. Does NOT invent evidence — only interprets what the agents found

    IMPORTANT: The Analyzer uses the evidence provided by the agents.
    It does not invent new evidence or make up signals.
    """

    def run(self, state: dict[str, Any]) -> dict[str, Any]:
        """Analyze and correlate detection results.

        Returns state delta: {"analyzer_output": {...}}
        """
        detection_results = state.get(KEY_DETECTION_RESULTS, [])
        user_id = state.get(KEY_USER_ID, "unknown")
        events = state.get(KEY_EVENTS, [])

        detected = [r for r in detection_results if r.get("detected")]
        threat_types = [r["threat_type"] for r in detected]
        all_evidence = []
        for r in detected:
            all_evidence.extend(r.get("evidence", []))

        # Deduplicate evidence
        unique_evidence = list(dict.fromkeys(all_evidence))

        # Correlation: identify shared signals across agents
        correlation_narrative = _build_correlation_narrative(
            user_id, detected, unique_evidence, events
        )

        # Complexity assessment (mirrors Arivu analyzer_output.analysis)
        if len(detected) == 0:
            complexity = "simple"
            intent = "routine_activity"
        elif len(detected) == 1:
            complexity = "complex"
            intent = f"potential_{detected[0]['threat_type'].lower()}"
        else:
            complexity = "complex"
            intent = "multi_threat_scenario"

        analyzer_output = {
            "thinking": (
                f"Examined {len(detection_results)} agent results for user {user_id}. "
                f"{len(detected)} threat(s) detected with {len(unique_evidence)} unique evidence signals."
            ),
            "analysis": complexity,
            "complexity": complexity,
            "intent": intent,
            "threats_detected": threat_types,
            "threats_cleared": [
                r["threat_type"] for r in detection_results if not r.get("detected")
            ],
            "unique_evidence": unique_evidence,
            "correlation_narrative": correlation_narrative,
            "entities": [user_id] + list({
                r.get("affected_user", "") for r in detection_results
            } - {""}),
            "total_agents_run": len(detection_results),
            "total_detections": len(detected),
        }

        logger.info(
            f"[Analyzer] user={user_id} detected={threat_types} "
            f"evidence={unique_evidence}"
        )
        return {KEY_ANALYZER_OUTPUT: analyzer_output}


def _build_correlation_narrative(
    user_id: str,
    detected: list[dict],
    evidence: list[str],
    events: list[dict],
) -> str:
    """Build a plain-language correlation narrative from evidence signals.

    This is deterministic — it describes actual observed evidence, not
    LLM-generated speculation.
    """
    if not detected:
        return f"No suspicious activity detected for user {user_id}."

    parts = [f"Security analysis for user {user_id} identified the following:"]

    # Evidence narrative
    evidence_descriptions = {
        "new_device": "access from an unrecognized device",
        "new_location": "access from an unexpected geographic location",
        "unusual_login_time": "authentication outside normal working hours",
        "multiple_failed_logins": "multiple failed authentication attempts",
        "sensitive_patient_access": "access to sensitive patient records",
        "large_download": "unusually large file download volume",
        "bulk_record_access": "bulk patient record access",
        "high_records_deviation": "records accessed far exceeding daily baseline",
        "unrelated_patient_access": "access to patients outside the user's assignment",
        "slow_cumulative_exfiltration": "gradual long-term data accumulation pattern",
        "rapid_sequential_access": "rapid sequential access to multiple records",
        "after_hours_access": "system access after normal working hours",
        "high_byte_transfer": "unusually high data volume transferred",
    }

    for e in evidence[:8]:  # cap narrative length
        desc = evidence_descriptions.get(e, e.replace("_", " "))
        parts.append(f"  • {desc}")

    # Multi-threat correlation
    if len(detected) > 1:
        threat_names = [d.get("threat_type", "").replace("_", " ") for d in detected]
        parts.append(
            f"\nMultiple independent signals ({', '.join(threat_names)}) correlate "
            f"to the same user session, suggesting a coordinated event rather than "
            f"coincidental anomalies."
        )

    return "\n".join(parts)


# ── ConsolidatorAgent ────────────────────────────────────────────────────────

class ConsolidatorAgent:
    """Consolidates all analysis into a final human-readable security incident.

    Arivu mapping: mirrors ConsolidatorAgent.run(context) → {"answer": ...}

    Combines:
    - Planner output (agents run)
    - Detection results (evidence from each agent)
    - Analyzer output (correlation narrative)
    - Risk output (risk_score, risk_level)
    - Recommendation output (actions)

    Into one SecurityIncident and one Alert.

    The LLM, if available, is used to enrich the incident summary text.
    If no LLM is available, a deterministic template summary is produced.

    CRITICAL: The Consolidator NEVER modifies risk scores or recommendations.
    It only assembles and formats what the deterministic engines produced.
    """

    async def run(self, state: dict[str, Any]) -> dict[str, Any]:
        """Produce the final security incident and alert.

        Returns state delta: {"incident": SecurityIncident, "alert": Alert, ...}
        """
        from hcare_security.models.incident import (
            SecurityIncident, Alert, AlertStatus, CorrelatedEvent, SimulatedResponse
        )

        user_id = state.get(KEY_USER_ID, "unknown")
        user_profile = state.get(KEY_USER_PROFILE) or {}
        events = state.get(KEY_EVENTS, [])
        detection_results = state.get(KEY_DETECTION_RESULTS, [])
        analyzer_output = state.get(KEY_ANALYZER_OUTPUT, {})
        risk_output = state.get(KEY_RISK_OUTPUT, {})
        recommendation_output = state.get(KEY_RECOMMENDATION_OUTPUT, {})
        planner_output = state.get(KEY_PLANNER_OUTPUT, {})

        # Primary threat: the same rule the RiskEngine uses
        detected = [r for r in detection_results if r.get("detected")]
        if detected:
            primary = select_primary(detected)
        else:
            primary = {"threat_type": "NO_THREAT", "confidence": 0.0,
                       "severity": "INFO", "evidence": [], "anomaly_score": 0.0,
                       "recommended_actions": [], "affected_resources": []}

        threat_type = primary.get("threat_type", "NO_THREAT")
        threat_label = _THREAT_LABELS.get(threat_type, threat_type.replace("_", " ").title())

        # Aggregate evidence from ALL detected agents
        all_evidence: list[str] = []
        all_signals: list[dict] = []
        for r in detected:
            for e in r.get("evidence", []):
                if e not in all_evidence:
                    all_evidence.append(e)
            all_signals.extend(r.get("signals", []))

        # Build correlated event timeline
        timeline = _build_timeline(events, user_profile, primary.get("observed_on"))

        # Simulated responses (NOT real actions)
        simulated = [
            SimulatedResponse(
                action=action,
                simulated=True,
                details=f"[SIMULATED] {action} — no real action taken",
            )
            for action in recommendation_output.get("actions", [])
        ]

        # Build the full incident
        incident = SecurityIncident(
            threat_type=threat_type,
            threat_label=threat_label,
            affected_user=user_id,
            affected_user_role=user_profile.get("role") if isinstance(user_profile, dict)
                               else getattr(user_profile, "role", None),
            affected_resources=primary.get("affected_resources", [])[:20],
            risk_score=risk_output.get("risk_score", 0),
            risk_level=risk_output.get("risk_level", "LOW"),
            confidence=primary.get("confidence", 0.0),
            severity=primary.get("severity", "INFO"),
            evidence=all_evidence,
            signals=all_signals[:20],
            agent_results=detection_results,
            anomaly_score=primary.get("anomaly_score", 0.0),
            correlation_strength=risk_output.get("correlation_strength", 0.0),
            score_breakdown=risk_output.get("score_breakdown", {}),
            correlated_events=timeline,
            recommended_actions=recommendation_output.get("actions", []),
            simulated_responses=simulated,
            summary=await _generate_summary(
                threat_label, user_id, all_evidence,
                risk_output, recommendation_output,
                analyzer_output
            ),
            status=AlertStatus.NEW,
        )

        # Build the lightweight alert for the dashboard
        alert = Alert(
            incident_id=incident.incident_id,
            threat_type=threat_type,
            threat_label=threat_label,
            affected_user=user_id,
            affected_user_role=incident.affected_user_role,
            risk_score=incident.risk_score,
            risk_level=incident.risk_level,
            confidence=incident.confidence,
            severity=incident.severity,
            evidence_summary=all_evidence[:8],
            recommended_actions=recommendation_output.get("actions", [])[:5],
            status=AlertStatus.NEW,
        )

        consolidator_output = {
            "threat_type": threat_type,
            "threat_label": threat_label,
            "risk_score": incident.risk_score,
            "risk_level": incident.risk_level,
            "confidence": incident.confidence,
            "evidence_count": len(all_evidence),
            "actions_count": len(recommendation_output.get("actions", [])),
            "summary": incident.summary,
        }

        logger.info(
            f"[Consolidator] user={user_id} threat={threat_type} "
            f"risk={incident.risk_score} level={incident.risk_level}"
        )

        return {
            KEY_INCIDENT: incident,
            KEY_ALERT: alert,
            KEY_CONSOLIDATOR_OUTPUT: consolidator_output,
            "answer": incident.summary,
        }


_THREAT_LABELS = {
    "ACCOUNT_TAKEOVER": "Account Takeover",
    "INSIDER_THREAT": "Insider Threat / Privilege Abuse",
    "ABNORMAL_PATIENT_ACCESS": "Abnormal Patient-Record Access",
    "DATA_EXFILTRATION": "Data Exfiltration",
    "SLOW_DATA_EXFILTRATION": "Slow / Stealthy Data Exfiltration",
    "NO_THREAT": "No Threat Detected",
}


_EVENT_TEXT = {
    "LOGIN": "Signed in",
    "LOGOUT": "Signed out",
    "DEVICE_CHANGE": "Switched to a different device",
    "FILE_EXPORT": "Connected a USB drive",
    "AUTHORIZATION_FAILURE": "Access denied",
}


def _build_timeline(
    events: list[dict], profile: dict, day: str | None = None, limit: int = 12
) -> list:
    """Condense raw events into the steps an investigator should read, ending with the
    day the evidence comes from (or the latest day).

    Consecutive events of the same type, day, device and place become one step
    ("Opened 300 records of 100 patients"), marked with what is unusual about it.
    """
    from hcare_security.models.incident import CorrelatedEvent

    groups: list[list[dict]] = []
    key = previous = None
    for e in sorted(events, key=lambda e: str(e.get("timestamp", ""))):
        if day and str(e.get("timestamp", ""))[:10] > day:
            break
        k = (e.get("event_type"), str(e.get("timestamp", ""))[:10], e.get("device_id"),
             e.get("location"), e.get("success", True))
        now = datetime.fromisoformat(str(e["timestamp"]))
        # A long pause starts a new step, so a night visit is not merged into the day shift
        if k != key or now - previous > timedelta(hours=2):
            groups.append([])
            key = k
        groups[-1].append(e)
        previous = now

    steps = []
    for g in groups[-limit:]:
        first = g[0]
        etype = str(first.get("event_type", "EVENT"))
        start, end = str(first.get("timestamp", "")), str(g[-1].get("timestamp", ""))
        if etype == "PATIENT_RECORD_ACCESS":
            records = sum(int(e.get("records_accessed") or 0) for e in g)
            patients = len({e.get("patient_id") for e in g})
            text = f"Opened {records} record{'s' * (records != 1)} of {patients} patient{'s' * (patients != 1)}"
        elif etype == "FILE_DOWNLOAD":
            files = sum(int(e.get("files_downloaded") or 0) for e in g)
            mb = sum(int(e.get("bytes_transferred") or 0) for e in g) / 1_000_000
            text = f"Downloaded {files} file{'s' * (files != 1)} ({mb:.1f} MB)"
        elif etype == "LOGIN" and not first.get("success", True):
            text = f"Failed to sign in {len(g)} time{'s' * (len(g) != 1)}"
        else:
            text = _EVENT_TEXT.get(etype, etype.replace("_", " ").capitalize())

        unusual = []
        if profile:
            hour = int(start[11:13])
            if not profile["normal_hours_start"] <= hour < profile["normal_hours_end"]:
                unusual.append("outside working hours")
            if first.get("device_id") and first["device_id"] != profile["normal_device"]:
                unusual.append(f"unknown device {first['device_id']}")
            if first.get("location") and first["location"] != profile["normal_location"]:
                unusual.append(f"from {first['location']}")
        when = f"{start[:10]} {start[11:16]}"
        if end[11:16] != start[11:16]:
            when += f"–{end[11:16]}"
        steps.append(CorrelatedEvent(
            timestamp=when,
            event_type=etype,
            user_id=first.get("user_id", ""),
            description=text,
            risk_contribution=", ".join(unusual) or None,
        ))
    return steps


async def _generate_summary(
    threat_label: str,
    user_id: str,
    evidence: list[str],
    risk_output: dict,
    recommendation_output: dict,
    analyzer_output: dict,
) -> str:
    """Generate a human-readable incident summary.

    Uses LLM if available, otherwise falls back to a deterministic template.
    The LLM is used ONLY for text formatting — risk scores and evidence
    come from the deterministic engines.
    """
    from hcare_security import config

    risk_score = risk_output.get("risk_score", 0)
    risk_level = risk_output.get("risk_level", "UNKNOWN")
    actions = recommendation_output.get("actions", [])
    narrative = analyzer_output.get("correlation_narrative", "")

    # Always build the template summary first
    evidence_bullets = "\n".join(f"  • {e.replace('_', ' ').title()}" for e in evidence[:6])
    action_bullets = "\n".join(f"  • {a.replace('_', ' ').title()}" for a in actions[:4])

    template_summary = (
        f"SECURITY INCIDENT — {threat_label}\n"
        f"{'='*50}\n"
        f"User: {user_id} | Risk Score: {risk_score}/100 | Level: {risk_level}\n\n"
        f"Evidence Detected:\n{evidence_bullets or '  • No evidence collected'}\n\n"
        f"Recommended Actions (SIMULATED):\n{action_bullets or '  • Monitor'}\n\n"
        f"Analysis:\n{narrative[:500] if narrative else 'Analysis not available.'}\n\n"
        f"NOTE: All response actions are simulated. No real systems were modified."
    )

    if not config.LLM_ENABLED:
        return template_summary

    # Attempt LLM enrichment (explanation only — no new evidence invented)
    try:
        from openai import AsyncOpenAI
        client = AsyncOpenAI(api_key=config.OPENAI_API_KEY)
        prompt = (
            f"You are a security analyst writing a concise incident summary.\n"
            f"Threat: {threat_label}\n"
            f"User: {user_id}\n"
            f"Risk Score: {risk_score}/100 ({risk_level})\n"
            f"Evidence (DO NOT add evidence not listed here):\n{evidence_bullets}\n"
            f"Recommended Actions: {', '.join(actions[:4])}\n\n"
            f"Write a 3-sentence professional incident summary. "
            f"State only what the evidence shows. Do not speculate. "
            f"End with: 'All response actions are simulated.'"
        )
        response = await client.chat.completions.create(
            model=config.OPENAI_MODEL,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=200,
            temperature=0.2,
        )
        llm_summary = response.choices[0].message.content.strip()
        return (
            f"SECURITY INCIDENT — {threat_label}\n"
            f"{'='*50}\n"
            f"User: {user_id} | Risk Score: {risk_score}/100 | Level: {risk_level}\n\n"
            f"{llm_summary}\n\n"
            f"Evidence:\n{evidence_bullets}\n\n"
            f"Recommended Actions (SIMULATED):\n{action_bullets}"
        )
    except Exception as exc:
        logger.warning(f"LLM summary unavailable, using template: {exc}")
        return template_summary


__all__ = ["PlannerAgent", "ExecutorAgent", "AnalyzerAgent", "ConsolidatorAgent"]
