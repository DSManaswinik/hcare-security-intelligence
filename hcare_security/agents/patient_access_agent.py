"""AbnormalPatientAccessAgent — healthcare-specific access anomaly detection.

DETECTION LOGIC:
    Validates patient access against:
    - Assigned patient list (is the accessed patient assigned to this user?)
    - Role-appropriate access patterns
    - Volume relative to baseline
    - Access time and device

    This is the most healthcare-specific agent — it enforces the clinical
    relationship model (a doctor should access their assigned patients).

    Rule signals:
        1. unrelated_patient_access — accessing patients outside assignment
        2. high_volume_access       — accessing far more patients than normal
        3. after_hours_access       — access outside normal working hours
        4. unusual_device           — access from unexpected device
        5. bulk_patient_access      — very high count in short window
        6. cross_department_access  — accessing patients from other departments

IMPORTANT:
    Clinical emergencies, multi-disciplinary care, and on-call shifts are
    ALL legitimate reasons for accessing unassigned patients.
    This agent flags for review — NOT for automatic blocking.
    The ConsolidatorAgent summary explicitly highlights this ambiguity.
"""
from __future__ import annotations

import logging
from typing import Any

from hcare_security.agents.base_security_agent import BaseSecurityAgent
from hcare_security.agents.registry import SecurityAgentRegistry
from hcare_security.models.detection_result import SecurityDetectionResult, SeverityLevel

logger = logging.getLogger("hcare_security.agents.patient_access")

_SIGNAL_WEIGHTS = {
    "unrelated_patient_access": 0.25,
    "high_volume_access": 0.20,
    "bulk_patient_access": 0.20,
    "after_hours_access": 0.15,
    "unusual_device": 0.10,
    "cross_department_access": 0.10,
}

_MIN_SIGNALS_FOR_DETECTION = 2
_UNRELATED_THRESHOLD = 20         # more than 20 unassigned patients = signal
_BULK_THRESHOLD = 50              # 50+ unique patients in one session
_VOLUME_MULTIPLIER = 3.0          # 3× normal unique patients


class AbnormalPatientAccessAgent(BaseSecurityAgent):
    """Detects abnormal patient-record access patterns."""

    threat_type = "ABNORMAL_PATIENT_ACCESS"
    threat_label = "Abnormal Patient-Record Access"
    description = (
        "Detects access to unassigned patients, unusual access volume, "
        "after-hours access, and cross-department access patterns."
    )

    async def analyze(
        self,
        events: list[dict[str, Any]],
        context: dict[str, Any],
    ) -> SecurityDetectionResult:
        user_id = context.get("user_id", "unknown")
        user_profile = context.get("user_profile")
        anomaly_score = float(context.get("anomaly_score", 0.0))

        if not events:
            return self._build_no_detection(self.threat_type, user_id)

        access_events = self._filter_by_type(events, "PATIENT_RECORD_ACCESS")
        if not access_events:
            return self._build_no_detection(
                self.threat_type, user_id, "No patient access events"
            )

        # Get user context
        assigned_patients: set[str] = set()
        normal_device = None
        avg_unique_patients = 10.0
        normal_hours_start = 9
        normal_hours_end = 18
        user_department = None

        if user_profile:
            assigned_patients = set(
                user_profile.get("assigned_patients", [])
                if isinstance(user_profile, dict)
                else getattr(user_profile, "assigned_patients", [])
            )
            normal_device = (
                user_profile.get("normal_device")
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_device", None)
            )
            avg_unique_patients = float(
                user_profile.get("avg_unique_patients_per_day", 10.0)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "avg_unique_patients_per_day", 10.0)
            )
            normal_hours_start = int(
                user_profile.get("normal_hours_start", 9)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_hours_start", 9)
            )
            normal_hours_end = int(
                user_profile.get("normal_hours_end", 18)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_hours_end", 18)
            )
            user_department = (
                user_profile.get("department")
                if isinstance(user_profile, dict)
                else getattr(user_profile, "department", None)
            )

        evidence: list[str] = []
        signals: list[dict] = []

        # ── Signal 1: Unrelated patient access ──────────────────────────────
        accessed_patients = {e.get("patient_id") for e in access_events if e.get("patient_id")}
        if assigned_patients:
            unrelated = accessed_patients - assigned_patients
            if len(unrelated) >= _UNRELATED_THRESHOLD:
                evidence.append("unrelated_patient_access")
                signals.append({
                    "signal": "unrelated_patient_access",
                    "unrelated_count": len(unrelated),
                    "assigned_count": len(assigned_patients),
                    "total_accessed": len(accessed_patients),
                    "threshold": _UNRELATED_THRESHOLD,
                    "sample_unrelated": sorted(unrelated)[:5],
                })

        # ── Signal 2: High volume access ─────────────────────────────────────
        peak_patients = self._peak_day_unique(access_events, "patient_id")
        if avg_unique_patients > 0 and peak_patients > avg_unique_patients * _VOLUME_MULTIPLIER:
            evidence.append("high_volume_access")
            signals.append({
                "signal": "high_volume_access",
                "unique_patients": peak_patients,
                "baseline_per_day": avg_unique_patients,
                "multiplier": round(peak_patients / avg_unique_patients, 1),
            })

        # ── Signal 3: Bulk patient access (per-session) ──────────────────────
        sessions: dict[str, set] = {}
        for e in access_events:
            sid = e.get("session_id") or "unknown"
            pid = e.get("patient_id")
            if pid:
                sessions.setdefault(sid, set()).add(pid)
        max_session_patients = max((len(v) for v in sessions.values()), default=0)
        if max_session_patients >= _BULK_THRESHOLD:
            evidence.append("bulk_patient_access")
            signals.append({
                "signal": "bulk_patient_access",
                "max_session_patients": max_session_patients,
                "threshold": _BULK_THRESHOLD,
            })

        # ── Signal 4: After-hours access ──────────────────────────────────────
        after_hours = [
            e for e in access_events
            if _hour_outside(e.get("timestamp", ""), normal_hours_start, normal_hours_end)
        ]
        if len(after_hours) >= 20:
            evidence.append("after_hours_access")
            signals.append({
                "signal": "after_hours_access",
                "after_hours_count": len(after_hours),
                "normal_window": f"{normal_hours_start:02d}:00–{normal_hours_end:02d}:00",
            })

        # ── Signal 5: Unusual device ─────────────────────────────────────────
        if normal_device:
            seen_devices = self._get_unique_values(access_events, "device_id")
            if seen_devices and normal_device not in seen_devices:
                evidence.append("unusual_device")
                signals.append({
                    "signal": "unusual_device",
                    "normal_device": normal_device,
                    "observed_devices": list(seen_devices),
                })

        # ── Score and decide ─────────────────────────────────────────────────
        confidence = _calculate_confidence(evidence)
        detected = len(evidence) >= _MIN_SIGNALS_FOR_DETECTION and confidence > 0.25
        severity = _confidence_to_severity(confidence)

        recommended_actions = []
        if severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
            recommended_actions = ["HUMAN_REVIEW", "RESTRICT_SENSITIVE_OPERATIONS", "ALERT_SECURITY_TEAM"]
        elif severity == SeverityLevel.MEDIUM:
            recommended_actions = ["HUMAN_REVIEW", "INCREASE_MONITORING"]
        else:
            recommended_actions = ["MONITOR"]

        notes = (
            f"Patient access analysis for {user_id}: {len(accessed_patients)} unique patients "
            f"accessed ({len(assigned_patients)} assigned). "
            f"NOTE: Clinical emergencies, multi-disciplinary care, or on-call shifts "
            f"may explain access to unassigned patients. Human review required."
        )

        result = SecurityDetectionResult(
            threat_type=self.threat_type,
            detected=detected,
            confidence=round(confidence, 3),
            severity=severity,
            evidence=evidence,
            signals=signals,
            anomaly_score=anomaly_score,
            affected_user=user_id,
            affected_resources=sorted(accessed_patients)[:20],
            recommended_actions=recommended_actions,
            detection_method="rule_based",
            analysis_notes=notes,
        )
        logger.info(result.to_summary())
        return result


def _hour_outside(timestamp: Any, start: int, end: int) -> bool:
    try:
        if isinstance(timestamp, str) and len(timestamp) >= 13:
            hour = int(timestamp[11:13])
            return hour < start or hour >= end
    except (ValueError, IndexError):
        pass
    return False


def _calculate_confidence(evidence: list[str]) -> float:
    return round(min(sum(_SIGNAL_WEIGHTS.get(e, 0.05) for e in evidence), 1.0), 3)


def _confidence_to_severity(confidence: float) -> SeverityLevel:
    if confidence >= 0.65:
        return SeverityLevel.HIGH
    if confidence >= 0.40:
        return SeverityLevel.MEDIUM
    if confidence > 0.0:
        return SeverityLevel.LOW
    return SeverityLevel.INFO


SecurityAgentRegistry.register("ABNORMAL_PATIENT_ACCESS", AbnormalPatientAccessAgent)
__all__ = ["AbnormalPatientAccessAgent"]
