"""AccountTakeoverAgent — detects suspicious use of valid credentials.

DETECTION LOGIC:
    Uses deterministic rules to identify signals that, in combination,
    suggest account takeover (legitimate credentials used by an unauthorized party).

    Rule signals:
        1. new_device          — device not in user's profile
        2. new_location        — location not matching user's normal location
        3. unusual_login_time  — login outside normal working hours
        4. multiple_failed_logins — brute-force precursor
        5. sensitive_patient_access — access to sensitive records post-login
        6. large_download       — bulk data transfer after suspicious login
        7. rapid_sequential_access — many records accessed in a short window

    Confidence calculation:
        Each signal has a weight. Confidence = sum(matched_weights).
        Capped at 1.0. Requires at least 2 signals for detection=True.

IMPORTANT:
    A new device or new location alone does NOT trigger detection.
    The system requires corroborating signals.
    Single anomalies are noted but do not produce an alert.

    Account takeover detection is designed to minimize false positives
    on legitimate travel or device changes.
"""
from __future__ import annotations

import logging
from typing import Any

from hcare_security.agents.base_security_agent import BaseSecurityAgent
from hcare_security.agents.registry import SecurityAgentRegistry
from hcare_security.models.detection_result import (
    SecurityDetectionResult, SeverityLevel
)

logger = logging.getLogger("hcare_security.agents.ato")

# ── Signal weights (must sum ≤ 1.0 when all fire; calibrate for production) ──
_SIGNAL_WEIGHTS = {
    "new_device": 0.18,
    "new_location": 0.17,
    "unusual_login_time": 0.15,
    "multiple_failed_logins": 0.15,
    "mfa_failure": 0.12,
    "sensitive_patient_access": 0.12,
    "large_download": 0.11,
    "rapid_sequential_access": 0.10,
}

_MIN_SIGNALS_FOR_DETECTION = 2
# Someone else using the account must show in HOW it was accessed. Heavy downloads
# from the user's own device at normal hours are not evidence of a takeover.
_IDENTITY_SIGNALS = {
    "new_device", "new_location", "unusual_login_time", "multiple_failed_logins", "mfa_failure",
}
_LARGE_DOWNLOAD_BYTES = 50_000_000       # 50 MB
_LARGE_DOWNLOAD_FILES = 50
_RAPID_ACCESS_COUNT = 15                  # 15+ records within 30 minutes
_UNUSUAL_HOUR_START = 22                  # 10 PM
_UNUSUAL_HOUR_END = 6                     # 6 AM (midnight to 6 AM = unusual)


class AccountTakeoverAgent(BaseSecurityAgent):
    """Detects Account Takeover via deterministic rule-based signal scoring.

    All signals must come from observed events.
    No signal is invented or inferred without evidence.
    """

    threat_type = "ACCOUNT_TAKEOVER"
    threat_label = "Account Takeover"
    description = (
        "Detects suspicious use of valid credentials: new device, new location, "
        "unusual login time, and abnormal post-login activity."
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
            return self._build_no_detection(
                self.threat_type, user_id, "No events to analyze"
            )

        login_events = self._filter_by_type(events, "LOGIN")
        access_events = self._filter_by_type(events, "PATIENT_RECORD_ACCESS")
        download_events = self._filter_by_type(
            events, "FILE_DOWNLOAD", "FILE_EXPORT"
        )
        device_change_events = self._filter_by_type(events, "DEVICE_CHANGE")

        evidence: list[str] = []
        signals: list[dict] = []

        # ── Signal 1: New device ────────────────────────────────────────────
        if user_profile:
            normal_device = (
                user_profile.get("normal_device")
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_device", None)
            )
            seen_devices = self._get_unique_values(events, "device_id")
            new_devices = {
                d for d in seen_devices if d and d != normal_device
            }
            if new_devices or device_change_events:
                evidence.append("new_device")
                signals.append({
                    "signal": "new_device",
                    "normal_device": normal_device,
                    "observed_devices": list(new_devices),
                    "device_changes": len(device_change_events),
                })

        # ── Signal 2: New location ──────────────────────────────────────────
        if user_profile:
            normal_location = (
                user_profile.get("normal_location")
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_location", None)
            )
            seen_locations = self._get_unique_values(events, "location")
            new_locations = {
                loc for loc in seen_locations
                if loc and loc != normal_location
            }
            if new_locations:
                evidence.append("new_location")
                signals.append({
                    "signal": "new_location",
                    "normal_location": normal_location,
                    "observed_locations": list(new_locations),
                })

        # ── Signal 3: Unusual login time ────────────────────────────────────
        for event in login_events:
            ts = event.get("timestamp", "")
            hour = _extract_hour(ts)
            if hour is not None and _is_unusual_hour(hour):
                if "unusual_login_time" not in evidence:
                    evidence.append("unusual_login_time")
                    signals.append({
                        "signal": "unusual_login_time",
                        "login_hour": hour,
                        "normal_window": "09:00–18:00",
                    })
                break

        # ── Signal 4: Multiple failed logins ────────────────────────────────
        failed_logins = [
            e for e in login_events if not e.get("success", True)
        ]
        if len(failed_logins) >= 3:
            evidence.append("multiple_failed_logins")
            signals.append({
                "signal": "multiple_failed_logins",
                "count": len(failed_logins),
                "threshold": 3,
            })

        # ── Signal 5: Sensitive patient access ──────────────────────────────
        if user_profile:
            assigned = (
                user_profile.get("assigned_patients", [])
                if isinstance(user_profile, dict)
                else getattr(user_profile, "assigned_patients", [])
            )
            unassigned_accesses = [
                e for e in access_events if e.get("patient_id") not in assigned
            ]
            # Admins and reception have no assigned patients, so this says nothing about them
            if assigned and len(unassigned_accesses) >= 5:
                evidence.append("sensitive_patient_access")
                signals.append({
                    "signal": "sensitive_patient_access",
                    "unassigned_accesses": len(unassigned_accesses),
                    "total_accesses": len(access_events),
                })

        # ── Signal 6: Large download ─────────────────────────────────────────
        total_bytes = self._peak_day(download_events, "bytes_transferred")
        total_files = self._peak_day(download_events, "files_downloaded")
        if total_bytes >= _LARGE_DOWNLOAD_BYTES or total_files >= _LARGE_DOWNLOAD_FILES:
            evidence.append("large_download")
            signals.append({
                "signal": "large_download",
                "total_bytes": total_bytes,
                "total_files": total_files,
                "threshold_bytes": _LARGE_DOWNLOAD_BYTES,
                "threshold_files": _LARGE_DOWNLOAD_FILES,
            })

        # ── Signal 7: Rapid sequential access ───────────────────────────────
        if len(access_events) >= _RAPID_ACCESS_COUNT:
            max_burst = self._max_in_window(access_events)
            if max_burst >= _RAPID_ACCESS_COUNT:
                evidence.append("rapid_sequential_access")
                signals.append({
                    "signal": "rapid_sequential_access",
                    "max_accesses_in_30_min": max_burst,
                    "threshold": _RAPID_ACCESS_COUNT,
                })

        # ── Score and decide ────────────────────────────────────────────────
        confidence = _calculate_confidence(evidence)
        detected = (
            # Opening records quickly is normal on a busy shift, so it does not count here
            len(set(evidence) - {"rapid_sequential_access"}) >= _MIN_SIGNALS_FOR_DETECTION
            and confidence > 0.25
            and bool(_IDENTITY_SIGNALS & set(evidence))
        )
        severity = _confidence_to_severity(confidence)

        # Preliminary recommended actions (advisory to Recommendation Engine)
        recommended_actions = _build_recommendations(evidence, severity)

        # Gather affected resources
        affected_resources = list({
            e.get("patient_id") for e in access_events if e.get("patient_id")
        })[:20]

        notes = _build_analysis_notes(evidence, user_id, confidence)

        result = SecurityDetectionResult(
            threat_type=self.threat_type,
            detected=detected,
            confidence=confidence,
            severity=severity,
            evidence=evidence,
            signals=signals,
            anomaly_score=anomaly_score,
            affected_user=user_id,
            affected_resources=affected_resources,
            recommended_actions=recommended_actions,
            detection_method="rule_based",
            analysis_notes=notes,
        )

        logger.info(result.to_summary())
        return result


# ── Helpers ──────────────────────────────────────────────────────────────────

def _extract_hour(timestamp: Any) -> int | None:
    """Extract the hour from an ISO timestamp string or datetime object."""
    try:
        if isinstance(timestamp, str) and "T" in timestamp:
            return int(timestamp[11:13])
        from datetime import datetime
        if hasattr(timestamp, "hour"):
            return timestamp.hour
    except (ValueError, IndexError, TypeError):
        pass
    return None


def _is_unusual_hour(hour: int) -> bool:
    """True if the hour is outside normal working hours (9 AM – 10 PM)."""
    # Unusual: midnight to 6 AM or 10 PM to midnight
    return hour < 6 or hour >= _UNUSUAL_HOUR_START


def _calculate_confidence(evidence: list[str]) -> float:
    """Sum signal weights for matched evidence. Capped at 1.0."""
    total = sum(_SIGNAL_WEIGHTS.get(e, 0.05) for e in evidence)
    return round(min(total, 1.0), 3)


def _confidence_to_severity(confidence: float) -> SeverityLevel:
    if confidence >= 0.75:
        return SeverityLevel.CRITICAL
    if confidence >= 0.55:
        return SeverityLevel.HIGH
    if confidence >= 0.30:
        return SeverityLevel.MEDIUM
    if confidence > 0.0:
        return SeverityLevel.LOW
    return SeverityLevel.INFO


def _build_recommendations(evidence: list[str], severity: SeverityLevel) -> list[str]:
    """Build preliminary recommended actions based on evidence and severity."""
    actions = []
    if severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
        actions.append("REQUIRE_REAUTHENTICATION")
        actions.append("ALERT_SECURITY_TEAM")
        actions.append("CREATE_INCIDENT")
    if "large_download" in evidence or "sensitive_patient_access" in evidence:
        actions.append("RESTRICT_SENSITIVE_OPERATIONS")
        actions.append("RESTRICT_BULK_DOWNLOADS")
    if "new_device" in evidence or "new_location" in evidence:
        actions.append("STEP_UP_MFA")
    if "multiple_failed_logins" in evidence:
        actions.append("BLOCK_ACCOUNT_TEMPORARILY")
    if not actions:
        actions.append("INCREASE_MONITORING")
    return actions


def _build_analysis_notes(
    evidence: list[str],
    user_id: str,
    confidence: float,
) -> str:
    """Build a plain-language analysis note."""
    if not evidence:
        return f"No ATO signals detected for {user_id}."
    signal_str = ", ".join(e.replace("_", " ") for e in evidence)
    return (
        f"ATO analysis for {user_id}: {len(evidence)} signal(s) detected "
        f"({signal_str}). Rule-based confidence: {confidence:.0%}. "
        f"This is evidence of suspicious activity — not confirmation of malicious intent. "
        f"Human review is recommended."
    )


# ── Self-register ─────────────────────────────────────────────────────────────
SecurityAgentRegistry.register("ACCOUNT_TAKEOVER", AccountTakeoverAgent)

__all__ = ["AccountTakeoverAgent"]
