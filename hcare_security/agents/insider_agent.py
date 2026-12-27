"""InsiderThreatAgent — detects abnormal behavior by legitimate users.

DETECTION LOGIC:
    Compares current-window activity against the user's behavioral baseline.
    A significant spike in records, downloads, or API calls by an otherwise
    legitimate user is the primary signal.

    Rule signals:
        1. high_records_deviation   — records far exceed daily baseline
        2. bulk_record_access       — single session with unusually high count
        3. large_download           — download volume exceeds normal
        4. high_byte_transfer       — bytes transferred exceed normal
        5. after_hours_access       — access outside normal working hours
        6. rapid_sequential_access  — burst of sequential accesses

IMPORTANT:
    Abnormal volume does NOT automatically mean malicious intent.
    Legitimate clinical scenarios (mass patient transfer, audit, emergency)
    can produce similar patterns.  This agent raises a flag for human review.
    The ConsolidatorAgent summary explicitly notes this ambiguity.
"""
from __future__ import annotations

import logging
from typing import Any

from hcare_security.agents.base_security_agent import BaseSecurityAgent
from hcare_security.agents.registry import SecurityAgentRegistry
from hcare_security.models.detection_result import SecurityDetectionResult, SeverityLevel

logger = logging.getLogger("hcare_security.agents.insider")

_SIGNAL_WEIGHTS = {
    "high_records_deviation": 0.25,
    "bulk_record_access": 0.20,
    "large_download": 0.18,
    "high_byte_transfer": 0.15,
    "after_hours_access": 0.10,
    "rapid_sequential_access": 0.12,
    "after_hours_usb": 0.25,
    "usb_model_match": 0.25,
}

_MIN_SIGNALS_FOR_DETECTION = 2
_BULK_SESSION_THRESHOLD = 100      # records in a single session
_LARGE_DOWNLOAD_FILES = 30
_LARGE_BYTES = 20_000_000          # 20 MB
_DEVIATION_MULTIPLIER = 5.0        # 5× baseline = high deviation signal


class InsiderThreatAgent(BaseSecurityAgent):
    """Detects Insider Threat / Privilege Abuse via behavioral deviation."""

    threat_type = "INSIDER_THREAT"
    threat_label = "Insider Threat / Privilege Abuse"
    description = (
        "Detects abnormal behavior by legitimate users: records far exceeding "
        "daily baseline, bulk downloads, and unusual access patterns."
    )

    async def analyze(
        self,
        events: list[dict[str, Any]],
        context: dict[str, Any],
    ) -> SecurityDetectionResult:
        user_id = context.get("user_id", "unknown")
        user_profile = context.get("user_profile")
        anomaly_score = float(context.get("anomaly_score", 0.0))
        behavior_deviation = float(context.get("behavior_deviation", 0.0))

        if not events:
            return self._build_no_detection(self.threat_type, user_id)

        access_events = self._filter_by_type(events, "PATIENT_RECORD_ACCESS")
        download_events = self._filter_by_type(events, "FILE_DOWNLOAD", "FILE_EXPORT")

        evidence: list[str] = []
        signals: list[dict] = []

        # ── Signal 1: High records deviation ───────────────────────────────
        avg_records = 30.0
        if user_profile:
            avg_records = float(
                user_profile.get("avg_records_per_day", 30.0)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "avg_records_per_day", 30.0)
            )
        total_records = self._peak_day(access_events, "records_accessed")
        if avg_records > 0 and total_records > avg_records * _DEVIATION_MULTIPLIER:
            evidence.append("high_records_deviation")
            signals.append({
                "signal": "high_records_deviation",
                "actual": total_records,
                "baseline_per_day": avg_records,
                "multiplier": round(total_records / avg_records, 1),
                "threshold_multiplier": _DEVIATION_MULTIPLIER,
            })

        # ── Signal 2: Bulk access in a single session ───────────────────────
        sessions: dict[str, list] = {}
        for e in access_events:
            sid = e.get("session_id") or "unknown"
            sessions.setdefault(sid, []).append(e)
        max_session = max((len(v) for v in sessions.values()), default=0)
        if max_session >= _BULK_SESSION_THRESHOLD:
            evidence.append("bulk_record_access")
            signals.append({
                "signal": "bulk_record_access",
                "max_session_records": max_session,
                "threshold": _BULK_SESSION_THRESHOLD,
            })

        # ── Signal 3: Large download ────────────────────────────────────────
        total_files = self._peak_day(download_events, "files_downloaded")
        if total_files >= _LARGE_DOWNLOAD_FILES:
            evidence.append("large_download")
            signals.append({
                "signal": "large_download",
                "total_files": total_files,
                "threshold": _LARGE_DOWNLOAD_FILES,
            })

        # ── Signal 4: High byte transfer ────────────────────────────────────
        total_bytes = self._peak_day(download_events, "bytes_transferred")
        avg_bytes = 10_000.0
        if user_profile:
            avg_bytes = float(
                user_profile.get("avg_bytes_per_day", 10_000.0)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "avg_bytes_per_day", 10_000.0)
            )
        if total_bytes >= _LARGE_BYTES or (avg_bytes > 0 and total_bytes > avg_bytes * 10):
            evidence.append("high_byte_transfer")
            signals.append({
                "signal": "high_byte_transfer",
                "total_bytes": total_bytes,
                "threshold": _LARGE_BYTES,
            })

        # ── Signal 5: After-hours access ────────────────────────────────────
        hours_start = 9
        hours_end = 18
        if user_profile:
            hours_start = int(
                user_profile.get("normal_hours_start", 9)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_hours_start", 9)
            )
            hours_end = int(
                user_profile.get("normal_hours_end", 18)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "normal_hours_end", 18)
            )
        after_hours = [
            e for e in access_events
            if _hour_outside(e.get("timestamp", ""), hours_start, hours_end)
        ]
        if len(after_hours) > 10:
            evidence.append("after_hours_access")
            signals.append({
                "signal": "after_hours_access",
                "after_hours_count": len(after_hours),
                "normal_window": f"{hours_start:02d}:00–{hours_end:02d}:00",
            })

        # ── Signal 6: Rapid sequential access ──────────────────────────────
        burst = self._max_in_window(access_events)
        if burst >= 50:
            evidence.append("rapid_sequential_access")
            signals.append({"signal": "rapid_sequential_access", "max_accesses_in_30_min": burst})

        # ── Signal 7: USB copying outside the shift ─────────────────────────
        usb = [e for e in events if e.get("event_type") == "FILE_EXPORT"
               and _hour_outside(e.get("timestamp", ""), hours_start, hours_end)]
        if usb:
            evidence.append("after_hours_usb")
            signals.append({"signal": "after_hours_usb", "count": len(usb)})

        # ── Signal 8: the trained model recognises the pattern ──────────────
        # One signal among several. Two are needed, so the model cannot alert alone.
        day = str(events[0].get("timestamp", ""))[:10]
        if day in context.get("usb_model_days", ()):
            evidence.append("usb_model_match")
            signals.append({"signal": "usb_model_match"})

        confidence = _calculate_confidence(evidence)
        # Boost confidence if UEBA also flagged anomaly
        if behavior_deviation > 0.5:
            confidence = min(confidence + 0.10, 1.0)

        detected = len(evidence) >= _MIN_SIGNALS_FOR_DETECTION and confidence > 0.25
        severity = _confidence_to_severity(confidence)

        recommended_actions = []
        if severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
            recommended_actions = ["ALERT_SECURITY_TEAM", "RESTRICT_BULK_DOWNLOADS", "HUMAN_REVIEW", "CREATE_INCIDENT"]
        elif severity == SeverityLevel.MEDIUM:
            recommended_actions = ["INCREASE_MONITORING", "HUMAN_REVIEW"]
        else:
            recommended_actions = ["MONITOR"]

        notes = (
            f"Insider threat analysis for {user_id}: {len(evidence)} signal(s). "
            f"Busiest day: {total_records} records (baseline={avg_records:.0f}/day). "
            f"NOTE: Abnormal volume may have legitimate clinical explanations. "
            f"Human review recommended."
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
    total = sum(_SIGNAL_WEIGHTS.get(e, 0.05) for e in evidence)
    return round(min(total, 1.0), 3)


def _confidence_to_severity(confidence: float) -> SeverityLevel:
    if confidence >= 0.70:
        return SeverityLevel.CRITICAL
    if confidence >= 0.45:
        return SeverityLevel.HIGH
    if confidence >= 0.25:
        return SeverityLevel.MEDIUM
    if confidence > 0.0:
        return SeverityLevel.LOW
    return SeverityLevel.INFO


SecurityAgentRegistry.register("INSIDER_THREAT", InsiderThreatAgent)
__all__ = ["InsiderThreatAgent"]
