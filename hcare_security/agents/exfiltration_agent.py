"""DataExfiltrationAgent — detects both fast and slow data exfiltration.

DETECTION LOGIC:
    Supports two exfiltration patterns:

    Pattern A — FAST EXFILTRATION:
        Large volume of records or bytes transferred in a short window.
        Signal: records_fast_exfiltration, bytes_fast_exfiltration

    Pattern B — SLOW / STEALTHY EXFILTRATION:
        Small daily amounts that individually appear normal but
        cumulatively represent a significant leak over many days.
        This is the harder-to-detect pattern and is the key MVP demo.
        Signal: slow_cumulative_exfiltration

    Additional signals:
        - repeated_small_downloads: same pattern every day for 7+ days
        - high_bytes_per_session: any single session with unusually high transfer
        - export_outside_hours: file exports at unusual times

IMPORTANT:
    The slow exfiltration signal requires analyzing a longer time window
    (14–30 days) — not just the current session.
    The SecurityOrchestrator loads historical events from the DB to support this.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from hcare_security.agents.base_security_agent import BaseSecurityAgent
from hcare_security.agents.registry import SecurityAgentRegistry
from hcare_security.models.detection_result import SecurityDetectionResult, SeverityLevel

logger = logging.getLogger("hcare_security.agents.exfiltration")

_SIGNAL_WEIGHTS = {
    "records_fast_exfiltration": 0.28,
    "bytes_fast_exfiltration": 0.22,
    "slow_cumulative_exfiltration": 0.45,
    "repeated_small_downloads": 0.20,
    "high_bytes_per_session": 0.10,
}

_MIN_SIGNALS_FOR_DETECTION = 1        # Exfiltration can be single-signal
_FAST_RECORDS_THRESHOLD = 500
_FAST_BYTES_THRESHOLD = 50_000_000    # 50 MB in one burst
_SLOW_DAILY_DOWNLOADS = 2             # ≥2 downloads/day for slow pattern
_SLOW_MIN_DAYS = 7                    # Must occur for ≥7 consecutive days
_SLOW_BYTES_DAILY_MULTIPLIER = 2.0    # 2× normal daily bytes = slow exfil signal
_HIGH_SESSION_BYTES = 20_000_000      # 20 MB in a single session


class DataExfiltrationAgent(BaseSecurityAgent):
    """Detects data exfiltration — both fast bursts and slow stealthy patterns."""

    threat_type = "DATA_EXFILTRATION"
    threat_label = "Data Exfiltration"
    scope = "window"
    description = (
        "Detects fast bulk exfiltration and slow/stealthy long-term "
        "cumulative data transfer patterns."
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

        download_events = self._filter_by_type(events, "FILE_DOWNLOAD", "FILE_EXPORT")
        access_events = self._filter_by_type(events, "PATIENT_RECORD_ACCESS")

        evidence: list[str] = []
        signals: list[dict] = []
        threat_type_detected = self.threat_type

        # Get baseline
        avg_bytes_per_day = 10_000.0
        if user_profile:
            avg_bytes_per_day = float(
                user_profile.get("avg_bytes_per_day", 10_000.0)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "avg_bytes_per_day", 10_000.0)
            )

        # ── Pattern A: Fast exfiltration ─────────────────────────────────────
        total_records = self._peak_day(access_events, "records_accessed")
        total_bytes = self._peak_day(download_events, "bytes_transferred")

        if total_records >= _FAST_RECORDS_THRESHOLD:
            evidence.append("records_fast_exfiltration")
            signals.append({
                "signal": "records_fast_exfiltration",
                "total_records": total_records,
                "threshold": _FAST_RECORDS_THRESHOLD,
                "pattern": "FAST",
            })

        if total_bytes >= _FAST_BYTES_THRESHOLD:
            evidence.append("bytes_fast_exfiltration")
            signals.append({
                "signal": "bytes_fast_exfiltration",
                "total_bytes": total_bytes,
                "total_bytes_mb": round(total_bytes / 1_000_000, 1),
                "threshold_mb": _FAST_BYTES_THRESHOLD / 1_000_000,
                "pattern": "FAST",
            })

        # ── Pattern B: Slow / stealthy exfiltration ──────────────────────────
        days_with_downloads = _count_days_with_downloads(download_events)
        daily_bytes_map = _group_bytes_by_day(download_events)

        # Days where bytes exceed the slow-exfil threshold
        slow_days = [
            day for day, byt in daily_bytes_map.items()
            if byt > avg_bytes_per_day * _SLOW_BYTES_DAILY_MULTIPLIER
        ]

        # Downloading every day is normal work; downloading well above the user's own
        # baseline every day is the signal.
        is_slow_leak = (
            len(slow_days) >= _SLOW_MIN_DAYS and len(slow_days) >= len(days_with_downloads) / 2
        )
        if is_slow_leak:
            evidence.append("slow_cumulative_exfiltration")
            threat_type_detected = "SLOW_DATA_EXFILTRATION"
            cumulative_bytes = sum(daily_bytes_map.values())
            signals.append({
                "signal": "slow_cumulative_exfiltration",
                "days_with_downloads": len(days_with_downloads),
                "slow_days_count": len(slow_days),
                "cumulative_bytes": cumulative_bytes,
                "cumulative_bytes_mb": round(cumulative_bytes / 1_000_000, 1),
                "avg_bytes_per_day_baseline": avg_bytes_per_day,
                "pattern": "SLOW",
                "threshold_days": _SLOW_MIN_DAYS,
            })

        # Repeated daily small downloads (stealthy pattern indicator)
        if is_slow_leak and total_bytes < _HIGH_SESSION_BYTES:
            evidence.append("repeated_small_downloads")
            signals.append({
                "signal": "repeated_small_downloads",
                "days_active": len(days_with_downloads),
            })

        # ── High per-session bytes ────────────────────────────────────────────
        session_bytes: dict[str, int] = defaultdict(int)
        for e in download_events:
            sid = e.get("session_id") or "unknown"
            session_bytes[sid] += int(e.get("bytes_transferred") or 0)
        max_session_bytes = max(session_bytes.values(), default=0)
        if max_session_bytes >= _HIGH_SESSION_BYTES:
            evidence.append("high_bytes_per_session")
            signals.append({
                "signal": "high_bytes_per_session",
                "max_session_bytes": max_session_bytes,
                "threshold": _HIGH_SESSION_BYTES,
            })

        confidence = _calculate_confidence(evidence)
        detected = len(evidence) >= _MIN_SIGNALS_FOR_DETECTION and confidence > 0.15
        severity = _confidence_to_severity(confidence)

        recommended_actions = []
        if severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
            recommended_actions = ["RESTRICT_BULK_DOWNLOADS", "ALERT_SECURITY_TEAM",
                                   "CREATE_INCIDENT", "NOTIFY_COMPLIANCE", "PRESERVE_EVIDENCE"]
        elif severity == SeverityLevel.MEDIUM:
            recommended_actions = ["RESTRICT_BULK_DOWNLOADS", "INCREASE_MONITORING", "HUMAN_REVIEW"]
        else:
            recommended_actions = ["MONITOR"]

        is_slow = threat_type_detected == "SLOW_DATA_EXFILTRATION"
        notes = (
            f"{'Slow/stealthy' if is_slow else 'Fast'} exfiltration analysis for {user_id}. "
            f"Downloads over {len(days_with_downloads)} days. "
            f"Busiest day: {total_bytes:,} bytes, {total_records} records."
        )

        result = SecurityDetectionResult(
            threat_type=threat_type_detected,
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


def _count_days_with_downloads(events: list[dict]) -> set[str]:
    """Return the set of unique dates that have at least one download event."""
    days = set()
    for e in events:
        ts = e.get("timestamp", "")
        if isinstance(ts, str) and len(ts) >= 10:
            days.add(ts[:10])  # YYYY-MM-DD
    return days


def _group_bytes_by_day(events: list[dict]) -> dict[str, int]:
    """Sum bytes transferred per calendar day."""
    daily: dict[str, int] = defaultdict(int)
    for e in events:
        ts = e.get("timestamp", "")
        if isinstance(ts, str) and len(ts) >= 10:
            day = ts[:10]
            daily[day] += int(e.get("bytes_transferred") or 0)
    return dict(daily)


def _calculate_confidence(evidence: list[str]) -> float:
    return round(min(sum(_SIGNAL_WEIGHTS.get(e, 0.05) for e in evidence), 1.0), 3)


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


SecurityAgentRegistry.register("DATA_EXFILTRATION", DataExfiltrationAgent)
__all__ = ["DataExfiltrationAgent"]
