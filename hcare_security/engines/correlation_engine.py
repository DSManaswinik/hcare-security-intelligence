"""CorrelationEngine — deterministic event correlation service.

Connects related security events using shared attributes:
    - user_id, session_id, device_id, ip_address
    - time windows (5 min / 30 min / 24h / 7d / 30d)
    - event type sequences

The engine produces a CorrelationResult that feeds into the RiskEngine.
It does NOT use ML or LLM — all correlations are rule-based and auditable.

Production mapping:
    MVP: in-process Python list operations
    Production: Apache Flink / Spark Streaming / SIEM correlation rules
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

logger = logging.getLogger("hcare_security.engines.correlation")


@dataclass
class CorrelationResult:
    """Output of the CorrelationEngine."""
    user_id: str
    correlation_strength: float          # 0.0 – 1.0
    correlated_sessions: list[str]       # session IDs that share signals
    shared_devices: list[str]
    shared_locations: list[str]
    event_sequences: list[str]           # detected suspicious sequences
    time_window_minutes: int
    total_events_correlated: int
    notes: str = ""


class CorrelationEngine:
    """Deterministic rule-based event correlation.

    The correlation strength feeds into the RiskEngine as a modifier
    (higher correlation = higher risk, because independent signals
    pointing to the same user are more credible than isolated ones).
    """

    # Suspicious event sequences (ordered pairs that increase suspicion)
    _SUSPICIOUS_SEQUENCES = [
        ("LOGIN", "DEVICE_CHANGE"),
        ("LOGIN", "PATIENT_RECORD_ACCESS"),
        ("DEVICE_CHANGE", "PATIENT_RECORD_ACCESS"),
        ("PATIENT_RECORD_ACCESS", "FILE_DOWNLOAD"),
        ("PATIENT_RECORD_ACCESS", "FILE_EXPORT"),
        ("LOGIN", "FILE_DOWNLOAD"),
        ("AUTHORIZATION_FAILURE", "LOGIN"),
        ("AUTHORIZATION_FAILURE", "PATIENT_RECORD_ACCESS"),
    ]

    def correlate(
        self,
        events: list[dict[str, Any]],
        user_id: str,
        window_minutes: int = 60,
    ) -> CorrelationResult:
        """Correlate events within a time window.

        Args:
            events:         Events for this user (from SecurityEventCollector)
            user_id:        The user under analysis
            window_minutes: Time window to consider for correlation

        Returns:
            CorrelationResult with strength score and correlated entities
        """
        if not events:
            return CorrelationResult(
                user_id=user_id,
                correlation_strength=0.0,
                correlated_sessions=[],
                shared_devices=[],
                shared_locations=[],
                event_sequences=[],
                time_window_minutes=window_minutes,
                total_events_correlated=0,
                notes="No events to correlate",
            )

        # Sort by timestamp
        sorted_events = _sort_by_time(events)

        # ── Correlation dimensions ────────────────────────────────────────────
        sessions = {e.get("session_id") for e in sorted_events if e.get("session_id")}
        devices = {e.get("device_id") for e in sorted_events if e.get("device_id")}
        locations = {e.get("location") for e in sorted_events if e.get("location")}
        ips = {e.get("ip_address") for e in sorted_events if e.get("ip_address")}

        # Events within the correlation window from the latest event
        latest_ts = _parse_ts(sorted_events[-1].get("timestamp", ""))
        if latest_ts:
            window_start = latest_ts - timedelta(minutes=window_minutes)
            windowed = [
                e for e in sorted_events
                if (_parse_ts(e.get("timestamp", "")) or datetime.min) >= window_start
            ]
        else:
            windowed = sorted_events

        # ── Suspicious sequence detection ─────────────────────────────────────
        event_type_sequence = [e.get("event_type", "") for e in sorted_events]
        found_sequences = []
        for (a, b) in self._SUSPICIOUS_SEQUENCES:
            if a in event_type_sequence and b in event_type_sequence:
                idx_a = event_type_sequence.index(a)
                # Find b AFTER a
                later_b = [
                    i for i, t in enumerate(event_type_sequence) if t == b and i > idx_a
                ]
                if later_b:
                    found_sequences.append(f"{a}→{b}")

        # ── Strength scoring ──────────────────────────────────────────────────
        score = 0.0

        # Multiple devices in window = suspicious
        if len(devices) > 1:
            score += 0.20

        # Multiple locations in window = suspicious
        if len(locations) > 1:
            score += 0.20

        # Suspicious sequences
        score += min(len(found_sequences) * 0.12, 0.36)

        # Volume of events in window
        if len(windowed) > 50:
            score += 0.10
        elif len(windowed) > 20:
            score += 0.05

        # Multiple sessions in window
        window_sessions = {e.get("session_id") for e in windowed if e.get("session_id")}
        if len(window_sessions) > 1:
            score += 0.08

        # Auth failures before access
        auth_failures = [e for e in windowed if e.get("event_type") == "AUTHORIZATION_FAILURE"]
        if auth_failures:
            score += 0.06

        correlation_strength = round(min(score, 1.0), 3)

        notes = (
            f"Correlated {len(windowed)} events in {window_minutes}-min window. "
            f"Devices: {len(devices)}, Locations: {len(locations)}, "
            f"Sessions: {len(sessions)}, "
            f"Sequences found: {found_sequences or ['none']}."
        )

        logger.info(
            f"[Correlation] user={user_id} strength={correlation_strength:.2f} "
            f"sequences={found_sequences}"
        )

        return CorrelationResult(
            user_id=user_id,
            correlation_strength=correlation_strength,
            correlated_sessions=list(sessions),
            shared_devices=list(devices),
            shared_locations=list(locations),
            event_sequences=found_sequences,
            time_window_minutes=window_minutes,
            total_events_correlated=len(windowed),
            notes=notes,
        )


def _sort_by_time(events: list[dict]) -> list[dict]:
    def _key(e: dict) -> datetime:
        return _parse_ts(e.get("timestamp", "")) or datetime.min
    return sorted(events, key=_key)


def _parse_ts(ts: Any) -> datetime | None:
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts
    if isinstance(ts, str):
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(ts[:26], fmt)
            except ValueError:
                continue
    return None


__all__ = ["CorrelationEngine", "CorrelationResult"]
