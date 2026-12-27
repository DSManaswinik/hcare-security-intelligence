"""BaseSecurityAgent — the abstract base class for all security detection agents.

EXTENSIBILITY DESIGN:
    Every current and future security agent subclasses BaseSecurityAgent
    and implements exactly ONE method: analyze().

    To add a new threat in the future:

        class RansomwareAgent(BaseSecurityAgent):
            threat_type = "RANSOMWARE"
            threat_label = "Ransomware"

            async def analyze(
                self, events: list[dict], context: dict
            ) -> SecurityDetectionResult:
                ...  # detection logic
                return SecurityDetectionResult(threat_type=self.threat_type, ...)

        SecurityAgentRegistry.register("RANSOMWARE", RansomwareAgent)

    That is the entire extension surface.  No changes to the orchestrator,
    planner, risk engine, or consolidator are required.

DESIGN PRINCIPLES:
    - analyze() receives normalized events and a context dict.
    - analyze() returns a standardized SecurityDetectionResult.
    - Agents use deterministic rules to produce evidence and confidence.
    - Agents accept an anomaly_score from the ML/UEBA layer (passed via context).
    - Agents NEVER directly block users or modify any system.
    - Agents NEVER invent evidence — all evidence comes from observed events.
    - The LLM, if used, is for explanation only (via the ConsolidatorAgent).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any

from hcare_security.models.detection_result import SecurityDetectionResult, SeverityLevel
from hcare_security.models.security_event import SecurityEvent


class BaseSecurityAgent(ABC):
    """Abstract base for all HCare security detection agents.

    Subclasses MUST set:
        threat_type  (str)  — machine-readable threat identifier
        threat_label (str)  — human-readable threat name

    Subclasses MUST implement:
        analyze(events, context) -> SecurityDetectionResult
    """

    # Override in every subclass
    threat_type: str = "UNKNOWN"
    threat_label: str = "Unknown Threat"

    # "day": the signals must occur on the same day, so each day is judged on its own.
    # "window": the pattern only shows over many days.
    scope: str = "day"

    # Description shown in the dashboard and agent registry
    description: str = ""

    def __init__(self) -> None:
        if self.threat_type == "UNKNOWN":
            raise NotImplementedError(
                f"{self.__class__.__name__} must set a threat_type class attribute"
            )

    @abstractmethod
    async def analyze(
        self,
        events: list[dict[str, Any]],
        context: dict[str, Any],
    ) -> SecurityDetectionResult:
        """Analyze a list of security events and return a detection result.

        Args:
            events:  List of event dicts (from SecurityEventCollector).
                     Agents must NOT query the database directly.
            context: Shared analysis context containing:
                     - user_profile: UserProfile dict for the affected user
                     - anomaly_score: float from ML/UEBA layer (0=normal, 1=anomalous)
                     - behavior_baseline: baseline metrics for the user
                     - investigation_window_days: int, how many days to analyze
                     - Any extra keys the orchestrator puts in

        Returns:
            SecurityDetectionResult with all required fields populated.

        RULES:
            - Do NOT return detected=True based on a single weak signal.
            - Do NOT claim malicious intent — only describe what was observed.
            - Do NOT block users or modify any system state.
            - All evidence must reference actual observed events.
        """
        ...

    async def analyze_window(
        self, events: list[dict[str, Any]], context: dict[str, Any]
    ) -> SecurityDetectionResult:
        """Run the detector over a multi-day window and return its strongest result."""
        if self.scope == "window" or not events:
            return await self.analyze(events, context)
        days: dict[str, list[dict[str, Any]]] = {}
        for e in events:
            days.setdefault(str(e.get("timestamp", ""))[:10], []).append(e)
        best: SecurityDetectionResult | None = None
        for day in sorted(days, reverse=True):      # ties go to the most recent day
            result = await self.analyze(days[day], context)
            result.observed_on = day
            if best is None or (result.detected, result.confidence) > (best.detected, best.confidence):
                best = result
        return best

    # ── Helpers available to all subclasses ───────────────────────────────

    @staticmethod
    def _filter_by_type(events: list[dict], *event_types: str) -> list[dict]:
        """Return events matching any of the given event_type values."""
        return [e for e in events if e.get("event_type") in event_types]

    @staticmethod
    def _get_unique_values(events: list[dict], field: str) -> set[str]:
        """Return the set of unique non-null values for a field across events."""
        return {e[field] for e in events if e.get(field)}

    @staticmethod
    def _sum_field(events: list[dict], field: str) -> int:
        """Sum an integer field across all events."""
        return sum(int(e.get(field) or 0) for e in events)

    @staticmethod
    def _peak_day(events: list[dict], field: str) -> int:
        """Largest single-day total of a field. Baselines are per day, so totals
        over a multi-day window must never be compared with them directly."""
        days: dict[str, int] = {}
        for e in events:
            day = str(e.get("timestamp", ""))[:10]
            days[day] = days.get(day, 0) + int(e.get(field) or 0)
        return max(days.values(), default=0)

    @staticmethod
    def _peak_day_unique(events: list[dict], field: str) -> int:
        """Largest number of distinct values of a field seen on one day."""
        days: dict[str, set] = {}
        for e in events:
            if e.get(field):
                days.setdefault(str(e.get("timestamp", ""))[:10], set()).add(e[field])
        return max((len(v) for v in days.values()), default=0)

    @staticmethod
    def _max_in_window(events: list[dict], minutes: int = 30) -> int:
        """Most events that fall inside any window of the given length."""
        times = sorted(
            datetime.fromisoformat(str(e["timestamp"])) for e in events if e.get("timestamp")
        )
        best = left = 0
        for right, t in enumerate(times):
            while t - times[left] > timedelta(minutes=minutes):
                left += 1
            best = max(best, right - left + 1)
        return best

    @staticmethod
    def _build_no_detection(
        threat_type: str,
        affected_user: str,
        notes: str = "No suspicious signals detected",
    ) -> SecurityDetectionResult:
        """Convenience factory for a clean/no-detection result."""
        return SecurityDetectionResult(
            threat_type=threat_type,
            detected=False,
            confidence=0.0,
            severity=SeverityLevel.INFO,
            evidence=[],
            anomaly_score=0.0,
            affected_user=affected_user,
            analysis_notes=notes,
        )

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(threat_type={self.threat_type!r})"


__all__ = ["BaseSecurityAgent"]
