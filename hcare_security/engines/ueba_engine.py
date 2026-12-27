"""UEBA Engine — User and Entity Behavior Analytics.

Calculates behavioral baselines for users and measures deviation of
current activity against those baselines.

The deviation score is one advisory input to the RiskEngine.
It is NOT used alone to make blocking decisions.

Production mapping:
    MVP: statistical z-score on fixed baselines from user profiles
    Production: sliding-window baselines, ML-trained per-user models,
                time-series anomaly detection (e.g., LSTM, Prophet)
"""
from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("hcare_security.engines.ueba")


@dataclass
class BehaviorBaseline:
    """Snapshot of expected behavior metrics for a user."""
    user_id: str
    avg_records_per_day: float
    avg_downloads_per_day: float
    avg_bytes_per_day: float
    avg_api_requests_per_day: float
    avg_unique_patients_per_day: float
    normal_hours_start: int
    normal_hours_end: int
    normal_device: str
    normal_location: str


@dataclass
class UEBAResult:
    """Output of the UEBA engine for a given analysis window."""
    user_id: str
    behavior_deviation: float            # 0.0 (normal) – 1.0 (highly anomalous)
    deviation_details: dict[str, Any]    # per-metric deviations
    is_anomalous: bool                   # True if deviation > threshold
    notes: str = ""


_ANOMALY_THRESHOLD = 0.35               # deviation score above which = anomalous


class UEBAEngine:
    """Behavioral analytics engine.

    Computes a behavior_deviation score by comparing current-window
    activity metrics against the user's baseline profile.

    The score is a normalized composite of individual metric z-scores.
    """

    def analyze(
        self,
        events: list[dict[str, Any]],
        user_id: str,
        user_profile: Any,
    ) -> UEBAResult:
        """Return the day that deviates most from the user's baseline.

        Averaging over the window would hide a one-day spike.
        """
        days: dict[str, list[dict[str, Any]]] = {}
        for e in events:
            days.setdefault(str(e.get("timestamp", ""))[:10], []).append(e)
        if len(days) < 2:
            return self._analyze_day(events, user_id, user_profile)
        return max(
            (self._analyze_day(d, user_id, user_profile) for d in days.values()),
            key=lambda r: r.behavior_deviation,
        )

    def _analyze_day(
        self,
        events: list[dict[str, Any]],
        user_id: str,
        user_profile: Any,
    ) -> UEBAResult:
        """Compare activity to the user's baseline.

        Args:
            events:       All events for this user in the analysis window
            user_id:      User identifier
            user_profile: UserProfile dict or object with baseline metrics

        Returns:
            UEBAResult with behavior_deviation score
        """
        if not events or user_profile is None:
            return UEBAResult(
                user_id=user_id,
                behavior_deviation=0.0,
                deviation_details={},
                is_anomalous=False,
                notes="Insufficient data for UEBA analysis",
            )

        baseline = _extract_baseline(user_profile)

        # ── Current window metrics ─────────────────────────────────────────
        records_accessed = sum(int(e.get("records_accessed") or 0) for e in events)
        downloads = sum(int(e.get("files_downloaded") or 0) for e in events)
        bytes_xfr = sum(int(e.get("bytes_transferred") or 0) for e in events)

        # Count distinct patients accessed
        unique_patients = len({
            e.get("patient_id") for e in events
            if e.get("patient_id") and e.get("event_type") == "PATIENT_RECORD_ACCESS"
        })

        # Determine the number of days in the window
        timestamps = [e.get("timestamp", "") for e in events if e.get("timestamp")]
        window_days = _estimate_window_days(timestamps)
        if window_days < 1:
            window_days = 1

        # Per-day rates
        daily_records = records_accessed / window_days
        daily_downloads = downloads / window_days
        daily_bytes = bytes_xfr / window_days
        daily_patients = unique_patients / window_days

        # ── Deviation scores per metric ────────────────────────────────────
        deviations = {}

        deviations["records"] = _relative_deviation(
            daily_records, baseline.avg_records_per_day
        )
        deviations["downloads"] = _relative_deviation(
            daily_downloads, baseline.avg_downloads_per_day
        )
        deviations["bytes"] = _relative_deviation(
            daily_bytes, baseline.avg_bytes_per_day
        )
        deviations["unique_patients"] = _relative_deviation(
            daily_patients, baseline.avg_unique_patients_per_day
        )

        # ── Device/location deviations ─────────────────────────────────────
        seen_devices = {e.get("device_id") for e in events if e.get("device_id")}
        seen_locations = {e.get("location") for e in events if e.get("location")}
        device_deviation = 0.3 if baseline.normal_device not in seen_devices else 0.0
        location_deviation = 0.3 if baseline.normal_location not in seen_locations else 0.0
        deviations["device"] = device_deviation
        deviations["location"] = location_deviation

        # ── Composite deviation score ──────────────────────────────────────
        # Weighted average — volumetric metrics count more than device/location
        weights = {
            "records": 0.30,
            "downloads": 0.20,
            "bytes": 0.20,
            "unique_patients": 0.15,
            "device": 0.08,
            "location": 0.07,
        }
        composite = sum(deviations[k] * weights[k] for k in weights)
        behavior_deviation = round(min(composite, 1.0), 3)
        is_anomalous = behavior_deviation >= _ANOMALY_THRESHOLD

        deviation_details = {
            "daily_records_actual": round(daily_records, 1),
            "daily_records_baseline": baseline.avg_records_per_day,
            "daily_downloads_actual": round(daily_downloads, 1),
            "daily_downloads_baseline": baseline.avg_downloads_per_day,
            "daily_bytes_actual": round(daily_bytes),
            "daily_bytes_baseline": baseline.avg_bytes_per_day,
            "unique_patients_actual": round(daily_patients, 1),
            "unique_patients_baseline": baseline.avg_unique_patients_per_day,
            "window_days": window_days,
            "metric_deviations": {k: round(v, 3) for k, v in deviations.items()},
        }

        notes = (
            f"UEBA for {user_id} over {window_days} day(s): "
            f"records={daily_records:.0f}/day (baseline={baseline.avg_records_per_day}), "
            f"deviation={behavior_deviation:.2f} "
            f"({'anomalous' if is_anomalous else 'normal'})"
        )
        logger.info(f"[UEBA] {notes}")

        return UEBAResult(
            user_id=user_id,
            behavior_deviation=behavior_deviation,
            deviation_details=deviation_details,
            is_anomalous=is_anomalous,
            notes=notes,
        )


def _extract_baseline(user_profile: Any) -> BehaviorBaseline:
    """Extract baseline metrics from a UserProfile dict or object."""
    def _get(key: str, default: Any = 0.0) -> Any:
        if isinstance(user_profile, dict):
            return user_profile.get(key, default)
        return getattr(user_profile, key, default)

    return BehaviorBaseline(
        user_id=_get("user_id", "unknown"),
        avg_records_per_day=float(_get("avg_records_per_day", 30.0)),
        avg_downloads_per_day=float(_get("avg_downloads_per_day", 5.0)),
        avg_bytes_per_day=float(_get("avg_bytes_per_day", 10_000.0)),
        avg_api_requests_per_day=float(_get("avg_api_requests_per_day", 50.0)),
        avg_unique_patients_per_day=float(_get("avg_unique_patients_per_day", 10.0)),
        normal_hours_start=int(_get("normal_hours_start", 9)),
        normal_hours_end=int(_get("normal_hours_end", 18)),
        normal_device=str(_get("normal_device", "")),
        normal_location=str(_get("normal_location", "")),
    )


def _relative_deviation(actual: float, baseline: float) -> float:
    """Normalized relative deviation capped at 1.0.

    Returns 0 if actual is within 20% of baseline.
    Scales from 0 to 1 as actual grows from 1.2x to 10x baseline.
    """
    if baseline <= 0:
        return 0.0
    ratio = actual / baseline
    if ratio <= 1.2:
        return 0.0
    # Log scale: 1.2x = 0, 10x = ~1.0
    raw = math.log(ratio / 1.2 + 1) / math.log(10)
    return round(min(raw, 1.0), 3)


def _estimate_window_days(timestamps: list[str]) -> int:
    """Estimate the number of days spanned by a list of timestamp strings."""
    if len(timestamps) < 2:
        return 1
    try:
        from hcare_security.engines.correlation_engine import _parse_ts
        parsed = [_parse_ts(t) for t in timestamps if t]
        parsed = [p for p in parsed if p is not None]
        if len(parsed) < 2:
            return 1
        delta = max(parsed) - min(parsed)
        days = delta.days
        return max(1, days)
    except Exception:
        return 1


__all__ = ["UEBAEngine", "UEBAResult", "BehaviorBaseline"]
