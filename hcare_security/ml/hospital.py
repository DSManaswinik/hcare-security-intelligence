"""Hospital behaviour model: how far is a day from what this person normally does?

An Isolation Forest trained only on normal days. Each feature compares one day with the
person's own profile, so the model carries over between roles. Doing LESS than usual is
never suspicious, so negative differences count as zero.
"""
from __future__ import annotations

from typing import Any

import numpy as np

FEATURES = [
    "records", "patients", "unassigned_patients", "files", "megabytes",
    "off_hours", "other_device", "other_location", "failed_logins",
]


def day_features(events: list[dict[str, Any]], p: dict[str, Any]) -> list[float]:
    """Feature vector for one person's events on one day."""
    assigned = set(p["assigned_patients"])
    seen = {e["patient_id"] for e in events if e.get("patient_id")}
    off = sum(
        not p["normal_hours_start"] <= int(str(e["timestamp"])[11:13]) < p["normal_hours_end"] for e in events
    )

    def total(field: str) -> int:
        return sum(int(e.get(field) or 0) for e in events)

    def more_than_usual(actual: float, usual: float) -> float:
        return max(float(np.log2((actual + 1) / (usual + 1))), 0.0)

    return [
        more_than_usual(total("records_accessed"), p["avg_records_per_day"]),
        more_than_usual(len(seen), p["avg_unique_patients_per_day"]),
        float(np.log2(1 + len(seen - assigned))) if assigned else 0.0,
        more_than_usual(total("files_downloaded"), p["avg_downloads_per_day"]),
        more_than_usual(total("bytes_transferred") / 1e6, p["avg_bytes_per_day"] / 1e6),
        off / len(events),
        float(any(e.get("device_id") and e["device_id"] != p["normal_device"] for e in events)),
        float(any(e.get("location") and e["location"] != p["normal_location"] for e in events)),
        float(np.log2(1 + sum(e.get("event_type") == "LOGIN" and not e.get("success", True) for e in events))),
    ]


def by_day(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    days: dict[str, list[dict[str, Any]]] = {}
    for e in events:
        days.setdefault(str(e["timestamp"])[:10], []).append(e)
    return days
