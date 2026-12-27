"""Decide which detected threat an alert is named after.

Used by both the RiskEngine and the ConsolidatorAgent, so the label and the score
always describe the same threat.
"""
from __future__ import annotations

from typing import Any

_TAKEOVER_CONTEXT = {"new_device", "new_location", "multiple_failed_logins", "mfa_failure"}


def select_primary(detections: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the detection that best explains the activity, or None.

    A takeover backed by two or more access-context signals comes first: if someone else
    is using the account, the downloads and record views that follow are consequences
    of it, not separate insider activity. Otherwise the most confident detector wins.
    """
    detected = [d for d in detections if d.get("detected")]
    if not detected:
        return None

    def rank(d: dict[str, Any]) -> tuple[bool, float]:
        takeover = (
            d.get("threat_type") == "ACCOUNT_TAKEOVER"
            and len(_TAKEOVER_CONTEXT & set(d.get("evidence", []))) >= 2
        )
        return takeover, float(d.get("confidence", 0.0))

    return max(detected, key=rank)


__all__ = ["select_primary"]
