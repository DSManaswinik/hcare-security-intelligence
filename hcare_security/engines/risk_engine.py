"""RiskEngine — deterministic risk score calculation.

Inputs from multiple detection layers:
    - SecurityDetectionResult (from security agents)
    - CorrelationResult (from CorrelationEngine)
    - UEBAResult (from UEBAEngine)
    - MLResult (from MLEngine)
    - User profile (privilege level, role)

Output:
    - risk_score: 0–100
    - risk_level: LOW / MEDIUM / HIGH / CRITICAL

CRITICAL DESIGN RULE:
    The Risk Engine is entirely deterministic.
    No LLM is involved. Weights are configurable via risk_weights.yaml.
    The only allowed inputs are structured numerical/categorical values.

DISCLAIMER:
    The weights and thresholds in risk_weights.yaml are MVP/demo parameters.
    They are NOT validated healthcare security standards.
    They MUST be calibrated against real organizational security data,
    threat intelligence, and incident history before production use.
"""
from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from hcare_security.engines.threat_selection import select_primary

logger = logging.getLogger("hcare_security.engines.risk")

_DEFAULT_WEIGHTS_PATH = (
    Path(__file__).parent.parent.parent / "config" / "risk_weights.yaml"
)


@dataclass
class RiskResult:
    """Output of the RiskEngine."""
    risk_score: int                      # 0–100
    risk_level: str                      # LOW / MEDIUM / HIGH / CRITICAL
    score_breakdown: dict[str, Any]      # per-component contributions
    correlation_strength: float          # passed through for Consolidator
    notes: str = ""


class RiskEngine:
    """Deterministic risk scorer.

    Loads weights from risk_weights.yaml at construction time.
    Can be reconfigured by modifying the YAML and restarting the service.
    """

    def __init__(self, weights_path: str | None = None) -> None:
        path = Path(weights_path) if weights_path else _DEFAULT_WEIGHTS_PATH
        self._weights = _load_weights(path)

    def calculate(
        self,
        detection_results: list[dict[str, Any]],
        correlation_strength: float = 0.0,
        behavior_deviation: float = 0.0,
        anomaly_score: float = 0.0,
        user_profile: Any = None,
        evidence: list[str] | None = None,
    ) -> RiskResult:
        """Calculate a risk score from all detection inputs.

        Args:
            detection_results:     List of SecurityDetectionResult dicts
            correlation_strength:  From CorrelationEngine (0–1)
            behavior_deviation:    From UEBAEngine (0–1)
            anomaly_score:         From MLEngine (0–1)
            user_profile:          UserProfile dict or object
            evidence:              Aggregated evidence list

        Returns:
            RiskResult with risk_score [0–100] and risk_level
        """
        evidence = evidence or []
        detected = [r for r in detection_results if r.get("detected")]

        if not detected:
            return RiskResult(
                risk_score=0,
                risk_level="LOW",
                score_breakdown={"reason": "No threats detected"},
                correlation_strength=correlation_strength,
                notes="No detected threats — risk score is 0",
            )

        primary = select_primary(detected)
        severity = primary.get("severity", "INFO")
        confidence = float(primary.get("confidence", 0.0))

        w = self._weights
        points = w["points"]

        # Each part has a fixed maximum, so no single input can saturate the score.
        evidence_breakdown = {
            e: float(w["evidence_weights"].get(e, w["default_evidence_weight"])) for e in evidence
        }
        strength = min(sum(evidence_breakdown.values()) / w["evidence_full_strength"], 1.0)

        # Look levels up as text or number: YAML loads the keys as integers.
        level = 3
        if user_profile:
            level = (
                user_profile.get("privilege_level", 3)
                if isinstance(user_profile, dict)
                else getattr(user_profile, "privilege_level", 3)
            )
        priv = w["privilege_points"]
        privilege = float(priv.get(level, priv.get(str(level), 0)))

        if "sensitive_patient_access" in evidence or "unrelated_patient_access" in evidence:
            sensitivity = float(w["data_sensitivity_points"]["unassigned_patients"])
        elif "large_download" in evidence or "bulk_record_access" in evidence:
            sensitivity = float(w["data_sensitivity_points"]["bulk_data"])
        else:
            sensitivity = 0.0

        parts = {
            "severity_base": float(w["severity_base_scores"].get(severity, 10)),
            "evidence": strength * points["evidence"],
            "confidence": confidence * points["confidence"],
            "behavior_deviation": behavior_deviation * points["behavior_deviation"],
            "correlation": correlation_strength * points["correlation"],
            "anomaly": anomaly_score * points["anomaly"],
            "data_sensitivity": sensitivity,
            "privilege": privilege,
            "additional_threats": (len(detected) - 1) * float(points["additional_threat"]),
        }
        raw = max(sum(parts.values()), 0.0)

        # Above the knee, compress towards 100 so serious alerts can still be ranked.
        knee = float(w["compression_knee"])
        final = raw
        if raw > knee:
            final = knee + (100 - knee) * (1 - math.exp(-(raw - knee) / (100 - knee)))

        risk_score = int(round(final))
        risk_level = _score_to_level(risk_score, w)

        score_breakdown = {k: round(v, 1) for k, v in parts.items()}
        score_breakdown["raw_total"] = round(raw, 1)
        score_breakdown["evidence_breakdown"] = evidence_breakdown

        notes = (
            f"Risk score {risk_score}/100 ({risk_level}). "
            f"Severity={severity}, confidence={confidence:.2f}, "
            f"anomaly={anomaly_score:.2f}, deviation={behavior_deviation:.2f}, "
            f"correlation={correlation_strength:.2f}"
        )
        logger.info(f"[Risk] {notes}")

        return RiskResult(
            risk_score=risk_score,
            risk_level=risk_level,
            score_breakdown=score_breakdown,
            correlation_strength=correlation_strength,
            notes=notes,
        )


def _score_to_level(score: int, weights: dict) -> str:
    levels = weights.get("risk_levels", {})
    if score <= int(levels.get("LOW_max", 35)):
        return "LOW"
    if score <= int(levels.get("MEDIUM_max", 59)):
        return "MEDIUM"
    if score <= int(levels.get("HIGH_max", 79)):
        return "HIGH"
    return "CRITICAL"


def _load_weights(path: Path) -> dict:
    """Load the scoring config. A missing or broken file is an error: silently scoring
    with other weights would be worse than not starting."""
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


__all__ = ["RiskEngine", "RiskResult"]
