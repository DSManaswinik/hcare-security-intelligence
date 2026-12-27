"""SecurityDetectionResult — the standardized output contract for all security agents.

Every security agent (AccountTakeoverAgent, InsiderThreatAgent, etc.) must
return a SecurityDetectionResult.  This standardized contract is what makes
the system extensible: the orchestrator, risk engine, and consolidator only
need to understand this one schema regardless of which agent produced it.

EXTENSIBILITY PRINCIPLE:
    Adding a new threat agent requires zero changes to this file.
    The new agent simply returns a SecurityDetectionResult with its own
    threat_type value, and the rest of the pipeline works automatically.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ThreatType(str, Enum):
    """Registered threat types.

    New threat types can be added here without breaking existing agents.
    Future examples: SESSION_HIJACKING, RANSOMWARE, PROMPT_INJECTION, etc.
    """
    ACCOUNT_TAKEOVER = "ACCOUNT_TAKEOVER"
    INSIDER_THREAT = "INSIDER_THREAT"
    ABNORMAL_PATIENT_ACCESS = "ABNORMAL_PATIENT_ACCESS"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    SLOW_DATA_EXFILTRATION = "SLOW_DATA_EXFILTRATION"
    # Future threat types (not yet implemented — shown to demonstrate extensibility)
    SESSION_HIJACKING = "SESSION_HIJACKING"
    RANSOMWARE = "RANSOMWARE"
    CREDENTIAL_STUFFING = "CREDENTIAL_STUFFING"
    UNKNOWN = "UNKNOWN"


class SeverityLevel(str, Enum):
    """Risk severity levels."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityDetectionResult(BaseModel):
    """Standardized output from every security agent.

    This is the contract that glues the detection layer to the analysis,
    risk, and consolidation layers.  Every field has a clear meaning and
    every agent must populate all required fields.

    IMPORTANT:
        - detected=True means the agent found suspicious signals.
        - detected=True does NOT mean the activity is confirmed malicious.
        - confidence is a [0, 1] probability estimate from the agent's rules.
        - anomaly_score is the ML/UEBA output (0 = normal, 1 = highly anomalous).
        - The Risk Engine, not the agent, decides the final risk level.
        - The Recommendation Engine, not the agent, decides the response.
    """

    # Core identification
    threat_type: str = Field(..., description="Threat type string e.g. ACCOUNT_TAKEOVER")
    detected: bool = Field(False, description="Whether suspicious signals were found")

    # Evidence quality
    confidence: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="Rule-based confidence in the detection [0, 1]",
    )
    severity: SeverityLevel = Field(
        SeverityLevel.INFO,
        description="Severity assessed by this agent based on evidence",
    )

    # Evidence — deterministic signals found by the agent
    evidence: list[str] = Field(
        default_factory=list,
        description="List of evidence strings e.g. ['new_device', 'unusual_login_time']",
    )
    signals: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Structured signal details with values and thresholds",
    )

    # ML/UEBA input (advisory — not used alone to make decisions)
    anomaly_score: float = Field(
        0.0,
        ge=0.0,
        le=1.0,
        description="ML anomaly score [0, 1]. Advisory input to Risk Engine only.",
    )

    # Context
    affected_user: Optional[str] = Field(None, description="User ID under investigation")
    affected_resources: list[str] = Field(
        default_factory=list,
        description="Patient IDs, file IDs, etc. touched by the suspicious activity",
    )

    # Preliminary recommendations from the agent
    # NOTE: These are SUGGESTIONS to the Recommendation Engine, not final actions.
    recommended_actions: list[str] = Field(
        default_factory=list,
        description="Preliminary suggested response actions from the agent",
    )

    observed_on: Optional[str] = Field(
        None, description="Day (YYYY-MM-DD) the evidence comes from, for single-day detectors",
    )

    # Internal diagnostics
    detection_method: str = Field(
        "rule_based",
        description="How detection was performed: rule_based, ml, correlation, hybrid",
    )
    analysis_notes: Optional[str] = Field(
        None,
        description="Human-readable explanation of why this detection was made",
    )

    class Config:
        use_enum_values = True

    def to_summary(self) -> str:
        """One-line summary for logging and quick display."""
        status = "DETECTED" if self.detected else "CLEAR"
        return (
            f"[{self.threat_type}] {status} | "
            f"confidence={self.confidence:.2f} | "
            f"severity={self.severity} | "
            f"anomaly={self.anomaly_score:.2f} | "
            f"user={self.affected_user} | "
            f"evidence={self.evidence}"
        )


__all__ = ["SecurityDetectionResult", "ThreatType", "SeverityLevel"]
