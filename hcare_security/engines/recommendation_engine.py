"""RecommendationEngine — deterministic policy-based response recommendations.

Maps risk level + evidence to a set of recommended actions.
All recommendations are deterministic and configurable.

CRITICAL DESIGN RULES:
    1. Recommendations are ADVISORY — they go to a human reviewer.
    2. All response actions are SIMULATED in the MVP.
    3. No real user accounts are modified, blocked, or revoked.
    4. The LLM does NOT override these recommendations.
    5. A human must confirm high-severity actions before they would
       be executed in a real system.

Recommendation tiers:
    LOW      → Monitor
    MEDIUM   → Increase monitoring, step-up verification
    HIGH     → Re-authenticate, restrict sensitive ops, alert team
    CRITICAL → Simulate session revocation, create incident, escalate

Production mapping:
    MVP simulated actions
    → SOAR playbook triggers (Splunk SOAR, Palo Alto XSOAR)
    → Identity provider API (Okta, Azure AD, AWS IAM)
    → Access control enforcement (ZeroTrust policy engine)
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("hcare_security.engines.recommendation")


@dataclass
class RecommendationResult:
    """Output of the RecommendationEngine."""
    risk_level: str
    actions: list[str]                           # machine-readable action codes
    action_descriptions: list[str]               # human-readable descriptions
    simulated_responses: list[dict[str, Any]]    # MVP: simulated actions only
    escalation_required: bool
    create_incident: bool
    notes: str = ""


# ── Action catalog ─────────────────────────────────────────────────────────
# Maps action code → human-readable description
_ACTION_DESCRIPTIONS = {
    "MONITOR": "Continue monitoring — no immediate action required",
    "INCREASE_MONITORING": "Increase monitoring frequency and alert sensitivity",
    "STEP_UP_MFA": "Require step-up multi-factor authentication for next action",
    "VERIFY_IDENTITY": "Out-of-band identity verification (phone/email callback)",
    "REQUIRE_REAUTHENTICATION": "Force immediate re-authentication",
    "RESTRICT_SENSITIVE_OPERATIONS": "Temporarily restrict access to sensitive patient records",
    "RESTRICT_BULK_DOWNLOADS": "Block bulk file downloads and exports",
    "ALERT_SECURITY_TEAM": "Alert the security operations team immediately",
    "BLOCK_ACCOUNT_TEMPORARILY": "Temporarily suspend account pending investigation",
    "REVOKE_ACTIVE_SESSIONS": "[SIMULATED] Revoke all active sessions for this user",
    "CREATE_INCIDENT": "Create a formal security incident record",
    "ESCALATE_TO_CISO": "Escalate to CISO / senior security leadership",
    "NOTIFY_COMPLIANCE": "Notify compliance team (potential HIPAA/data breach obligation)",
    "PRESERVE_EVIDENCE": "Preserve logs and evidence for forensic investigation",
    "HUMAN_REVIEW": "Route to human investigator for review",
}

# ── Policy rules (risk level → required actions) ──────────────────────────
_POLICY = {
    "LOW": [
        "MONITOR",
        "INCREASE_MONITORING",
    ],
    "MEDIUM": [
        "INCREASE_MONITORING",
        "STEP_UP_MFA",
        "VERIFY_IDENTITY",
        "HUMAN_REVIEW",
    ],
    "HIGH": [
        "REQUIRE_REAUTHENTICATION",
        "RESTRICT_SENSITIVE_OPERATIONS",
        "RESTRICT_BULK_DOWNLOADS",
        "ALERT_SECURITY_TEAM",
        "HUMAN_REVIEW",
        "PRESERVE_EVIDENCE",
        "CREATE_INCIDENT",
    ],
    "CRITICAL": [
        "REVOKE_ACTIVE_SESSIONS",
        "REQUIRE_REAUTHENTICATION",
        "RESTRICT_SENSITIVE_OPERATIONS",
        "RESTRICT_BULK_DOWNLOADS",
        "BLOCK_ACCOUNT_TEMPORARILY",
        "ALERT_SECURITY_TEAM",
        "CREATE_INCIDENT",
        "ESCALATE_TO_CISO",
        "NOTIFY_COMPLIANCE",
        "PRESERVE_EVIDENCE",
        "HUMAN_REVIEW",
    ],
}

# Additional evidence-driven actions
_EVIDENCE_ACTIONS = {
    "large_download": "RESTRICT_BULK_DOWNLOADS",
    "bulk_record_access": "RESTRICT_SENSITIVE_OPERATIONS",
    "multiple_failed_logins": "BLOCK_ACCOUNT_TEMPORARILY",
    "new_device": "STEP_UP_MFA",
    "new_location": "VERIFY_IDENTITY",
    "slow_cumulative_exfiltration": "NOTIFY_COMPLIANCE",
    "unrelated_patient_access": "HUMAN_REVIEW",
}


class RecommendationEngine:
    """Deterministic policy engine for security response recommendations.

    No LLM involvement. Actions are derived from risk level + evidence.
    """

    def recommend(
        self,
        risk_level: str,
        risk_score: int,
        evidence: list[str],
        threat_type: str = "",
        user_profile: Any = None,
    ) -> RecommendationResult:
        """Generate a deterministic list of recommended actions.

        Args:
            risk_level:   LOW / MEDIUM / HIGH / CRITICAL
            risk_score:   0–100 numeric score
            evidence:     Evidence list from detection agents
            threat_type:  Detected threat type (for context)
            user_profile: User context (role, privilege level)

        Returns:
            RecommendationResult with actions and simulated responses
        """
        base_actions = _POLICY.get(risk_level, _POLICY["LOW"]).copy()

        # Add evidence-driven actions if not already present
        for ev in evidence:
            extra = _EVIDENCE_ACTIONS.get(ev)
            if extra and extra not in base_actions:
                base_actions.append(extra)

        # Deduplicate while preserving order
        seen = set()
        actions = []
        for a in base_actions:
            if a not in seen:
                seen.add(a)
                actions.append(a)

        # Build human-readable descriptions
        descriptions = [
            _ACTION_DESCRIPTIONS.get(a, a.replace("_", " ").title())
            for a in actions
        ]

        # Build simulated responses
        simulated = [
            {
                "action": a,
                "simulated": True,
                "status": "SIMULATED",
                "message": f"[MVP SIMULATION] {_ACTION_DESCRIPTIONS.get(a, a)} — "
                           f"no real action was taken. In production, this would "
                           f"trigger the appropriate SOAR/IAM workflow.",
            }
            for a in actions
        ]

        escalation_required = risk_level == "CRITICAL" or risk_score >= 85
        create_incident = risk_level in ("HIGH", "CRITICAL") or risk_score >= 70

        notes = (
            f"Policy recommendations for {risk_level} risk (score={risk_score}): "
            f"{len(actions)} action(s) recommended. "
            f"Escalation={'required' if escalation_required else 'not required'}. "
            f"Incident={'create' if create_incident else 'monitor'}. "
            f"All actions are SIMULATED in the MVP."
        )

        logger.info(f"[Recommendation] {notes}")

        return RecommendationResult(
            risk_level=risk_level,
            actions=actions,
            action_descriptions=descriptions,
            simulated_responses=simulated,
            escalation_required=escalation_required,
            create_incident=create_incident,
            notes=notes,
        )


__all__ = ["RecommendationEngine", "RecommendationResult"]
