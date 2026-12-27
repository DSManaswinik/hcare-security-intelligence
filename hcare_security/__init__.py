"""HCare Security Intelligence — Arivu-style multi-agent security platform.

This package implements the core security analysis engine for the HCare
Security Intelligence MVP.

Architecture:
    SecurityEvent → Planner → [Security Agents] → Correlation → Risk → Recommendation → Consolidator

IMPORTANT: This is a demonstration/prototype system.
    - All data is synthetic.
    - No real healthcare systems are connected.
    - All response actions are simulated.
    - This system must not be used in production without thorough
      security review, calibration, and compliance validation.

Version: 1.0.0-MVP
"""

__version__ = "1.0.0-MVP"
