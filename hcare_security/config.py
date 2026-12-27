"""HCare Security Intelligence — configuration.

All settings are read from environment variables (with sensible defaults)
so the application is configurable without code changes.

Production migration note:
    Replace this with pydantic_settings.BaseSettings backed by a
    secrets manager (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault).
"""
from __future__ import annotations

import os
from pathlib import Path


# ── Database ──────────────────────────────────────────────────────────────
DB_PATH: str = os.getenv(
    "HCARE_DB_PATH", str(Path(__file__).parent.parent / "data" / "hcare.db")
)
Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

# ── API ───────────────────────────────────────────────────────────────────
API_HOST: str = os.getenv("HCARE_API_HOST", "0.0.0.0")
API_PORT: int = int(os.getenv("HCARE_API_PORT", "8000"))
API_PREFIX: str = "/api"

# ── LLM (optional — used only for explanation/summarization) ─────────────
# The MVP works without an LLM.  Set OPENAI_API_KEY to enable LLM-powered
# incident summaries (the ConsolidatorAgent falls back to a template summary
# when no key is provided).
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
LLM_ENABLED: bool = bool(OPENAI_API_KEY)

# ── Risk weights config file ──────────────────────────────────────────────
RISK_WEIGHTS_PATH: str = os.getenv(
    "HCARE_RISK_WEIGHTS_PATH",
    str(Path(__file__).parent.parent / "config" / "risk_weights.yaml"),
)

# ── Detection thresholds ──────────────────────────────────────────────────
# These can be overridden via environment variables for tuning without
# code changes.

# Account Takeover
ATO_FAILED_LOGIN_THRESHOLD: int = int(os.getenv("ATO_FAILED_LOGIN_THRESHOLD", "3"))
ATO_SENSITIVE_ACCESS_THRESHOLD: int = int(os.getenv("ATO_SENSITIVE_ACCESS_THRESHOLD", "5"))

# Insider Threat
INSIDER_RECORDS_MULTIPLIER: float = float(os.getenv("INSIDER_RECORDS_MULTIPLIER", "5.0"))
INSIDER_DOWNLOAD_MULTIPLIER: float = float(os.getenv("INSIDER_DOWNLOAD_MULTIPLIER", "5.0"))

# Abnormal Patient Access
PATIENT_ACCESS_UNRELATED_THRESHOLD: int = int(
    os.getenv("PATIENT_ACCESS_UNRELATED_THRESHOLD", "20")
)
PATIENT_ACCESS_VOLUME_MULTIPLIER: float = float(
    os.getenv("PATIENT_ACCESS_VOLUME_MULTIPLIER", "3.0")
)

# Exfiltration
EXFIL_FAST_RECORDS_THRESHOLD: int = int(os.getenv("EXFIL_FAST_RECORDS_THRESHOLD", "500"))
EXFIL_FAST_BYTES_THRESHOLD: int = int(os.getenv("EXFIL_FAST_BYTES_THRESHOLD", "50_000_000"))
EXFIL_SLOW_DAILY_MULTIPLIER: float = float(os.getenv("EXFIL_SLOW_DAILY_MULTIPLIER", "2.0"))
EXFIL_SLOW_WINDOW_DAYS: int = int(os.getenv("EXFIL_SLOW_WINDOW_DAYS", "14"))

# ── CORS ─────────────────────────────────────────────────────────────────
CORS_ORIGINS: list[str] = ["*"]


__all__ = [
    "DB_PATH", "API_HOST", "API_PORT", "API_PREFIX",
    "OPENAI_API_KEY", "OPENAI_MODEL", "LLM_ENABLED",
    "RISK_WEIGHTS_PATH",
    "ATO_FAILED_LOGIN_THRESHOLD", "ATO_SENSITIVE_ACCESS_THRESHOLD",
    "INSIDER_RECORDS_MULTIPLIER", "INSIDER_DOWNLOAD_MULTIPLIER",
    "PATIENT_ACCESS_UNRELATED_THRESHOLD", "PATIENT_ACCESS_VOLUME_MULTIPLIER",
    "EXFIL_FAST_RECORDS_THRESHOLD", "EXFIL_FAST_BYTES_THRESHOLD",
    "EXFIL_SLOW_DAILY_MULTIPLIER", "EXFIL_SLOW_WINDOW_DAYS",
    "CORS_ORIGINS",
]
