"""HCare Security Intelligence — FastAPI application entry point.

Start the server:
    uvicorn main:app --reload --port 8000

Or via the helper:
    python main.py
"""
from __future__ import annotations

import logging

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from hcare_security import __version__
from hcare_security.api.router import router as security_router
from hcare_security.config import API_HOST, API_PORT, CORS_ORIGINS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
logger = logging.getLogger("hcare_security")

# ── Import all agents so they self-register with the registry ─────────────
# This must happen before any request is processed.
import hcare_security.agents.ato_agent          # noqa: F401
import hcare_security.agents.insider_agent      # noqa: F401
import hcare_security.agents.patient_access_agent  # noqa: F401
import hcare_security.agents.exfiltration_agent  # noqa: F401

app = FastAPI(
    title="HCare Security Intelligence",
    description=(
        "Arivu-style multi-agent security intelligence platform for healthcare. "
        "MVP/Demo — all data is synthetic, all response actions are simulated."
    ),
    version=__version__,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(security_router)


@app.get("/health", tags=["health"])
async def health() -> dict:
    from hcare_security.agents.registry import SecurityAgentRegistry
    return {
        "status": "healthy",
        "version": __version__,
        "registered_agents": SecurityAgentRegistry.count(),
        "agent_types": [t["threat_type"] for t in SecurityAgentRegistry.list_threats()],
    }


@app.get("/", tags=["health"])
async def root() -> dict:
    return {
        "service": "HCare Security Intelligence",
        "version": __version__,
        "description": "Arivu-style multi-agent security platform — MVP/Demo",
        "docs": "/docs",
        "health": "/health",
        "note": "All data is synthetic. All response actions are simulated.",
    }


def main() -> None:
    uvicorn.run(
        "main:app",
        host=API_HOST,
        port=API_PORT,
        reload=True,
        log_level="info",
    )


if __name__ == "__main__":
    main()
