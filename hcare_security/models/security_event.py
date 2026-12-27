"""Normalized SecurityEvent schema.

Every security event that flows through the HCare system is normalized into
this schema before being stored or analyzed.  The model is intentionally
generic so that future event types (API abuse, ransomware, cloud IAM) can
be added without breaking existing agents.

NOTE: All data in this system is SYNTHETIC.  No real patient information
is stored or processed.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class EventType(str, Enum):
    """Supported security event types."""
    LOGIN = "LOGIN"
    LOGOUT = "LOGOUT"
    MFA = "MFA"
    PATIENT_RECORD_ACCESS = "PATIENT_RECORD_ACCESS"
    DOCUMENT_ACCESS = "DOCUMENT_ACCESS"
    FILE_DOWNLOAD = "FILE_DOWNLOAD"
    FILE_EXPORT = "FILE_EXPORT"
    PROFILE_CHANGE = "PROFILE_CHANGE"
    API_REQUEST = "API_REQUEST"
    AUTHORIZATION_FAILURE = "AUTHORIZATION_FAILURE"
    SESSION_CHANGE = "SESSION_CHANGE"
    DEVICE_CHANGE = "DEVICE_CHANGE"


class SecurityEvent(BaseModel):
    """Normalized security event.

    This is the universal input model for all security agents.
    Fields that are not applicable to a specific event type should be
    left as None rather than omitted.
    """

    # Identity
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # Actor
    user_id: str = Field(..., description="Synthetic user identifier e.g. DOC001")
    role: str = Field(..., description="User role: Doctor, Nurse, Admin, Receptionist")
    department: Optional[str] = Field(None, description="User's department")

    # Event classification
    event_type: EventType = Field(..., description="Type of security event")

    # Target resources
    patient_id: Optional[str] = Field(None, description="Synthetic patient identifier e.g. PAT001")
    resource_id: Optional[str] = Field(None, description="Resource/file identifier")
    action: Optional[str] = Field(None, description="Specific action performed")

    # Device and location context
    device_id: Optional[str] = Field(None, description="Device identifier")
    ip_address: Optional[str] = Field(None, description="Source IP (synthetic)")
    location: Optional[str] = Field(None, description="Geographic location (synthetic)")
    user_agent: Optional[str] = Field(None, description="User agent string")

    # Outcome
    success: bool = Field(True, description="Whether the action succeeded")

    # Volume metrics — key signals for exfiltration and bulk-access detection
    records_accessed: int = Field(0, description="Number of records accessed in this event")
    files_downloaded: int = Field(0, description="Number of files downloaded")
    bytes_transferred: int = Field(0, description="Bytes transferred")

    # Session context
    endpoint: Optional[str] = Field(None, description="API endpoint or system accessed")
    session_id: Optional[str] = Field(None, description="Session identifier")

    # Free-form extension bag — for future event types
    metadata: dict[str, Any] = Field(default_factory=dict)

    class Config:
        use_enum_values = True

    def to_dict(self) -> dict[str, Any]:
        """Return a plain dict suitable for SQLite storage."""
        data = self.model_dump()
        data["timestamp"] = self.timestamp.isoformat()
        data["metadata"] = str(data["metadata"])
        return data


__all__ = ["SecurityEvent", "EventType"]
