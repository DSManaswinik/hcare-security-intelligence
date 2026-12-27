"""Synthetic user and patient profile models.

IMPORTANT: All data here is 100% synthetic.
No real patient information, real names, real credentials, or real medical
records are used anywhere in this system.
"""
from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class UserProfile(BaseModel):
    """Synthetic HCare staff member profile.

    Establishes the behavioral baseline for anomaly detection.
    The UEBA engine uses this profile to determine what is "normal"
    for each user and flag deviations.
    """

    user_id: str
    name: str
    role: str                          # Doctor, Nurse, Admin, Receptionist
    department: str
    normal_location: str               # Expected city/location
    normal_hours_start: int            # 24h format e.g. 9
    normal_hours_end: int              # 24h format e.g. 18
    normal_device: str                 # Expected device ID
    normal_ip_prefix: str              # Expected IP prefix e.g. "192.168.1"
    assigned_patients: list[str]       # Assigned patient IDs (for doctors)

    # Baseline activity metrics (used by UEBA engine)
    avg_records_per_day: float = 30.0
    avg_downloads_per_day: float = 5.0
    avg_api_requests_per_day: float = 50.0
    avg_bytes_per_day: float = 10_000.0
    avg_unique_patients_per_day: float = 10.0

    # Access privilege level for risk scoring
    privilege_level: int = Field(
        1,
        ge=1,
        le=5,
        description="1=low (receptionist) to 5=high (admin with system access)",
    )

    can_export_data: bool = False
    can_bulk_access: bool = False


class PatientProfile(BaseModel):
    """Synthetic patient profile.

    Used to validate whether a user has a legitimate reason to access
    a specific patient's records.

    IMPORTANT: All patient data is entirely synthetic.
    """

    patient_id: str
    # No real names, addresses, or medical data
    synthetic_department: str          # Department where this patient is treated
    sensitivity_level: int = Field(
        1,
        ge=1,
        le=3,
        description="1=standard, 2=sensitive (e.g. mental health), 3=highly sensitive (VIP)",
    )


__all__ = ["UserProfile", "PatientProfile"]
