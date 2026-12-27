"""Synthetic patient registry — PAT001 through PAT100.

IMPORTANT: All patient data is entirely synthetic.
No real patient names, medical records, addresses, or identifying
information of any kind is used.
"""
from __future__ import annotations

from hcare_security.models.user_profile import PatientProfile

# Department rotation for synthetic patients
_DEPARTMENTS = [
    "Cardiology", "Neurology", "Oncology", "Orthopedics",
    "Pediatrics", "Psychiatry", "Emergency", "General",
]

# Build PAT001–PAT100 synthetically
SYNTHETIC_PATIENTS: dict[str, PatientProfile] = {}

for _i in range(1, 101):
    _pid = f"PAT{_i:03d}"
    _dept = _DEPARTMENTS[(_i - 1) % len(_DEPARTMENTS)]
    # Every 10th patient is "sensitive" (e.g. high-profile), every 25th is "highly sensitive"
    _sensitivity = 1
    if _i % 25 == 0:
        _sensitivity = 3
    elif _i % 10 == 0:
        _sensitivity = 2

    SYNTHETIC_PATIENTS[_pid] = PatientProfile(
        patient_id=_pid,
        synthetic_department=_dept,
        sensitivity_level=_sensitivity,
    )


def get_patient(patient_id: str) -> PatientProfile | None:
    """Return the PatientProfile for the given patient_id, or None."""
    return SYNTHETIC_PATIENTS.get(patient_id)


def get_patients_for_user(user_id: str) -> list[str]:
    """Return patient IDs assigned to a user (from synthetic user profiles)."""
    from hcare_security.data.synthetic_users import get_user
    user = get_user(user_id)
    if user is None:
        return []
    return user.assigned_patients


__all__ = ["SYNTHETIC_PATIENTS", "get_patient", "get_patients_for_user"]
