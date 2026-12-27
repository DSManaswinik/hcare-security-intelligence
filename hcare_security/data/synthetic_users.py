"""Synthetic HCare staff member profiles.

These profiles define the "normal" behavioral baseline for each user.
The UEBA engine compares current activity against these baselines to
detect anomalies.

IMPORTANT: All data is entirely synthetic.
"""
from __future__ import annotations

from hcare_security.models.user_profile import UserProfile

# ── Synthetic staff roster ─────────────────────────────────────────────────

SYNTHETIC_USERS: dict[str, UserProfile] = {

    # ── Doctors ───────────────────────────────────────────────────────────
    "DOC001": UserProfile(
        user_id="DOC001",
        name="Dr. Arjun Mehta",           # Synthetic name
        role="Doctor",
        department="Cardiology",
        normal_location="Hyderabad",
        normal_hours_start=9,
        normal_hours_end=18,
        normal_device="DEV-DOC001",
        normal_ip_prefix="192.168.1",
        assigned_patients=[f"PAT{i:03d}" for i in range(1, 21)],   # PAT001–PAT020
        avg_records_per_day=35.0,
        avg_downloads_per_day=4.0,
        avg_api_requests_per_day=60.0,
        avg_bytes_per_day=12_000.0,
        avg_unique_patients_per_day=12.0,
        privilege_level=3,
        can_export_data=False,
        can_bulk_access=False,
    ),

    "DOC002": UserProfile(
        user_id="DOC002",
        name="Dr. Priya Sharma",          # Synthetic name
        role="Doctor",
        department="Neurology",
        normal_location="Hyderabad",
        normal_hours_start=8,
        normal_hours_end=17,
        normal_device="DEV-DOC002",
        normal_ip_prefix="192.168.1",
        assigned_patients=[f"PAT{i:03d}" for i in range(21, 41)],  # PAT021–PAT040
        avg_records_per_day=30.0,
        avg_downloads_per_day=3.0,
        avg_api_requests_per_day=55.0,
        avg_bytes_per_day=10_000.0,
        avg_unique_patients_per_day=10.0,
        privilege_level=3,
        can_export_data=False,
        can_bulk_access=False,
    ),

    # ── Nurses ────────────────────────────────────────────────────────────
    "NUR001": UserProfile(
        user_id="NUR001",
        name="Nurse Kavya Reddy",         # Synthetic name
        role="Nurse",
        department="Cardiology",
        normal_location="Hyderabad",
        normal_hours_start=7,
        normal_hours_end=15,
        normal_device="DEV-NUR001",
        normal_ip_prefix="192.168.2",
        assigned_patients=[f"PAT{i:03d}" for i in range(1, 11)],   # PAT001–PAT010
        avg_records_per_day=20.0,
        avg_downloads_per_day=2.0,
        avg_api_requests_per_day=40.0,
        avg_bytes_per_day=6_000.0,
        avg_unique_patients_per_day=8.0,
        privilege_level=2,
        can_export_data=False,
        can_bulk_access=False,
    ),

    "NUR002": UserProfile(
        user_id="NUR002",
        name="Nurse Sai Krishna",         # Synthetic name
        role="Nurse",
        department="Neurology",
        normal_location="Hyderabad",
        normal_hours_start=15,
        normal_hours_end=23,
        normal_device="DEV-NUR002",
        normal_ip_prefix="192.168.2",
        assigned_patients=[f"PAT{i:03d}" for i in range(21, 31)],  # PAT021–PAT030
        avg_records_per_day=18.0,
        avg_downloads_per_day=2.0,
        avg_api_requests_per_day=35.0,
        avg_bytes_per_day=5_500.0,
        avg_unique_patients_per_day=7.0,
        privilege_level=2,
        can_export_data=False,
        can_bulk_access=False,
    ),

    # ── Admin ─────────────────────────────────────────────────────────────
    "ADM001": UserProfile(
        user_id="ADM001",
        name="Admin Ravi Kumar",          # Synthetic name
        role="Admin",
        department="IT",
        normal_location="Hyderabad",
        normal_hours_start=9,
        normal_hours_end=18,
        normal_device="DEV-ADM001",
        normal_ip_prefix="10.0.0",
        assigned_patients=[],             # Admins have no assigned patients
        avg_records_per_day=10.0,
        avg_downloads_per_day=8.0,
        avg_api_requests_per_day=120.0,
        avg_bytes_per_day=50_000.0,
        avg_unique_patients_per_day=5.0,
        privilege_level=5,
        can_export_data=True,
        can_bulk_access=True,
    ),

    # ── Receptionist ──────────────────────────────────────────────────────
    "REC001": UserProfile(
        user_id="REC001",
        name="Receptionist Anjali Patel", # Synthetic name
        role="Receptionist",
        department="Front Desk",
        normal_location="Hyderabad",
        normal_hours_start=8,
        normal_hours_end=17,
        normal_device="DEV-REC001",
        normal_ip_prefix="192.168.3",
        assigned_patients=[],
        avg_records_per_day=15.0,
        avg_downloads_per_day=1.0,
        avg_api_requests_per_day=25.0,
        avg_bytes_per_day=3_000.0,
        avg_unique_patients_per_day=15.0, # Sees many patients but only basic info
        privilege_level=1,
        can_export_data=False,
        can_bulk_access=False,
    ),
}


def get_user(user_id: str) -> UserProfile | None:
    """Return the UserProfile for the given user_id, or None if not found."""
    return SYNTHETIC_USERS.get(user_id)


def get_all_users() -> list[UserProfile]:
    """Return all synthetic user profiles."""
    return list(SYNTHETIC_USERS.values())


__all__ = ["SYNTHETIC_USERS", "get_user", "get_all_users"]
