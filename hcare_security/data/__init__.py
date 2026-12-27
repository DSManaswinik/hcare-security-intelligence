"""Synthetic HCare data — users, patients, and event generation."""
from .synthetic_users import SYNTHETIC_USERS, get_user, get_all_users
from .synthetic_patients import SYNTHETIC_PATIENTS, get_patient, get_patients_for_user
from .event_generator import EventGenerator

__all__ = [
    "SYNTHETIC_USERS", "get_user", "get_all_users",
    "SYNTHETIC_PATIENTS", "get_patient", "get_patients_for_user",
    "EventGenerator",
]
