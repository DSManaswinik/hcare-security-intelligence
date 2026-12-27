"""Simulated hospital staff activity with realistic day-to-day variation.

Used to train the hospital behaviour model and to measure the whole pipeline. It is
simulated data: results on it show that the system behaves as designed, not how well it
would do in a real hospital.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import numpy as np

START = datetime(2026, 1, 5)
ATTACKS = {
    "ACCOUNT_TAKEOVER": "stolen password used at night from elsewhere",
    "INSIDER_THREAT": "bulk record access and download on their own device",
    "ABNORMAL_PATIENT_ACCESS": "browsing patients of other departments",
    "SLOW_DATA_EXFILTRATION": "extra downloads every day",
}


class Staff:
    """One fictional staff member with their own working pattern."""

    def __init__(self, rng: np.random.Generator, number: int) -> None:
        self.rng = rng
        role = ["Doctor", "Nurse", "Admin", "Receptionist"][rng.choice(4, p=[0.35, 0.45, 0.1, 0.1])]
        records = {"Doctor": 32, "Nurse": 20, "Admin": 10, "Receptionist": 16}[role] * rng.uniform(0.7, 1.4)
        first = int(rng.integers(1, 400))
        start = int(rng.choice([7, 8, 9, 14]))
        clinical = role in ("Doctor", "Nurse")
        self.patients = [f"PAT{first + i:03d}" for i in range(int(rng.integers(10, 25)))]
        self.profile: dict[str, Any] = {
            "user_id": f"SIM{number:04d}", "name": f"Staff {number}", "role": role, "department": "Ward",
            "normal_location": "Hyderabad", "normal_hours_start": start, "normal_hours_end": start + 9,
            "normal_device": f"DEV-{number:04d}", "normal_ip_prefix": "10.0.0",
            "assigned_patients": self.patients if clinical else [],
            "avg_records_per_day": records,
            "avg_downloads_per_day": float(rng.uniform(1, 6)),
            "avg_bytes_per_day": float(rng.uniform(40_000, 400_000)),
            "avg_unique_patients_per_day": min(records * 0.6, len(self.patients) * 0.9),
            "privilege_level": {"Doctor": 3, "Nurse": 2, "Admin": 5, "Receptionist": 1}[role],
        }

    def event(self, time: datetime, kind: str, **extra: Any) -> dict[str, Any]:
        return {
            "timestamp": time.isoformat(), "user_id": self.profile["user_id"], "event_type": kind,
            "device_id": self.profile["normal_device"], "location": "Hyderabad", "success": True,
            "session_id": f"S-{time:%Y%m%d}", "records_accessed": 0, "files_downloaded": 0,
            "bytes_transferred": 0, "patient_id": None, **extra,
        }

    def normal_day(self, day: datetime) -> list[dict[str, Any]]:
        """A working day, including the ordinary oddities that cause false alarms."""
        rng, p = self.rng, self.profile
        odd = rng.random()
        busy = rng.lognormal(0, 0.25)
        start = day + timedelta(hours=p["normal_hours_start"], minutes=float(rng.normal(5, 12)))
        cover = extra = None
        where: dict[str, Any] = {}
        if odd < 0.03:                       # called in at night
            start = day + timedelta(hours=float(rng.uniform(0, 5)))
            busy *= 0.5
        elif odd < 0.05:                     # covering for a colleague
            other = int(rng.integers(1, 400))
            cover = [f"PAT{other + i:03d}" for i in range(12)]
        elif odd < 0.06:                     # borrowed or replaced computer
            where = {"device_id": f"DEV-SPARE{rng.integers(9)}"}
        elif odd < 0.07:                     # end-of-month reports
            extra = int(rng.integers(8, 20))
        ev = []
        for _ in range(int(rng.random() < 0.08)):       # mistyped password
            ev.append(self.event(start - timedelta(minutes=1), "LOGIN", success=False, **where))
        ev.append(self.event(start, "LOGIN", **where))
        pool = self.patients + (cover or [])
        for _ in range(rng.poisson(p["avg_records_per_day"] * busy)):
            t = start + timedelta(minutes=float(rng.uniform(5, 500)))
            ev.append(self.event(t, "PATIENT_RECORD_ACCESS", patient_id=str(rng.choice(pool)), records_accessed=1, **where))
        files = rng.poisson(p["avg_downloads_per_day"] * busy) + (extra or 0)
        size = p["avg_bytes_per_day"] / p["avg_downloads_per_day"]
        for _ in range(files):
            t = start + timedelta(minutes=float(rng.uniform(5, 500)))
            ev.append(self.event(t, "FILE_DOWNLOAD", files_downloaded=1,
                                 bytes_transferred=int(size * rng.lognormal(0, 0.4)), **where))
        return ev

    def month(self, days: int = 30) -> list[dict[str, Any]]:
        out = []
        for d in range(days):
            day = START + timedelta(days=d)
            if day.weekday() < 5 or self.rng.random() < 0.15:
                out += self.normal_day(day)
        return out

    def attack(self, kind: str, strength: float, days: int = 30) -> list[dict[str, Any]]:
        """Malicious events to add to a normal month. strength 1 = subtle, 3 = blatant."""
        rng, p = self.rng, self.profile
        day = START + timedelta(days=days - 1 - int(rng.integers(0, 5)))
        ev: list[dict[str, Any]] = []
        if kind == "ACCOUNT_TAKEOVER":
            t = day + timedelta(hours=float(rng.uniform(0, 4)))
            where = {"device_id": "DEV-UNKNOWN", "location": "Mumbai", "session_id": "S-ATO"}
            if strength < 2:                 # attacker is in the same city
                where["location"] = "Hyderabad"
            for i in range(int(strength)):
                ev.append(self.event(t - timedelta(minutes=i + 1), "LOGIN", success=False, **where))
            ev.append(self.event(t, "LOGIN", **where))
            for i in range(int(6 * strength)):
                ev.append(self.event(t + timedelta(minutes=1 + i * 0.5), "PATIENT_RECORD_ACCESS",
                                     patient_id=f"PAT{rng.integers(500, 900)}", records_accessed=1, **where))
            ev.append(self.event(t + timedelta(minutes=20), "FILE_DOWNLOAD", files_downloaded=int(25 * strength),
                                 bytes_transferred=int(20e6 * strength), **where))
        elif kind == "INSIDER_THREAT":
            t = day + timedelta(hours=p["normal_hours_start"] + 1)
            for i in range(int(p["avg_records_per_day"] * 3.5 * strength)):
                ev.append(self.event(t + timedelta(seconds=25 * i), "PATIENT_RECORD_ACCESS", session_id="S-BULK",
                                     patient_id=str(rng.choice(self.patients)), records_accessed=1))
            ev.append(self.event(t + timedelta(hours=6), "FILE_DOWNLOAD", session_id="S-BULK",
                                 files_downloaded=int(25 * strength), bytes_transferred=int(12e6 * strength)))
        elif kind == "ABNORMAL_PATIENT_ACCESS":
            t = day + timedelta(hours=p["normal_hours_start"] + 2)
            for i in range(int(25 * strength)):
                ev.append(self.event(t + timedelta(minutes=3 * i), "PATIENT_RECORD_ACCESS",
                                     patient_id=f"PAT{500 + i}", records_accessed=1))
        elif kind == "SLOW_DATA_EXFILTRATION":
            for d in range(days):
                w = START + timedelta(days=d)
                if w.weekday() < 5:
                    ev.append(self.event(w + timedelta(hours=p["normal_hours_start"] + 7), "FILE_DOWNLOAD",
                                         files_downloaded=2, bytes_transferred=int(p["avg_bytes_per_day"] * 1.2 * strength)))
        else:
            raise ValueError(kind)
        return ev
