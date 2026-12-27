"""Synthetic security event generator.

Produces realistic-looking (but entirely synthetic) security events for
each scenario.  The generator is the only source of events in the MVP —
no real healthcare system events are consumed.

Design principles:
- Each scenario method generates a deterministic sequence of events.
- The generated events include both normal baseline events and the
  anomalous events that the security agents should detect.
- All user IDs, patient IDs, device IDs, and IP addresses are synthetic.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

from hcare_security.models.security_event import SecurityEvent, EventType


class EventGenerator:
    """Factory for synthetic security event sequences.

    Each method corresponds to one of the four security scenarios.
    Methods return a list of SecurityEvent objects ready to be stored
    and analyzed by the security agents.
    """

    # ── Scenario 1: Account Takeover ──────────────────────────────────────

    @staticmethod
    def account_takeover_scenario(
        user_id: str = "DOC001",
        base_time: datetime | None = None,
    ) -> list[SecurityEvent]:
        """Generate events for an Account Takeover scenario.

        Sequence:
          1. Normal activity (baseline)
          2. Suspicious login from new device + new location + unusual hour
          3. Immediate sensitive patient-record access
          4. Large document download

        The combination of signals 2–4 should trigger a HIGH confidence
        ACCOUNT_TAKEOVER detection.
        """
        base_time = base_time or datetime.utcnow()
        session_id = f"SES-{uuid.uuid4().hex[:8]}"
        events: list[SecurityEvent] = []

        # ── Normal baseline activity (yesterday, normal hours, normal device) ──
        yesterday = base_time - timedelta(days=1)
        for hour in [9, 11, 14, 16]:
            events.append(SecurityEvent(
                timestamp=yesterday.replace(hour=hour, minute=0),
                user_id=user_id,
                role="Doctor",
                department="Cardiology",
                event_type=EventType.PATIENT_RECORD_ACCESS,
                patient_id=f"PAT{(hour % 10) + 1:03d}",
                device_id="DEV-DOC001",                 # normal device
                ip_address="192.168.1.10",               # normal IP
                location="Hyderabad",                    # normal location
                session_id=f"SES-{uuid.uuid4().hex[:8]}",
                records_accessed=3,
                success=True,
            ))

        # ── Anomalous login: new device, new location, 2:37 AM ──────────────
        events.append(SecurityEvent(
            timestamp=base_time.replace(hour=2, minute=37),
            user_id=user_id,
            role="Doctor",
            department="Cardiology",
            event_type=EventType.LOGIN,
            device_id="DEV-UNKNOWN-9X7",                # NEW device — anomaly
            ip_address="203.0.113.42",                  # New external IP
            location="Mumbai",                           # NEW location — anomaly
            session_id=session_id,
            success=True,
            metadata={"login_method": "password", "mfa_bypassed": False},
        ))

        # ── Device change recorded ────────────────────────────────────────────
        events.append(SecurityEvent(
            timestamp=base_time.replace(hour=2, minute=38),
            user_id=user_id,
            role="Doctor",
            department="Cardiology",
            event_type=EventType.DEVICE_CHANGE,
            device_id="DEV-UNKNOWN-9X7",
            ip_address="203.0.113.42",
            location="Mumbai",
            session_id=session_id,
            success=True,
            metadata={"old_device": "DEV-DOC001", "new_device": "DEV-UNKNOWN-9X7"},
        ))

        # ── Rapid sensitive patient access (10 unrelated patients in 3 min) ──
        for i, pid_num in enumerate(range(50, 60)):  # PAT050–PAT059 (unassigned)
            events.append(SecurityEvent(
                timestamp=base_time.replace(hour=2, minute=39) + timedelta(seconds=i * 18),
                user_id=user_id,
                role="Doctor",
                department="Cardiology",
                event_type=EventType.PATIENT_RECORD_ACCESS,
                patient_id=f"PAT{pid_num:03d}",
                device_id="DEV-UNKNOWN-9X7",
                ip_address="203.0.113.42",
                location="Mumbai",
                session_id=session_id,
                records_accessed=8,
                success=True,
            ))

        # ── Large document download (230 files, 125 MB) ───────────────────────
        events.append(SecurityEvent(
            timestamp=base_time.replace(hour=2, minute=42),
            user_id=user_id,
            role="Doctor",
            department="Cardiology",
            event_type=EventType.FILE_DOWNLOAD,
            device_id="DEV-UNKNOWN-9X7",
            ip_address="203.0.113.42",
            location="Mumbai",
            session_id=session_id,
            files_downloaded=230,
            bytes_transferred=130_000_000,  # 130 MB
            success=True,
            metadata={"file_type": "patient_records", "bulk_export": True},
        ))

        return events

    # ── Scenario 2: Insider Threat ────────────────────────────────────────

    @staticmethod
    def insider_threat_scenario(
        user_id: str = "NUR001",
        days: int = 8,
        base_time: datetime | None = None,
    ) -> list[SecurityEvent]:
        """Generate events for an Insider Threat scenario.

        Days 1–7: normal baseline activity (~20–35 records/day).
        Day 8: massive spike — 850 records + large download.
        """
        base_time = base_time or datetime.utcnow()
        events: list[SecurityEvent] = []

        # Normal days
        normal_counts = [22, 28, 20, 35, 25, 30, 18]
        for day_offset, record_count in enumerate(normal_counts):
            day = base_time - timedelta(days=(days - 1 - day_offset))
            for j in range(record_count):
                events.append(SecurityEvent(
                    timestamp=day.replace(hour=8 + (j % 7), minute=(j * 3) % 60),
                    user_id=user_id,
                    role="Nurse",
                    department="Cardiology",
                    event_type=EventType.PATIENT_RECORD_ACCESS,
                    patient_id=f"PAT{(j % 10) + 1:03d}",
                    device_id="DEV-NUR001",
                    ip_address="192.168.2.15",
                    location="Hyderabad",
                    session_id=f"SES-{uuid.uuid4().hex[:8]}",
                    records_accessed=1,
                    success=True,
                ))

        # Anomalous day — 850 record accesses + bulk download
        anomaly_session = f"SES-{uuid.uuid4().hex[:8]}"
        today = base_time

        for k in range(850):
            events.append(SecurityEvent(
                timestamp=today.replace(hour=8) + timedelta(seconds=k * 10),
                user_id=user_id,
                role="Nurse",
                department="Cardiology",
                event_type=EventType.PATIENT_RECORD_ACCESS,
                patient_id=f"PAT{(k % 100) + 1:03d}",
                device_id="DEV-NUR001",
                ip_address="192.168.2.15",
                location="Hyderabad",
                session_id=anomaly_session,
                records_accessed=1,
                success=True,
            ))

        events.append(SecurityEvent(
            timestamp=today.replace(hour=8) + timedelta(seconds=850 * 10 + 60),
            user_id=user_id,
            role="Nurse",
            department="Cardiology",
            event_type=EventType.FILE_DOWNLOAD,
            device_id="DEV-NUR001",
            ip_address="192.168.2.15",
            location="Hyderabad",
            session_id=anomaly_session,
            files_downloaded=180,
            bytes_transferred=45_000_000,
            success=True,
        ))

        return events

    # ── Scenario 3: Abnormal Patient Access ──────────────────────────────

    @staticmethod
    def abnormal_patient_access_scenario(
        user_id: str = "DOC001",
        base_time: datetime | None = None,
    ) -> list[SecurityEvent]:
        """Generate events for an Abnormal Patient Access scenario.

        Normal: Doctor accesses assigned patients (PAT001–PAT020).
        Anomalous: Doctor accesses 300+ unrelated patients at 3 AM.
        """
        base_time = base_time or datetime.utcnow()
        events: list[SecurityEvent] = []
        session_id = f"SES-{uuid.uuid4().hex[:8]}"

        # Normal access (previous day, assigned patients only)
        yesterday = base_time - timedelta(days=1)
        for pat_num in [1, 3, 7, 12, 15]:
            events.append(SecurityEvent(
                timestamp=yesterday.replace(hour=10, minute=pat_num * 3),
                user_id=user_id,
                role="Doctor",
                department="Cardiology",
                event_type=EventType.PATIENT_RECORD_ACCESS,
                patient_id=f"PAT{pat_num:03d}",
                device_id="DEV-DOC001",
                ip_address="192.168.1.10",
                location="Hyderabad",
                session_id=f"SES-{uuid.uuid4().hex[:8]}",
                records_accessed=2,
                success=True,
            ))

        # Anomalous: 300 unrelated patients at 3 AM
        for idx in range(300):
            pat_num = 30 + idx  # PAT030–PAT329, well outside assigned PAT001–PAT020
            if pat_num > 100:
                pat_num = (pat_num % 100) + 1
            events.append(SecurityEvent(
                timestamp=base_time.replace(hour=3, minute=0) + timedelta(seconds=idx * 8),
                user_id=user_id,
                role="Doctor",
                department="Cardiology",
                event_type=EventType.PATIENT_RECORD_ACCESS,
                patient_id=f"PAT{pat_num:03d}",
                device_id="DEV-DOC001",
                ip_address="192.168.1.10",
                location="Hyderabad",
                session_id=session_id,
                records_accessed=1,
                success=True,
            ))

        return events

    # ── Scenario 4: Slow / Stealthy Data Exfiltration ────────────────────

    @staticmethod
    def slow_exfiltration_scenario(
        user_id: str = "ADM001",
        days: int = 30,
        base_time: datetime | None = None,
    ) -> list[SecurityEvent]:
        """Generate events for a Slow / Stealthy Data Exfiltration scenario.

        Simulates 30 days of low-volume daily downloads that individually
        appear normal but cumulatively represent a significant data leak.

        Each day: ~50 records accessed + 1–3 small file downloads.
        Over 30 days: 1,500 records + 60+ files.

        This tests the system's ability to detect slow exfiltration by
        analyzing long-term cumulative trends rather than single-event spikes.
        """
        base_time = base_time or datetime.utcnow()
        events: list[SecurityEvent] = []

        for day_offset in range(days):
            day = base_time - timedelta(days=(days - 1 - day_offset))
            session_id = f"SES-{uuid.uuid4().hex[:8]}"

            # Records access — 50 per day, slightly above normal for admin
            for rec in range(50):
                events.append(SecurityEvent(
                    timestamp=day.replace(hour=10) + timedelta(minutes=rec * 5),
                    user_id=user_id,
                    role="Admin",
                    department="IT",
                    event_type=EventType.PATIENT_RECORD_ACCESS,
                    patient_id=f"PAT{(rec % 100) + 1:03d}",
                    device_id="DEV-ADM001",
                    ip_address="10.0.0.5",
                    location="Hyderabad",
                    session_id=session_id,
                    records_accessed=1,
                    success=True,
                ))

            # Small daily download (stealthy — just 2 files each day)
            events.append(SecurityEvent(
                timestamp=day.replace(hour=17, minute=30),
                user_id=user_id,
                role="Admin",
                department="IT",
                event_type=EventType.FILE_DOWNLOAD,
                device_id="DEV-ADM001",
                ip_address="10.0.0.5",
                location="Hyderabad",
                session_id=session_id,
                files_downloaded=2,
                bytes_transferred=500_000,  # 500 KB per day — small, stealthy
                success=True,
                metadata={"daily_index": day_offset + 1},
            ))

        return events

    # ── Scenario 5: Copying to a USB drive ────────────────────────────────

    @staticmethod
    def usb_copy_scenario(
        user_id: str = "NUR001",
        base_time: datetime | None = None,
    ) -> list[SecurityEvent]:
        """Ten normal shifts, then three late-night visits that copy a few files to USB.

        Too few files for any volume rule. Similar to CERT scenario 1.
        """
        base_time = base_time or datetime.utcnow()
        common = dict(user_id=user_id, role="Nurse", department="Cardiology",
                      device_id="DEV-NUR001", ip_address="192.168.2.15", location="Hyderabad")
        events: list[SecurityEvent] = []
        for back in range(12, 2, -1):
            start = (base_time - timedelta(days=back)).replace(hour=7, minute=5)
            events.append(SecurityEvent(timestamp=start, event_type=EventType.LOGIN, **common))
            for i in range(20):
                events.append(SecurityEvent(
                    timestamp=start + timedelta(minutes=10 + i * 20), event_type=EventType.PATIENT_RECORD_ACCESS,
                    patient_id=f"PAT{i % 10 + 1:03d}", records_accessed=1, **common))
        for back in (2, 1, 0):
            start = (base_time - timedelta(days=back)).replace(hour=1, minute=20)
            events.append(SecurityEvent(timestamp=start, event_type=EventType.LOGIN, **common))
            for i in range(3):
                t = start + timedelta(minutes=5 + i * 20)
                events.append(SecurityEvent(timestamp=t, event_type=EventType.FILE_EXPORT, **common))
                events.append(SecurityEvent(
                    timestamp=t + timedelta(minutes=2), event_type=EventType.FILE_DOWNLOAD,
                    files_downloaded=4, bytes_transferred=900_000, **common))
        return events

    # ── Utility ───────────────────────────────────────────────────────────

    @staticmethod
    def normal_baseline(
        user_id: str = "DOC001",
        days: int = 5,
        base_time: datetime | None = None,
    ) -> list[SecurityEvent]:
        """Generate normal baseline activity for a user (no anomalies)."""
        base_time = base_time or datetime.utcnow()
        events: list[SecurityEvent] = []

        for day_offset in range(days):
            day = base_time - timedelta(days=day_offset)
            session_id = f"SES-{uuid.uuid4().hex[:8]}"
            for rec in range(30):
                events.append(SecurityEvent(
                    timestamp=day.replace(hour=9 + (rec % 8), minute=(rec * 2) % 60),
                    user_id=user_id,
                    role="Doctor",
                    department="Cardiology",
                    event_type=EventType.PATIENT_RECORD_ACCESS,
                    patient_id=f"PAT{(rec % 20) + 1:03d}",
                    device_id="DEV-DOC001",
                    ip_address="192.168.1.10",
                    location="Hyderabad",
                    session_id=session_id,
                    records_accessed=1,
                    success=True,
                ))

        return events


__all__ = ["EventGenerator"]
