"""Phase 1 verification — run with: python tests/test_phase1_verify.py"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hcare_security.storage.event_collector import SecurityEventCollector
from hcare_security.storage.feedback_store import FeedbackStore
from hcare_security.data.event_generator import EventGenerator
from hcare_security.models.incident import Alert, AlertStatus

DB = "test_phase1_temp.db"

def test_event_collector():
    collector = SecurityEventCollector(db_path=DB)
    collector.clear_all()  # ensure clean state
    events = EventGenerator.account_takeover_scenario(user_id="DOC001")
    stored = collector.collect_batch(events)
    print(f"  Stored {stored} ATO events")

    count = collector.count_events("DOC001")
    print(f"  Queried DOC001 events: {count}")
    assert count == stored

    user_events = collector.get_user_events("DOC001")
    print(f"  get_user_events: {len(user_events)} rows, first type={user_events[0]['event_type']}")

    downloads = collector.get_download_history("DOC001", days=2)
    print(f"  get_download_history: {len(downloads)} download events")
    assert len(downloads) >= 1

    print("  EventCollector: PASS")


def test_feedback_store():
    store = FeedbackStore(db_path=DB)
    alert = Alert(
        incident_id="inc-001",
        threat_type="ACCOUNT_TAKEOVER",
        threat_label="Account Takeover",
        affected_user="DOC001",
        affected_user_role="Doctor",
        risk_score=91,
        risk_level="CRITICAL",
        confidence=0.91,
        severity="HIGH",
        evidence_summary=["new_device", "new_location", "unusual_login_time"],
        recommended_actions=["STEP_UP_MFA", "ALERT_SECURITY_TEAM"],
    )
    store.save_alert(alert)
    print(f"  Alert saved: {alert.alert_id[:8]}")

    retrieved = store.get_alert(alert.alert_id)
    assert retrieved is not None
    assert retrieved["threat_type"] == "ACCOUNT_TAKEOVER"
    assert retrieved["risk_score"] == 91
    print(f"  Alert retrieved: {retrieved['threat_type']} risk={retrieved['risk_score']}")

    stats = store.get_dashboard_stats()
    print(f"  Dashboard stats: total={stats['total_alerts']}")
    assert stats["total_alerts"] >= 1

    print("  FeedbackStore: PASS")


def cleanup():
    import gc, time
    gc.collect()
    time.sleep(0.2)
    try:
        os.remove(DB)
    except (FileNotFoundError, PermissionError):
        pass  # Windows: file still locked by SQLite — safe to ignore in tests


if __name__ == "__main__":
    print("\n=== Phase 1 Verification ===\n")
    try:
        print("[1] Testing EventCollector...")
        test_event_collector()
        print("\n[2] Testing FeedbackStore...")
        test_feedback_store()
        print("\n=== ALL PHASE 1 TESTS PASSED ===\n")
    finally:
        cleanup()
