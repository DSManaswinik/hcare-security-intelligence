"""Regression tests: right label, scores that can be ranked, few false alarms."""
import pytest
from fastapi.testclient import TestClient

import hcare_security.api.router as router
from hcare_security.data.synthetic_users import get_user
from hcare_security.engines.ml_engine import get_ml_engine
from hcare_security.engines.risk_engine import RiskEngine
from hcare_security.engines.threat_selection import select_primary
from hcare_security.orchestrator.security_orchestrator import SecurityOrchestrator
from main import app

SCENARIOS = {
    "account-takeover": "ACCOUNT_TAKEOVER",
    "insider-threat": "INSIDER_THREAT",
    "patient-access": "ABNORMAL_PATIENT_ACCESS",
    "data-exfiltration": "SLOW_DATA_EXFILTRATION",
    "usb-copy": "INSIDER_THREAT",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    db = str(tmp_path / "test.db")
    monkeypatch.setattr(router, "DB_PATH", db)
    orchestrator = SecurityOrchestrator(db_path=db)
    monkeypatch.setattr(router, "get_orchestrator", lambda _: orchestrator)
    return TestClient(app)


def simulate(client, name):
    r = client.post(f"/api/security/simulate/{name}", json={"base_time": "2026-03-10T12:00:00"})
    assert r.status_code == 200
    return r.json()


def test_labels_are_right_and_do_not_depend_on_earlier_runs(client):
    for _ in range(2):
        for name, expected in SCENARIOS.items():
            assert simulate(client, name)["alert"]["threat_type"] == expected, name


def test_scores_differ_and_never_saturate(client):
    scores = [simulate(client, n)["alert"]["risk_score"] for n in SCENARIOS]
    assert max(scores) < 100
    assert len(set(scores)) >= 4


def test_ordinary_week_raises_no_alert(client):
    assert simulate(client, "normal")["alert"]["risk_score"] == 0
    assert client.get("/api/security/alerts").json()["count"] == 0


def test_takeover_explains_the_downloads_that_follow_it():
    takeover = {"detected": True, "threat_type": "ACCOUNT_TAKEOVER", "confidence": 0.5,
                "evidence": ["new_device", "new_location"]}
    insider = {"detected": True, "threat_type": "INSIDER_THREAT", "confidence": 0.8, "evidence": []}
    assert select_primary([insider, takeover]) is takeover
    assert select_primary([insider, {**takeover, "evidence": ["new_device"]}]) is insider
    assert select_primary([{**insider, "detected": False}]) is None


def test_privilege_changes_the_score():
    d = [{"detected": True, "threat_type": "INSIDER_THREAT", "confidence": 0.6, "severity": "HIGH", "evidence": []}]
    score = lambda level: RiskEngine().calculate(d, user_profile={"privilege_level": level}).risk_score  # noqa: E731
    assert score(1) < score(3) < score(5)


def event(day, hour, kind, **extra):
    return {"timestamp": f"2026-03-{day:02d}T{hour:02d}:00:00", "event_type": kind, "user_id": "DOC001",
            "device_id": "DEV-DOC001", "location": "Hyderabad", "success": True, **extra}


def test_signals_on_different_days_are_not_combined(tmp_path):
    """A replacement laptop one day and a late login another day is not a takeover."""
    import asyncio

    events = [event(3, 10, "LOGIN", device_id="DEV-NEW"), event(20, 23, "LOGIN")]
    run = lambda ev: asyncio.run(  # noqa: E731
        SecurityOrchestrator(str(tmp_path / "t.db")).analyze("DOC001", events=ev, persist_alert=False))
    assert run(events)["alert"]["risk_score"] == 0
    assert run([event(20, 23, "LOGIN", device_id="DEV-NEW")])["alert"]["threat_type"] == "ACCOUNT_TAKEOVER"


def test_ml_scores_attack_above_normal_day():
    user = get_user("DOC001")
    normal = [event(3, 10, "LOGIN")] + [
        event(3, 11, "PATIENT_RECORD_ACCESS", patient_id=f"PAT{i:03d}", records_accessed=1) for i in range(1, 12)]
    attack = [event(4, 2, "LOGIN", device_id="X", location="Mumbai"),
              event(4, 3, "FILE_DOWNLOAD", device_id="X", files_downloaded=200, bytes_transferred=10**8)]
    ml = get_ml_engine()
    assert not ml.score(normal, "DOC001", user).is_anomalous
    assert ml.score(normal + attack, "DOC001", user).is_anomalous


def test_review_workflow(client):
    alert_id = simulate(client, "insider-threat")["alert"]["alert_id"]
    body = {"decision": "CONFIRMED", "reason": "Verified with ward", "investigator": "Asha"}
    assert client.post(f"/api/security/alerts/{alert_id}/confirm", json=body).status_code == 200
    saved = client.get(f"/api/security/alerts/{alert_id}").json()
    assert (saved["status"], saved["investigator"]) == ("CONFIRMED", "Asha")
    users = {u["user_id"]: u for u in client.get("/api/security/users").json()["users"]}
    assert users["NUR001"]["open_alerts"] == 1
