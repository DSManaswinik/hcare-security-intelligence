"""API smoke test — verify the FastAPI server responds correctly."""
import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8001"

def post(path, body=None):
    data = json.dumps(body or {}).encode()
    req = urllib.request.Request(
        BASE + path, data=data,
        headers={"Content-Type": "application/json"}, method="POST"
    )
    r = urllib.request.urlopen(req, timeout=60)
    return json.loads(r.read())

def get(path):
    r = urllib.request.urlopen(BASE + path, timeout=30)
    return json.loads(r.read())

if __name__ == "__main__":
    print("=== API Smoke Test ===")

    h = get("/health")
    print(f"Health: {h}")
    assert h["status"] == "healthy"

    result = post("/api/security/simulate/account-takeover")
    risk = result["risk_output"]
    alert = result["alert"]
    scenario = result.get("scenario", "")
    print(f"Scenario: {scenario}")
    print(f"Events: {result['events_generated']}")
    print(f"Risk: {risk['risk_score']}/100 ({risk['risk_level']})")
    print(f"Threat: {alert['threat_type']}")
    print(f"Evidence: {alert['evidence_summary']}")
    assert alert["threat_type"] == "ACCOUNT_TAKEOVER"
    assert risk["risk_score"] > 0
    print("simulate/account-takeover: PASS")

    dash = get("/api/security/dashboard")
    print(f"Dashboard alerts: {dash['total_alerts']}")
    assert dash["total_alerts"] >= 1
    print("dashboard: PASS")

    alerts = get("/api/security/alerts")
    print(f"Alerts list: {alerts['count']} alerts")
    print("=== API SMOKE TESTS PASSED ===")
