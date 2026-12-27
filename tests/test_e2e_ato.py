"""End-to-end Account Takeover pipeline test.

This is the primary Phase 5 validation: generate ATO events, run the
complete pipeline, verify the expected threat type and risk level.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import agents so they self-register
import hcare_security.agents.ato_agent  # noqa: F401

from hcare_security.data.event_generator import EventGenerator
from hcare_security.orchestrator.security_orchestrator import SecurityOrchestrator

DB = "test_e2e_ato.db"


async def run_ato_test():
    print("\n=== Account Takeover End-to-End Pipeline Test ===\n")

    # Generate ATO scenario events
    events = EventGenerator.account_takeover_scenario(user_id="DOC001")
    print(f"[1] Generated {len(events)} ATO scenario events for DOC001")

    # Run full pipeline
    orch = SecurityOrchestrator(db_path=DB)
    result = await orch.analyze(user_id="DOC001", events=events)

    print(f"\n[2] Pipeline completed in {result['duration_ms']}ms")
    print(f"    Workflow ID: {result['workflow_id']}")

    # Planner
    planner = result["planner_output"]
    print(f"\n[3] Planner: agents_planned={planner['agents_planned']}")
    assert "ACCOUNT_TAKEOVER" in planner["agents_planned"], "ATO agent must be planned"

    # Detection results
    detections = result["detection_results"]
    ato_result = next((r for r in detections if r["threat_type"] == "ACCOUNT_TAKEOVER"), None)
    assert ato_result is not None, "ATO detection result must be present"
    print(f"\n[4] ATO Agent Result:")
    print(f"    detected={ato_result['detected']}")
    print(f"    confidence={ato_result['confidence']:.2f}")
    print(f"    severity={ato_result['severity']}")
    print(f"    evidence={ato_result['evidence']}")
    assert ato_result["detected"], "ATO must be detected"
    assert ato_result["confidence"] >= 0.50, f"Confidence too low: {ato_result['confidence']}"

    expected_evidence = {"new_device", "new_location", "unusual_login_time"}
    found_evidence = set(ato_result["evidence"])
    assert expected_evidence.issubset(found_evidence), (
        f"Missing expected evidence. Expected {expected_evidence}, got {found_evidence}"
    )
    print(f"    ✓ All expected evidence signals present")

    # UEBA
    ueba = result["ueba_result"]
    print(f"\n[5] UEBA: deviation={ueba['behavior_deviation']:.2f} anomalous={ueba['is_anomalous']}")

    # ML
    ml = result["ml_result"]
    print(f"\n[6] ML (IsolationForest): anomaly_score={ml['anomaly_score']:.2f}")
    assert 0.0 <= ml["anomaly_score"] <= 1.0

    # Correlation
    corr = result["correlation_result"]
    print(f"\n[7] Correlation: strength={corr['correlation_strength']:.2f}")
    print(f"    sequences={corr['event_sequences']}")

    # Risk
    risk = result["risk_output"]
    print(f"\n[8] Risk Engine: score={risk['risk_score']} level={risk['risk_level']}")
    assert risk["risk_score"] > 0, "Risk score must be > 0 for detected threat"
    assert risk["risk_level"] in ("MEDIUM", "HIGH", "CRITICAL"), (
        f"Expected HIGH or CRITICAL risk for ATO, got {risk['risk_level']}"
    )
    print(f"    ✓ Risk level is {risk['risk_level']} (expected MEDIUM+)")

    # Recommendation
    rec = result["recommendation_output"]
    print(f"\n[9] Recommendations: {rec['actions'][:3]}...")
    assert len(rec["actions"]) > 0
    assert any("MFA" in a or "ALERT" in a or "REAUTH" in a for a in rec["actions"]), (
        f"Expected MFA/ALERT/REAUTH recommendation, got: {rec['actions']}"
    )
    print(f"    ✓ Recommendations include security actions")

    # Consolidator / Alert
    alert = result.get("alert")
    assert alert is not None, "Alert must be created"
    print(f"\n[10] Alert created:")
    print(f"    alert_id={alert['alert_id'][:8]}")
    print(f"    threat_type={alert['threat_type']}")
    print(f"    risk_score={alert['risk_score']}")
    print(f"    risk_level={alert['risk_level']}")
    print(f"    evidence_summary={alert['evidence_summary']}")
    assert alert["threat_type"] == "ACCOUNT_TAKEOVER"

    print(f"\n[11] Summary (first 200 chars):")
    summary = result.get("summary", "")
    print(f"    {summary[:200]}...")

    print("\n" + "="*50)
    print("✓ ALL ACCOUNT TAKEOVER PIPELINE TESTS PASSED")
    print("="*50)
    return result


def cleanup():
    import gc, time
    gc.collect()
    time.sleep(0.2)
    for f in [DB, DB + "-wal", DB + "-shm"]:
        try:
            os.remove(f)
        except (FileNotFoundError, PermissionError):
            pass


if __name__ == "__main__":
    try:
        asyncio.run(run_ato_test())
    finally:
        cleanup()
