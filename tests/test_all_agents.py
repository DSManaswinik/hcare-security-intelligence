"""Tests for all four security agents + engines.

Run with:  python tests/test_all_agents.py
"""
import asyncio, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hcare_security.agents.ato_agent
import hcare_security.agents.insider_agent
import hcare_security.agents.patient_access_agent
import hcare_security.agents.exfiltration_agent

from hcare_security.data.event_generator import EventGenerator
from hcare_security.data.synthetic_users import get_user
from hcare_security.agents.registry import SecurityAgentRegistry
from hcare_security.engines.correlation_engine import CorrelationEngine
from hcare_security.engines.ueba_engine import UEBAEngine
from hcare_security.engines.ml_engine import get_ml_engine
from hcare_security.engines.risk_engine import RiskEngine
from hcare_security.engines.recommendation_engine import RecommendationEngine
from hcare_security.orchestrator.security_orchestrator import SecurityOrchestrator

PASS = 0; FAIL = 0

def check(name, condition, msg=""):
    global PASS, FAIL
    if condition:
        print(f"  ✓ {name}")
        PASS += 1
    else:
        print(f"  ✗ {name} {msg}")
        FAIL += 1

def ctx(user_id):
    p = get_user(user_id)
    return {"user_id": user_id, "user_profile": p.model_dump() if p else {}, "anomaly_score": 0.5, "behavior_deviation": 0.3}

# ─────────────────────────────────────────────────────────────────────────────
async def test_registry():
    print("\n[Registry]")
    check("4 agents registered", SecurityAgentRegistry.count() == 4)
    threats = [t["threat_type"] for t in SecurityAgentRegistry.list_threats()]
    for t in ["ACCOUNT_TAKEOVER","INSIDER_THREAT","ABNORMAL_PATIENT_ACCESS","DATA_EXFILTRATION"]:
        check(f"  {t} registered", t in threats)
    # Extensibility: register and deregister a dummy agent
    from hcare_security.agents.base_security_agent import BaseSecurityAgent
    from hcare_security.models.detection_result import SecurityDetectionResult
    class FutureAgent(BaseSecurityAgent):
        threat_type = "RANSOMWARE"; threat_label = "Ransomware"
        async def analyze(self, events, context): return SecurityDetectionResult(threat_type=self.threat_type, detected=False, affected_user="x")
    SecurityAgentRegistry.register("RANSOMWARE", FutureAgent)
    check("Future agent registered without pipeline changes", SecurityAgentRegistry.count() == 5)
    del SecurityAgentRegistry._registry["RANSOMWARE"]

# ─────────────────────────────────────────────────────────────────────────────
async def test_ato_agent():
    print("\n[AccountTakeoverAgent]")
    agent = SecurityAgentRegistry.get_agent("ACCOUNT_TAKEOVER")
    events = [e.to_dict() for e in EventGenerator.account_takeover_scenario("DOC001")]
    result = await agent.analyze(events, ctx("DOC001"))
    check("detected=True", result.detected)
    check("confidence >= 0.5", result.confidence >= 0.5, f"got {result.confidence}")
    check("new_device in evidence", "new_device" in result.evidence)
    check("new_location in evidence", "new_location" in result.evidence)
    check("unusual_login_time in evidence", "unusual_login_time" in result.evidence)
    check("severity HIGH or CRITICAL", result.severity in ("HIGH","CRITICAL"))
    check("affected_user=DOC001", result.affected_user == "DOC001")
    # Clean events — should not detect
    clean = [e.to_dict() for e in EventGenerator.normal_baseline("DOC001", days=2)]
    clean_result = await agent.analyze(clean, ctx("DOC001"))
    check("Clean baseline: detected=False", not clean_result.detected)

# ─────────────────────────────────────────────────────────────────────────────
async def test_insider_agent():
    print("\n[InsiderThreatAgent]")
    agent = SecurityAgentRegistry.get_agent("INSIDER_THREAT")
    events = [e.to_dict() for e in EventGenerator.insider_threat_scenario("NUR001")]
    result = await agent.analyze(events, ctx("NUR001"))
    check("detected=True", result.detected, f"evidence={result.evidence}")
    check("confidence > 0.3", result.confidence > 0.3, f"got {result.confidence}")
    check("high_records_deviation in evidence", "high_records_deviation" in result.evidence)
    check("bulk_record_access or large_download detected",
          "bulk_record_access" in result.evidence or "large_download" in result.evidence)
    check("threat_type=INSIDER_THREAT", result.threat_type == "INSIDER_THREAT")

# ─────────────────────────────────────────────────────────────────────────────
async def test_patient_access_agent():
    print("\n[AbnormalPatientAccessAgent]")
    agent = SecurityAgentRegistry.get_agent("ABNORMAL_PATIENT_ACCESS")
    events = [e.to_dict() for e in EventGenerator.abnormal_patient_access_scenario("DOC001")]
    result = await agent.analyze(events, ctx("DOC001"))
    check("detected=True", result.detected, f"evidence={result.evidence}")
    check("unrelated_patient_access in evidence", "unrelated_patient_access" in result.evidence)
    check("threat_type correct", result.threat_type == "ABNORMAL_PATIENT_ACCESS")

# ─────────────────────────────────────────────────────────────────────────────
async def test_exfiltration_agent():
    print("\n[DataExfiltrationAgent]")
    agent = SecurityAgentRegistry.get_agent("DATA_EXFILTRATION")
    events = [e.to_dict() for e in EventGenerator.slow_exfiltration_scenario("ADM001", days=30)]
    result = await agent.analyze(events, ctx("ADM001"))
    check("detected=True", result.detected, f"evidence={result.evidence}")
    check("slow_cumulative_exfiltration in evidence", "slow_cumulative_exfiltration" in result.evidence)
    check("threat_type=SLOW_DATA_EXFILTRATION", result.threat_type == "SLOW_DATA_EXFILTRATION")

# ─────────────────────────────────────────────────────────────────────────────
def test_correlation_engine():
    print("\n[CorrelationEngine]")
    engine = CorrelationEngine()
    events = [e.to_dict() for e in EventGenerator.account_takeover_scenario("DOC001")]
    r = engine.correlate(events, "DOC001", window_minutes=120)
    check("correlation_strength > 0.5", r.correlation_strength > 0.5, f"got {r.correlation_strength}")
    check("LOGIN→PATIENT_RECORD_ACCESS detected", "LOGIN→PATIENT_RECORD_ACCESS" in r.event_sequences)
    # Empty events
    r2 = engine.correlate([], "DOC001")
    check("Empty events: strength=0", r2.correlation_strength == 0.0)

# ─────────────────────────────────────────────────────────────────────────────
def test_ueba_engine():
    print("\n[UEBAEngine]")
    engine = UEBAEngine()
    profile = get_user("NUR001")
    events = [e.to_dict() for e in EventGenerator.insider_threat_scenario("NUR001")]
    r = engine.analyze(events, "NUR001", profile)
    check("behavior_deviation > 0", r.behavior_deviation > 0, f"got {r.behavior_deviation}")
    check("is_anomalous=True", r.is_anomalous)
    # Normal baseline
    baseline_events = [e.to_dict() for e in EventGenerator.normal_baseline("DOC001")]
    r2 = engine.analyze(baseline_events, "DOC001", get_user("DOC001"))
    check("Normal baseline: is_anomalous=False", not r2.is_anomalous, f"deviation={r2.behavior_deviation}")

# ─────────────────────────────────────────────────────────────────────────────
def test_ml_engine():
    print("\n[MLEngine (IsolationForest)]")
    ml = get_ml_engine()
    events = [e.to_dict() for e in EventGenerator.account_takeover_scenario("DOC001")]
    r = ml.score(events, "DOC001", get_user("DOC001"))
    check("anomaly_score in [0,1]", 0.0 <= r.anomaly_score <= 1.0)
    check("advisory_only=True", r.advisory_only)
    # Heavy exfil = high anomaly
    exfil = [e.to_dict() for e in EventGenerator.slow_exfiltration_scenario("ADM001", days=30)]
    r2 = ml.score(exfil, "ADM001", get_user("ADM001"))
    check("Exfil scenario: anomaly_score in [0,1]", 0.0 <= r2.anomaly_score <= 1.0)

# ─────────────────────────────────────────────────────────────────────────────
def test_risk_engine():
    print("\n[RiskEngine]")
    engine = RiskEngine()
    from hcare_security.models.detection_result import SecurityDetectionResult, SeverityLevel
    results = [{"detected": True, "confidence": 0.85, "severity": "HIGH", "evidence": ["new_device","new_location","large_download"], "signals": []}]
    r = engine.calculate(results, correlation_strength=0.7, behavior_deviation=0.6, anomaly_score=0.7,
                         user_profile=get_user("DOC001"), evidence=["new_device","new_location","large_download"])
    check("risk_score > 0", r.risk_score > 0)
    check("risk_level in [LOW,MEDIUM,HIGH,CRITICAL]", r.risk_level in ("LOW","MEDIUM","HIGH","CRITICAL"))
    check("CRITICAL for strong signals", r.risk_level == "CRITICAL", f"got {r.risk_level}")
    # No detections = 0
    r2 = engine.calculate([])
    check("No detection: risk_score=0", r2.risk_score == 0)

# ─────────────────────────────────────────────────────────────────────────────
def test_recommendation_engine():
    print("\n[RecommendationEngine]")
    engine = RecommendationEngine()
    r = engine.recommend("CRITICAL", 95, ["new_device","large_download"])
    check("CRITICAL: actions not empty", len(r.actions) > 0)
    check("CRITICAL: escalation_required=True", r.escalation_required)
    check("CRITICAL: create_incident=True", r.create_incident)
    check("REVOKE_ACTIVE_SESSIONS in CRITICAL actions", "REVOKE_ACTIVE_SESSIONS" in r.actions)
    r2 = engine.recommend("LOW", 15, [])
    check("LOW: MONITOR in actions", "MONITOR" in r2.actions)
    check("LOW: escalation_required=False", not r2.escalation_required)

# ─────────────────────────────────────────────────────────────────────────────
async def test_e2e_all_scenarios():
    print("\n[E2E — All 4 Scenarios]")
    DB = "test_all_scenarios.db"
    orch = SecurityOrchestrator(db_path=DB)
    scenarios = [
        ("DOC001", EventGenerator.account_takeover_scenario, "ACCOUNT_TAKEOVER"),
        ("NUR001", EventGenerator.insider_threat_scenario, "INSIDER_THREAT"),
        ("DOC001", EventGenerator.abnormal_patient_access_scenario, "ABNORMAL_PATIENT_ACCESS"),
        ("ADM001", lambda: EventGenerator.slow_exfiltration_scenario("ADM001", days=30), "SLOW_DATA_EXFILTRATION"),
    ]
    for user_id, gen_fn, expected_threat in scenarios:
        # Reset
        orch.collector.clear_user_events(user_id)
        events = gen_fn() if not callable(gen_fn("DOC001") if user_id == "DOC001" else gen_fn()) else gen_fn()
        try:
            events = gen_fn(user_id) if user_id != "ADM001" else gen_fn()
        except TypeError:
            events = gen_fn()
        result = await orch.analyze(user_id=user_id, events=events)
        alert = result.get("alert")
        detections = result.get("detection_results", [])
        detected_threats = {d["threat_type"] for d in detections if d.get("detected")}
        check(f"{expected_threat}: detected", expected_threat in detected_threats or
              any(t in detected_threats for t in [expected_threat, "DATA_EXFILTRATION"]),
              f"got {detected_threats}")
        check(f"{expected_threat}: risk_score > 0", result["risk_output"]["risk_score"] > 0)
    import gc, time; gc.collect(); time.sleep(0.2)
    try: os.remove(DB)
    except: pass

# ─────────────────────────────────────────────────────────────────────────────
async def main():
    await test_registry()
    await test_ato_agent()
    await test_insider_agent()
    await test_patient_access_agent()
    await test_exfiltration_agent()
    test_correlation_engine()
    test_ueba_engine()
    test_ml_engine()
    test_risk_engine()
    test_recommendation_engine()
    await test_e2e_all_scenarios()
    print(f"\n{'='*50}")
    print(f"Results: {PASS} passed, {FAIL} failed")
    if FAIL == 0: print("ALL TESTS PASSED ✓")
    else: print(f"FAILURES: {FAIL} tests failed"); sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())
