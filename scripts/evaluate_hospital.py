"""Train the hospital behaviour model, then test the whole pipeline on simulated staff.

    python scripts/evaluate_hospital.py

Training and test staff are different simulated people. The attacks come in three
strengths, so the result also shows what the system misses.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from hcare_security.data.simulator import ATTACKS, Staff  # noqa: E402
from hcare_security.ml import hospital  # noqa: E402

TRAIN_STAFF, CALIBRATE_STAFF, NORMAL_STAFF, PER_ATTACK = 400, 400, 400, 40
STRENGTHS = {"subtle": 1.0, "clear": 2.0, "blatant": 3.0}


def staff_days(seeds) -> list[list[float]]:
    rows = []
    for n in seeds:
        s = Staff(np.random.default_rng(n), n)
        rows += [hospital.day_features(d, s.profile) for d in hospital.by_day(s.month()).values()]
    return rows


def run_case(case) -> tuple:
    """Run one simulated person-month through the real pipeline."""
    import hcare_security.agents.ato_agent, hcare_security.agents.insider_agent  # noqa: E401,F401
    import hcare_security.agents.patient_access_agent, hcare_security.agents.exfiltration_agent  # noqa: E401,F401
    import hcare_security.orchestrator.security_orchestrator as so

    logging.disable(logging.CRITICAL)
    seed, kind, strength = case
    s = Staff(np.random.default_rng(seed), seed)
    events = s.month()
    if kind:
        events += s.attack(kind, STRENGTHS[strength])
    so.get_user = lambda _: _Profile(s.profile)
    orch = so.get_orchestrator(os.path.join(tempfile.gettempdir(), f"hcare_eval_{os.getpid()}.db"))
    r = asyncio.run(orch.analyze(s.profile["user_id"], events=events, persist_alert=False))
    a = r["alert"]
    label = a["threat_type"] if a["risk_score"] > 0 else None
    return kind, strength, label, a["risk_score"], r["ml_result"]["is_anomalous"]


class _Profile(dict):
    __getattr__ = dict.__getitem__

    def model_dump(self):
        return dict(self)


def main() -> None:
    workers = max(1, min(6, (os.cpu_count() or 2) - 2))
    with ProcessPoolExecutor(workers) as ex:
        def days(first, count):
            chunks = np.array_split(np.arange(first, first + count), workers)
            return np.array([r for rows in ex.map(staff_days, [c.tolist() for c in chunks]) for r in rows])

        train, calibrate = days(10_000, TRAIN_STAFF), days(20_000, CALIBRATE_STAFF)
        model = IsolationForest(n_estimators=200, random_state=42).fit(train)
        # Rarity is measured on people the model was not fitted on
        scores = -model.score_samples(calibrate)
        grid = np.unique(np.concatenate([np.linspace(0, 0.99, 100), 1 - np.logspace(-2, -4, 30)]))
        joblib.dump({"model": model, "score_grid": np.quantile(scores, grid), "rarity_grid": grid,
                     "sklearn": sklearn.__version__}, ROOT / "config" / "hospital_model.joblib")
        print(f"trained on {len(train):,} normal days", flush=True)

        cases = [(70_000 + i, None, None) for i in range(NORMAL_STAFF)]
        cases += [(80_000 + 1000 * k + 100 * j + i, kind, st)
                  for k, kind in enumerate(ATTACKS) for j, st in enumerate(STRENGTHS) for i in range(PER_ATTACK)]
        out = list(ex.map(run_case, cases, chunksize=10))

    normal = [r for r in out if r[0] is None]
    false = [r for r in normal if r[2]]
    report = {
        "normal_months": len(normal),
        "false_alarms": len(false),
        "ml_flagged_normal": sum(r[4] for r in normal),
        "attacks": [],
    }
    for kind in ATTACKS:
        for st in STRENGTHS:
            g = [r for r in out if r[0] == kind and r[1] == st]
            hit = [r for r in g if r[2]]
            report["attacks"].append({
                "threat": kind, "strength": st, "cases": len(g), "detected": len(hit),
                "correct_label": sum(r[2] == kind for r in g),
                "median_risk": float(np.median([r[3] for r in hit])) if hit else None,
                "ml_flagged": sum(r[4] for r in g),
            })
    path = ROOT / "config" / "model_report.json"
    full = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    full["hospital"] = report
    path.write_text(json.dumps(full, indent=2), encoding="utf-8")
    print(f"normal months: {len(false)} of {len(normal)} raised a false alarm; ML flagged {report['ml_flagged_normal']}")
    print("false alarm types:", {t: sum(r[2] == t for r in false) for t in {r[2] for r in false}})
    for a in report["attacks"]:
        print("{threat:24} {strength:8} detected {detected}/{cases} correct label {correct_label} "
              "median risk {median_risk} ML {ml_flagged}".format(**a))


if __name__ == "__main__":
    main()
