"""Train and honestly evaluate the insider threat model on CERT r4.2.

    python scripts/download_cert.py     (once)
    python scripts/train_model.py

Every number comes from people the model never saw in training: users are split into five
groups, and each group is scored by a model trained on the other four. The alert
threshold is also chosen on the training groups only.
"""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from hcare_security.ml.features import COUNTS, FEATURES, build_features, daily_counts  # noqa: E402

CERT = ROOT / "data" / "cert"
SETUP_DAYS = 45          # used only to learn each person's usual device and hours
FALSE_ALERT_RATE = 0.001 # alert budget: at most 1 in 1,000 normal days
SEED = 42


def load_events() -> pd.DataFrame:
    parts = []
    for name, kinds in (
        ("logon", {"Logon": "login", "Logoff": "other"}),
        ("device", {"Connect": "export", "Disconnect": "other"}),
        ("file", None),
    ):
        cols = ["id", "date", "user", "pc"] + (["activity"] if kinds else [])
        d = pd.read_csv(CERT / "r4.2" / f"{name}.csv", usecols=cols, dtype=str)
        d["kind"] = d["activity"].map(kinds) if kinds else "download"
        parts.append(d[["id", "date", "user", "pc", "kind"]])
    ev = pd.concat(parts, ignore_index=True)
    ev["time"] = pd.to_datetime(ev.pop("date"), format="%m/%d/%Y %H:%M:%S")
    ev["amount"] = 1
    return ev


def load_labels() -> pd.DataFrame:
    """Malicious event ids from the official answer key."""
    rows = []
    for scenario in (1, 2, 3):
        files = list(CERT.glob(f"answers/**/r4.2-{scenario}/*.csv"))
        for f in files:
            for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                kind, event_id, _ = line.split(",", 2)
                if kind.strip('"') in ("logon", "device", "file"):
                    rows.append((event_id.strip('"'), scenario))
    return pd.DataFrame(rows, columns=["id", "scenario"])


def daily_table() -> pd.DataFrame:
    ev = load_events()
    hour = ev["time"].dt.hour
    early = ev["time"] < ev["time"].min() + pd.Timedelta(days=SETUP_DAYS)
    # Usual device: the most used one. Usual hours: 5th to 95th percentile, plus an hour.
    first = ev[early & ev["kind"].isin(["login", "other"])]
    pc = first.groupby("user")["pc"].agg(lambda s: s.value_counts().index[0])
    hours = hour[first.index].groupby(first["user"]).quantile([0.05, 0.95]).unstack()
    ev["other_device"] = ev["pc"] != ev["user"].map(pc)
    ev["off_hours"] = (hour < ev["user"].map(hours[0.05]) - 1) | (hour > ev["user"].map(hours[0.95]) + 1)
    labels = load_labels()
    bad = ev.merge(labels, on="id")
    if len(bad) != len(labels):
        print(f"warning: matched {len(bad)} of {len(labels)} labelled events")
    ev = ev[~early]
    daily = daily_counts(ev)
    bad = bad.assign(day=bad["time"].dt.normalize()).groupby(["user", "day"], as_index=False)["scenario"].first()
    daily = daily.merge(bad, on=["user", "day"], how="left")
    daily["scenario"] = daily["scenario"].fillna(0).astype(int)
    return daily


def make_supervised():
    return HistGradientBoostingClassifier(
        max_iter=200, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=40,
        l2_regularization=1.0, class_weight="balanced", random_state=SEED,
    )


def supervised_scores(train, test):
    m = make_supervised().fit(train[FEATURES], train["y"])
    return m.predict_proba(test[FEATURES])[:, 1]


def isolation_scores(train, test):
    m = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=4).fit(train[FEATURES])
    return -m.score_samples(test[FEATURES])


def rule_scores(train, test):
    """The simplest thing that could work: count off-hours activity and USB connections."""
    return test["off_hours"] + test["exports"]


def evaluate(data: pd.DataFrame, scorer) -> dict:
    """Out-of-fold metrics, by day and by person."""
    folds = StratifiedGroupKFold(5, shuffle=True, random_state=SEED)
    score = np.zeros(len(data))
    alert = np.zeros(len(data), bool)
    for tr, te in folds.split(data, data["insider"], data["user"]):
        train, test = data.iloc[tr], data.iloc[te]
        score[te] = scorer(train, test)
        # Threshold: inner split of the training people, so it is not set on fitted scores
        inner = StratifiedGroupKFold(4, shuffle=True, random_state=SEED)
        a, b = next(inner.split(train, train["insider"], train["user"]))
        held = train.iloc[b]
        s = np.asarray(scorer(train.iloc[a], held))
        alert[te] = score[te] > np.quantile(s[held["y"].to_numpy() == 0], 1 - FALSE_ALERT_RATE)
    y = data["y"].to_numpy()
    people = pd.DataFrame({
        "user": data["user"], "caught": alert & (y == 1), "false": alert & (y == 0),
        "scenario": data["scenario"],
    }).groupby("user").agg(caught=("caught", "any"), false=("false", "any"), scenario=("scenario", "max"))
    insiders = people[people["scenario"] > 0]
    normal = people[people["scenario"] == 0]
    return {
        "roc_auc": roc_auc_score(y, score),
        "average_precision": average_precision_score(y, score),
        "days_flagged": int(alert.sum()),
        "days_flagged_correct": int((alert & (y == 1)).sum()),
        "day_precision": float(y[alert].mean()) if alert.any() else 0.0,
        "day_recall": float(alert[y == 1].mean()),
        "insiders_caught": int(insiders["caught"].sum()),
        "insiders_total": len(insiders),
        "normal_people_flagged": int(normal["false"].sum()),
        "normal_people_total": len(normal),
        "by_scenario": {
            int(k): {"caught": int(g["caught"].sum()), "total": len(g)}
            for k, g in insiders.groupby("scenario")
        },
    }


def main() -> None:
    daily = daily_table()
    daily.to_pickle(CERT / "daily.pkl")
    feats = build_features(daily[["user", "day", *COUNTS]])
    data = feats.merge(daily[["user", "day", "scenario"]], on=["user", "day"])
    data["y"] = (data["scenario"] > 0).astype(int)
    data["insider"] = data.groupby("user")["y"].transform("max")
    print(f"{len(data):,} person-days, {data['user'].nunique()} people, "
          f"{data['y'].sum()} malicious days by {data.loc[data.y == 1, 'user'].nunique()} insiders", flush=True)

    results = {}
    for name, fn in (("Trained model", supervised_scores), ("Isolation Forest", isolation_scores),
                     ("Simple rule", rule_scores)):
        results[name] = evaluate(data, fn)
        print(name, json.dumps(results[name]), flush=True)

    # Final model: all people. Map its score to 0-1 by how rare that score is on normal days.
    folds = StratifiedGroupKFold(5, shuffle=True, random_state=SEED)
    oof = np.zeros(len(data))
    for tr, te in folds.split(data, data["insider"], data["user"]):
        oof[te] = supervised_scores(data.iloc[tr], data.iloc[te])
    normal_scores = np.sort(oof[data["y"] == 0])
    grid = np.unique(np.concatenate([np.linspace(0, 0.99, 100), 1 - np.logspace(-2, -5, 40)]))
    joblib.dump({
        "model": make_supervised().fit(data[FEATURES], data["y"]),
        "features": FEATURES,
        "rarity_grid": grid,
        "score_grid": np.quantile(normal_scores, grid),
        "threshold": float(np.quantile(normal_scores, 1 - FALSE_ALERT_RATE)),
        "sklearn": sklearn.__version__,
    }, ROOT / "config" / "usb_model.joblib")
    path = ROOT / "config" / "model_report.json"
    old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    path.write_text(json.dumps({**old, "cert": {
        "dataset": "CERT Insider Threat Test Dataset r4.2",
        "source": "https://doi.org/10.1184/R1/12841247.v1",
        "evaluated_on": date.today().isoformat(),
        "people": int(data["user"].nunique()),
        "person_days": len(data),
        "malicious_days": int(data["y"].sum()),
        "false_alert_budget": FALSE_ALERT_RATE,
        "results": results,
    }}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
