"""ML engine: how unusual was this person's behaviour, compared with their own normal?

Two trained models:

  hospital model  Isolation Forest on normal staff days (ml/hospital.py). Always used.
                  Trained on simulated staff (scripts/evaluate_hospital.py).
  USB model       Trained and tested on the CERT Insider Threat dataset
                  (scripts/train_model.py). Used when the logs contain USB exports.

Scores are ADVISORY. They add a few points in the RiskEngine, and a USB model match is
one of the two or more signals an insider alert needs. Neither can raise an alert alone.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from hcare_security.ml import hospital
from hcare_security.ml.features import COUNTS, build_features, daily_counts

logger = logging.getLogger("hcare_security.engines.ml")

CONFIG = Path(__file__).parent.parent.parent / "config"
_KINDS = {"LOGIN": "login", "FILE_DOWNLOAD": "download", "FILE_EXPORT": "export"}


@dataclass
class MLResult:
    """Output of the ML engine."""
    user_id: str
    anomaly_score: float                 # 0 = usual, 0.5 = 1 in 100 normal days, 1 = 1 in 10,000
    is_anomalous: bool                   # rarer than 1 in 1,000 normal days
    features_used: dict[str, float] = field(default_factory=dict)
    usb_model_days: list[str] = field(default_factory=list)
    notes: str = ""
    advisory_only: bool = True


def rarity_to_score(rarity: np.ndarray | float) -> np.ndarray:
    """Map "share of normal days that score lower" to 0-1 on a log scale."""
    return np.clip(-np.log10(np.maximum(1 - np.asarray(rarity), 1e-9)) / 4, 0, 1)


class MLEngine:
    """Scores each day and reports the most unusual one. Models load on first use."""

    def __init__(self, folder: Path = CONFIG) -> None:
        self._folder = folder
        self._bundles: dict[str, dict[str, Any]] = {}

    def _load(self, name: str, script: str) -> dict[str, Any]:
        if name not in self._bundles:
            path = self._folder / f"{name}.joblib"
            if not path.exists():
                raise FileNotFoundError(f"{path} is missing. Create it with scripts/{script}")
            self._bundles[name] = joblib.load(path)
        return self._bundles[name]

    def score(self, events: list[dict[str, Any]], user_id: str, user_profile: Any) -> MLResult:
        if not events or not user_profile:
            return MLResult(user_id, 0.0, False, notes="Not enough data to score")
        profile = user_profile if isinstance(user_profile, dict) else user_profile.model_dump()

        bundle = self._load("hospital_model", "evaluate_hospital.py")
        days = hospital.by_day(events)
        X = np.array([hospital.day_features(d, profile) for d in days.values()])
        rarity = np.interp(-bundle["model"].score_samples(X), bundle["score_grid"], bundle["rarity_grid"])
        scores = dict(zip(days, rarity_to_score(rarity)))

        usb_days: list[str] = []
        if any(e.get("event_type") == "FILE_EXPORT" for e in events):
            usb_scores, usb_days = self._score_usb(events, user_id, profile)
            for day, value in usb_scores.items():
                scores[day] = max(scores[day], value)

        worst = max(scores, key=scores.get)
        row = X[list(days).index(worst)]
        return MLResult(
            user_id=user_id,
            anomaly_score=round(float(scores[worst]), 3),
            is_anomalous=bool(scores[worst] >= 0.75),
            features_used={k: round(float(v), 2) for k, v in zip(hospital.FEATURES, row)},
            usb_model_days=usb_days,
            notes=f"Most unusual day: {worst}",
        )

    def _score_usb(self, events, user_id, profile) -> tuple[dict[str, float], list[str]]:
        bundle = self._load("usb_model", "train_model.py")
        daily = daily_counts(_normalise(events, user_id, profile))
        usual = pd.DataFrame(
            [{"logins": 1.0, "off_hours": 0.0, "other_device": 0.0,
              "downloads": profile["avg_downloads_per_day"], "exports": 0.0}],
            index=[user_id],
        )
        features = build_features(daily, usual)
        raw = bundle["model"].predict_proba(features[bundle["features"]])[:, 1]
        rarity = np.interp(raw, bundle["score_grid"], bundle["rarity_grid"])
        names = [f"{d:%Y-%m-%d}" for d in features["day"]]
        flagged = [n for n, r in zip(names, raw) if r > bundle["threshold"]]
        return dict(zip(names, rarity_to_score(rarity).tolist())), flagged


def _normalise(events: list[dict[str, Any]], user_id: str, profile: dict[str, Any]) -> pd.DataFrame:
    time = pd.to_datetime(pd.Series([str(e["timestamp"]) for e in events]), format="ISO8601")
    hour = time.dt.hour
    return pd.DataFrame({
        "user": user_id,
        "time": time,
        "kind": [_KINDS.get(e.get("event_type"), "other") for e in events],
        "amount": [int(e.get("files_downloaded") or 0) for e in events],
        "off_hours": (hour < profile["normal_hours_start"]) | (hour >= profile["normal_hours_end"]),
        "other_device": [
            bool(e.get("device_id")) and e["device_id"] != profile["normal_device"] for e in events
        ],
    })


_ml_engine = MLEngine()


def get_ml_engine() -> MLEngine:
    """Return the shared MLEngine."""
    return _ml_engine


__all__ = ["MLEngine", "MLResult", "get_ml_engine"]
