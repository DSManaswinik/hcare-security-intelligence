"""Features of the USB/insider model, shared by CERT training data and live events.

Each row is one person on one day. Only signals that exist in BOTH places are used, so
what is measured on CERT is what runs in the app:

    logins            sign-ins
    off_hours         sign-ins, USB connections and downloads outside the usual shift
    other_device      the same events on a machine that is not the person's usual one
    downloads         files copied or downloaded
    exports           USB-drive connections (CERT) / FILE_EXPORT events (hospital)

The model depends heavily on `exports`: without it, it catches 29 of 72 CERT insiders
instead of 67. So the app only uses it for logs that contain export events.

Patient-record activity has no CERT equivalent. ml/hospital.py covers it.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

COUNTS = ["logins", "off_hours", "other_device", "downloads", "exports"]
FEATURES = (
    COUNTS
    + [f"{c}_vs_usual" for c in COUNTS]
    + [f"{c}_7d" for c in COUNTS]
)
HISTORY_DAYS = 60


def build_features(daily: pd.DataFrame, usual: pd.DataFrame | None = None) -> pd.DataFrame:
    """Turn daily counts into model features.

    daily: columns user, day (datetime64) and COUNTS, one row per active day.
    usual: optional per-user daily averages (index user) for people without history yet.

    Every comparison looks backwards only: today is never part of its own baseline.
    """
    daily = daily.sort_values(["user", "day"]).reset_index(drop=True)
    logs = np.log1p(daily[COUNTS].astype(float))
    out = daily[["user", "day"]].copy()
    grouped = logs.groupby(daily["user"])
    past = grouped.transform(lambda s: s.shift(1).rolling(HISTORY_DAYS, min_periods=5).mean())
    week = grouped.transform(lambda s: s.rolling(7, min_periods=1).mean())
    if usual is not None:
        start = np.log1p(usual.reindex(daily["user"])[COUNTS].astype(float)).reset_index(drop=True)
        past = past.fillna(start)
    # No history and no profile: treat today as usual rather than as an anomaly
    past = past.fillna(logs)
    for c in COUNTS:
        out[c] = logs[c]
        out[f"{c}_vs_usual"] = logs[c] - past[c]
        out[f"{c}_7d"] = week[c] - past[c]
    return out


def daily_counts(events: pd.DataFrame) -> pd.DataFrame:
    """Aggregate normalised events (user, time, kind, amount, off_hours, other_device).

    kind is one of "login", "download", "export", "other".
    """
    amount = events["amount"].astype(float)
    kind = events["kind"]
    counted = kind != "other"
    frame = pd.DataFrame({
        "user": events["user"],
        "day": events["time"].dt.normalize(),
        "logins": (kind == "login").astype(float),
        "off_hours": (events["off_hours"] & counted).astype(float),
        "other_device": (events["other_device"] & counted).astype(float),
        "downloads": amount.where(kind == "download", 0.0),
        "exports": (kind == "export").astype(float),
    })
    return frame.groupby(["user", "day"], as_index=False, observed=True)[COUNTS].sum()
