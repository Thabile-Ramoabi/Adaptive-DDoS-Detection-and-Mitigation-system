"""Chronological partitions with timestamp ties kept together."""

from dataclasses import dataclass

import numpy as np
import pandas as pd


@dataclass(frozen=True)
class TimeSplit:
    train: np.ndarray
    validation: np.ndarray
    test: np.ndarray
    boundaries: tuple[str, str]


def chronological_split(timestamps: pd.Series) -> TimeSplit:
    times = pd.to_datetime(timestamps, errors="raise", utc=True)
    if times.isna().any() or len(times) < 3:
        raise ValueError("At least three valid timestamps are required")
    ordered = times.sort_values(kind="stable")
    first = ordered.iloc[int(len(times) * 0.70)]
    second = ordered.iloc[int(len(times) * 0.85)]
    train = np.flatnonzero(times < first)
    validation = np.flatnonzero((times >= first) & (times < second))
    test = np.flatnonzero(times >= second)
    if any(len(part) == 0 for part in (train, validation, test)):
        raise ValueError("Timestamp ties produce an empty chronological partition")
    return TimeSplit(train, validation, test, (first.isoformat(), second.isoformat()))
