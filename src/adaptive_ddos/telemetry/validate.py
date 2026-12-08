"""Runtime contract validation for the telemetry and inference pipeline.

Provides lightweight assertions that catch data-contract violations early
before corrupt or mis-shaped data reaches the LSTM model or drift monitors.

All validators are pure functions that raise ValidationError on failure
and return None on success.
"""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np

from .record import N_FEATURES

SEQUENCE_LENGTH: int = 40
N_FEATURES_WINDOW: int = N_FEATURES   # 30


class ValidationError(ValueError):
    """Raised when a data-contract check fails."""

    def __init__(self, context: str, detail: str) -> None:
        super().__init__(f"[{context}] {detail}")
        self.context = context
        self.detail  = detail


def validate_bin_vector(
    vec: Sequence[float],
    *,
    allow_negative: bool = True,
    context: str = "bin_vector",
) -> None:
    """Validate a single 50 ms bin feature vector (must have N_FEATURES elements)."""
    if len(vec) != N_FEATURES:
        raise ValidationError(
            context,
            f"expected {N_FEATURES} features, got {len(vec)}",
        )
    for i, v in enumerate(vec):
        if not np.isfinite(v):
            raise ValidationError(context, f"feature[{i}] is not finite: {v!r}")
        if not allow_negative and v < 0:
            raise ValidationError(context, f"feature[{i}] is negative: {v!r}")


def validate_lstm_window(
    window: np.ndarray,
    *,
    context: str = "lstm_window",
) -> None:
    """Validate a (T, F) or (1, T, F) LSTM input window."""
    if not isinstance(window, np.ndarray):
        raise ValidationError(context, f"expected np.ndarray, got {type(window).__name__}")

    shape = window.shape
    if shape not in ((SEQUENCE_LENGTH, N_FEATURES_WINDOW), (1, SEQUENCE_LENGTH, N_FEATURES_WINDOW)):
        raise ValidationError(
            context,
            f"expected shape ({SEQUENCE_LENGTH}, {N_FEATURES_WINDOW}) or "
            f"(1, {SEQUENCE_LENGTH}, {N_FEATURES_WINDOW}), got {shape}",
        )

    if not np.issubdtype(window.dtype, np.floating):
        raise ValidationError(context, f"expected float dtype, got {window.dtype}")

    if not np.all(np.isfinite(window)):
        n_bad = int(np.sum(~np.isfinite(window)))
        raise ValidationError(context, f"{n_bad} non-finite value(s) in window")


_REQUIRED_MAP_KEYS = (
    "schema_version",
    "status",
    "observation_interface",
    "protected_address",
    "namespace_process_ids",
)


def validate_runtime_map(mapping: dict[str, Any], *, context: str = "runtime_map") -> None:
    """Validate the Mininet runtime map dict loaded from JSON."""
    for key in _REQUIRED_MAP_KEYS:
        if key not in mapping:
            raise ValidationError(context, f"missing required field: {key!r}")

    if mapping["schema_version"] != "lstm-lab-runtime-map-v1":
        raise ValidationError(
            context, f"unexpected schema_version: {mapping[\'schema_version\']!r}")
    if mapping["status"] != "VERIFIED":
        raise ValidationError(
            context, f"status is not VERIFIED: {mapping[\'status\']!r}")
    if mapping["observation_interface"] != "internal-e-eth2":
        raise ValidationError(
            context,
            f"unexpected observation_interface: {mapping[\'observation_interface\']!r}",
        )
    pids = mapping["namespace_process_ids"]
    if not isinstance(pids, dict) or not pids:
        raise ValidationError(context, "namespace_process_ids must be a non-empty dict")


def validate_score(score: float, *, context: str = "score") -> None:
    """Check that score is a finite float in [0, 1]."""
    if not isinstance(score, (int, float)):
        raise ValidationError(context, f"expected float, got {type(score).__name__}")
    score = float(score)
    if not np.isfinite(score):
        raise ValidationError(context, f"score is not finite: {score!r}")
    if not (0.0 <= score <= 1.0):
        raise ValidationError(context, f"score out of [0, 1]: {score!r}")


def validate_feature_record(record: Any, *, context: str = "feature_record") -> None:
    """Validate a FeatureRecord instance."""
    from .record import FeatureRecord
    if not isinstance(record, FeatureRecord):
        raise ValidationError(
            context, f"expected FeatureRecord, got {type(record).__name__}")
    validate_bin_vector(record.features, context=context)
    if record.ts_bin_start_ns < 0:
        raise ValidationError(
            context, f"ts_bin_start_ns must be non-negative, got {record.ts_bin_start_ns}")
