"""Typed event objects emitted by drift detectors.

All detectors in this package return or yield DriftEvent instances.
Consumers (the drift manager, alerting, logging) pattern-match on
``event.kind`` and ``event.detector``.

Event kinds
-----------
"warning"
    The detector has entered a warning zone.  Performance is degrading
    but has not yet crossed the drift threshold.  Logged but no action
    required unless it persists.

"drift"
    A statistically significant concept drift has been detected.  The
    caller should decide whether to trigger a model update, raise an
    alert, or annotate the stream.

"reset"
    The detector has been explicitly reset (e.g. after a confirmed drift
    is handled).  Informational.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DriftEvent:
    """Immutable record of a single drift signal.

    Parameters
    ----------
    kind : str
        One of "warning", "drift", "reset".
    detector : str
        Human-readable identifier, e.g. "ADWIN[win_in_records]" or
        "DDM[error_rate]".
    sample_index : int
        Stream position (0-based) at which the signal was raised.
    value : float | None
        The observed value that triggered the signal (feature value,
        error bit, or prediction score).  None when not applicable.
    metadata : dict[str, Any]
        Arbitrary extra context — ADWIN width, DDM mean/std, etc.
    """

    kind: str               # "warning" | "drift" | "reset"
    detector: str           # e.g. "ADWIN[win_in_records]"
    sample_index: int       # 0-based stream position
    value: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in {"warning", "drift", "reset"}:
            raise ValueError(
                f"DriftEvent.kind must be 'warning', 'drift', or 'reset'; "
                f"got {self.kind!r}"
            )

    def as_dict(self) -> dict[str, Any]:
        """Serialisable representation for JSON reports."""
        return {
            "kind": self.kind,
            "detector": self.detector,
            "sample_index": self.sample_index,
            "value": self.value,
            "metadata": self.metadata,
        }
