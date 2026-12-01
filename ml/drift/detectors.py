"""Thin stateful wrappers around River drift detectors.

Each class wraps one River detector instance, feeds it one value at a
time via ``update()``, and returns a ``DriftEvent`` when the detector
signals, or ``None`` otherwise.

Design constraints
------------------
* Pure-Python; no numpy required at this layer (numpy is used by callers
  that build feature arrays, but detectors process scalars).
* Stateful: each instance holds its own River detector.  Consumers must
  create one detector per stream channel (one per feature for ADWIN, one
  for the error stream for DDM).
* Reset semantics: ``reset()`` replaces the internal River detector with
  a fresh instance using the same parameters so the monitor can continue
  without reinitialising the caller.

River API note (v0.21+)
-----------------------
  detector.update(value)        — feed one observation
  detector.drift_detected       — bool, True if drift signal
  detector.warning_detected     — bool, True if in warning zone (DDM only)
"""

from __future__ import annotations

from river import drift as river_drift
from river.drift import binary as river_binary

from .config import (
    ADWIN_DELTA,
    DDM_DRIFT_THRESHOLD,
    DDM_WARM_START,
    DDM_WARNING_THRESHOLD,
)
from .events import DriftEvent


# ---------------------------------------------------------------------------
# ADWIN wrapper
# ---------------------------------------------------------------------------

class ADWINDetector:
    """Adaptive Windowing (ADWIN) detector for a single continuous stream.

    ADWIN maintains a variable-length sliding window and detects drift
    when the mean of the left sub-window diverges significantly from the
    mean of the right sub-window.

    Suitable for: per-feature value streams, prediction score streams.
    Does NOT require ground-truth labels.

    Parameters
    ----------
    name : str
        Stream identifier used in ``DriftEvent.detector``.
    delta : float
        ADWIN confidence parameter.  Smaller = more sensitive.
    """

    def __init__(self, name: str, delta: float = ADWIN_DELTA) -> None:
        self.name = name
        self.delta = delta
        self._detector = river_drift.ADWIN(delta=delta)
        self._n: int = 0

    # ------------------------------------------------------------------
    def update(self, value: float) -> DriftEvent | None:
        """Feed one scalar observation.

        Returns a DriftEvent if drift is detected, else None.
        """
        self._detector.update(value)
        idx = self._n
        self._n += 1

        if self._detector.drift_detected:
            return DriftEvent(
                kind="drift",
                detector=f"ADWIN[{self.name}]",
                sample_index=idx,
                value=value,
                metadata={"delta": self.delta},
            )
        return None

    def reset(self) -> None:
        """Discard accumulated window and start fresh."""
        self._detector = river_drift.ADWIN(delta=self.delta)
        self._n = 0

    @property
    def n_seen(self) -> int:
        return self._n


# ---------------------------------------------------------------------------
# DDM wrapper
# ---------------------------------------------------------------------------

class DDMDetector:
    """Drift Detection Method (DDM) for binary error streams.

    DDM tracks the online error rate and raises a warning when it
    increases by more than ``warning_threshold`` standard deviations from
    the minimum seen so far, and a drift signal at ``drift_threshold``
    standard deviations.

    Suitable for: binary classification error streams (1 = wrong, 0 = correct).
    REQUIRES ground-truth labels — cannot operate in unsupervised mode.

    Parameters
    ----------
    name : str
        Stream identifier used in ``DriftEvent.detector``.
    warm_start : int
        Minimum samples before signalling.
    warning_threshold : float
        Std-dev multiplier for warning zone.
    drift_threshold : float
        Std-dev multiplier for drift zone.
    """

    def __init__(
        self,
        name: str = "error_rate",
        warm_start: int = DDM_WARM_START,
        warning_threshold: float = DDM_WARNING_THRESHOLD,
        drift_threshold: float = DDM_DRIFT_THRESHOLD,
    ) -> None:
        self.name = name
        self.warm_start = warm_start
        self.warning_threshold = warning_threshold
        self.drift_threshold = drift_threshold
        self._detector = river_binary.DDM(
            warm_start=warm_start,
            warning_threshold=warning_threshold,
            drift_threshold=drift_threshold,
        )
        self._n: int = 0
        self._last_warning: bool = False

    # ------------------------------------------------------------------
    def update(self, error_bit: int) -> DriftEvent | None:
        """Feed one binary error observation (0 = correct, 1 = wrong).

        Returns a DriftEvent for 'drift' or 'warning' (on new entry to
        warning zone), else None.
        """
        self._detector.update(error_bit)
        idx = self._n
        self._n += 1

        meta: dict = {
            "warm_start": self.warm_start,
            "warning_threshold": self.warning_threshold,
            "drift_threshold": self.drift_threshold,
        }

        if self._detector.drift_detected:
            self._last_warning = False
            return DriftEvent(
                kind="drift",
                detector=f"DDM[{self.name}]",
                sample_index=idx,
                value=float(error_bit),
                metadata=meta,
            )

        # Emit a warning event only on the leading edge (first entry into zone)
        in_warning = getattr(self._detector, "warning_detected", False)
        if in_warning and not self._last_warning:
            self._last_warning = True
            return DriftEvent(
                kind="warning",
                detector=f"DDM[{self.name}]",
                sample_index=idx,
                value=float(error_bit),
                metadata=meta,
            )
        if not in_warning:
            self._last_warning = False

        return None

    def reset(self) -> None:
        """Discard state and start fresh."""
        self._detector = river_binary.DDM(
            warm_start=self.warm_start,
            warning_threshold=self.warning_threshold,
            drift_threshold=self.drift_threshold,
        )
        self._n = 0
        self._last_warning = False

    @property
    def n_seen(self) -> int:
        return self._n
