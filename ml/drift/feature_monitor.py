"""Per-feature distribution drift monitor (ADWIN, unsupervised).

For each of the N_FEATURES LSTM window features this monitor maintains
one ADWIN detector.  On each call to ``update(feature_vector)`` it feeds
the last time-step's value for every feature to its respective detector
and collects any DriftEvent instances.

Why last time-step only
-----------------------
The LSTM input is a (SEQUENCE_LENGTH × N_FEATURES) tensor.  Feeding the
entire sequence to ADWIN would conflate temporal structure with
distribution shift.  The last time step (most recent data in the window)
is the canonical summary used by the CIC feature bridge and is the
appropriate per-feature scalar for ADWIN.

Usage
-----
    monitor = FeatureMonitor()

    for window in stream:               # window: np.ndarray (40, 30)
        events = monitor.update(window)
        for ev in events:
            logging.warning(ev)

    summary = monitor.summary()         # dict suitable for JSON
"""

from __future__ import annotations

from typing import Any

import numpy as np

from .config import FEATURE_NAMES, N_FEATURES
from .detectors import ADWINDetector
from .events import DriftEvent


class FeatureMonitor:
    """ADWIN-based drift monitor over all N_FEATURES LSTM window features.

    One ADWINDetector per feature; all detectors updated on each call to
    ``update()``.  Detectors are independent — drift in one feature does
    not affect others.

    Parameters
    ----------
    delta : float | None
        ADWIN confidence parameter forwarded to every detector.  ``None``
        uses the package default from ``config.ADWIN_DELTA``.
    feature_names : list[str] | None
        Override feature names.  Defaults to ``config.FEATURE_NAMES``.
    """

    def __init__(
        self,
        delta: float | None = None,
        feature_names: list[str] | None = None,
    ) -> None:
        from .config import ADWIN_DELTA

        self._delta = delta if delta is not None else ADWIN_DELTA
        self._names: list[str] = feature_names if feature_names is not None else list(FEATURE_NAMES)
        if len(self._names) != N_FEATURES:
            raise ValueError(
                f"feature_names length must be {N_FEATURES}; got {len(self._names)}"
            )

        self._detectors: list[ADWINDetector] = [
            ADWINDetector(name=n, delta=self._delta) for n in self._names
        ]
        self._n_windows: int = 0
        self._drift_counts: dict[str, int] = {n: 0 for n in self._names}

    # ------------------------------------------------------------------
    def update(self, window: np.ndarray) -> list[DriftEvent]:
        """Feed one LSTM input window and return any drift events.

        Parameters
        ----------
        window : np.ndarray, shape (T, N_FEATURES) or (N_FEATURES,)
            If 2-D, the last row (time step) is used.
            If 1-D, used directly as the feature vector.

        Returns
        -------
        list[DriftEvent]
            Zero or more drift events (one per feature that drifted).
        """
        window = np.asarray(window, dtype=float)
        if window.ndim == 2:
            vec = window[-1]           # last time step
        elif window.ndim == 1:
            vec = window
        else:
            raise ValueError(f"window must be 1-D or 2-D; got shape {window.shape}")

        if vec.shape[0] != N_FEATURES:
            raise ValueError(
                f"Feature vector length must be {N_FEATURES}; got {vec.shape[0]}"
            )

        events: list[DriftEvent] = []
        for i, detector in enumerate(self._detectors):
            ev = detector.update(float(vec[i]))
            if ev is not None:
                self._drift_counts[self._names[i]] += 1
                events.append(ev)

        self._n_windows += 1
        return events

    # ------------------------------------------------------------------
    def reset(self, feature_names: list[str] | None = None) -> None:
        """Reset all detectors.  Optionally change feature names."""
        if feature_names is not None:
            self._names = feature_names
        for d in self._detectors:
            d.reset()
        self._drift_counts = {n: 0 for n in self._names}
        self._n_windows = 0

    # ------------------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        """Return a serialisable summary of drift counts per feature."""
        return {
            "monitor": "FeatureMonitor",
            "detector_type": "ADWIN",
            "adwin_delta": self._delta,
            "n_windows_processed": self._n_windows,
            "drift_counts_by_feature": dict(self._drift_counts),
            "total_drift_events": sum(self._drift_counts.values()),
            "drifted_features": [
                n for n, c in self._drift_counts.items() if c > 0
            ],
        }

    @property
    def n_windows(self) -> int:
        return self._n_windows
