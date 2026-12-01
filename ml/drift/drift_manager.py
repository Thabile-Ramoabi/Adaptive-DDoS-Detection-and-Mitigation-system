"""DriftManager — unified online drift detection facade.

Combines the FeatureMonitor, PredictionScoreMonitor, and ErrorRateMonitor
into a single stateful object that callers update on each inference step.

Responsibilities
----------------
* Accept one LSTM window + model outputs per step.
* Route each signal to the appropriate sub-monitor.
* Accumulate DriftEvent history with timestamps (sample_index).
* Provide a JSON-serialisable report at the end of a run.
* Provide ``reset()`` to clear all monitors without reinitialising.

Design decisions
----------------
* DriftManager does NOT make any update-or-retrain decision.  That is
  the caller's responsibility.  It only surfaces events and summaries.
* The ErrorRateMonitor is optional — many production deployments cannot
  supply ground-truth labels in real time.  Pass ``supervised=False`` to
  the constructor to disable it.

Usage (inference loop)
----------------------
    manager = DriftManager()

    for window, score, threshold, y_true in stream:
        y_pred = int(score >= threshold)
        events = manager.step(
            window=window,          # np.ndarray (40, 30)
            score=score,            # float in [0, 1]
            y_pred=y_pred,          # int 0 or 1
            y_true=y_true,          # int 0 or 1, or None if unavailable
        )
        if any(e.kind == "drift" for e in events):
            trigger_alert(events)

    report = manager.report()
    with open("drift_report.json", "w") as f:
        json.dump(report, f, indent=2)
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np

from .events import DriftEvent
from .feature_monitor import FeatureMonitor
from .prediction_monitor import ErrorRateMonitor, PredictionScoreMonitor


class DriftManager:
    """Unified drift detection facade.

    Parameters
    ----------
    supervised : bool
        If True (default), enable DDM ErrorRateMonitor (requires labels).
        If False, only ADWIN monitors run (fully unsupervised).
    adwin_delta : float | None
        Forwarded to FeatureMonitor and PredictionScoreMonitor.
    ddm_warm_start : int | None
        Forwarded to ErrorRateMonitor.
    ddm_warning_threshold : float | None
        Forwarded to ErrorRateMonitor.
    ddm_drift_threshold : float | None
        Forwarded to ErrorRateMonitor.
    """

    def __init__(
        self,
        supervised: bool = True,
        adwin_delta: float | None = None,
        ddm_warm_start: int | None = None,
        ddm_warning_threshold: float | None = None,
        ddm_drift_threshold: float | None = None,
    ) -> None:
        self.supervised = supervised
        self._feature_monitor = FeatureMonitor(delta=adwin_delta)
        self._score_monitor = PredictionScoreMonitor(delta=adwin_delta)
        self._error_monitor: ErrorRateMonitor | None = (
            ErrorRateMonitor(
                warm_start=ddm_warm_start,
                warning_threshold=ddm_warning_threshold,
                drift_threshold=ddm_drift_threshold,
            )
            if supervised
            else None
        )
        self._history: list[DriftEvent] = []
        self._n_steps: int = 0
        self._start_time: float = time.time()

    # ------------------------------------------------------------------
    def step(
        self,
        window: np.ndarray,
        score: float,
        y_pred: int | None = None,
        y_true: int | None = None,
    ) -> list[DriftEvent]:
        """Process one inference step.

        Parameters
        ----------
        window : np.ndarray, shape (T, N_FEATURES) or (N_FEATURES,)
            LSTM input window for this step.
        score : float
            Raw model attack probability in [0, 1].
        y_pred : int | None
            Binary prediction (0 = benign, 1 = attack).  Required for
            ErrorRateMonitor; ignored if ``supervised=False``.
        y_true : int | None
            Ground-truth label.  Required for ErrorRateMonitor.
            If None, the supervised monitor is skipped for this step.

        Returns
        -------
        list[DriftEvent]
            All events raised this step (may be empty).
        """
        events: list[DriftEvent] = []

        # Feature distribution (ADWIN, unsupervised)
        events.extend(self._feature_monitor.update(window))

        # Prediction score distribution (ADWIN, unsupervised)
        events.extend(self._score_monitor.update(score))

        # Error rate (DDM, supervised — only when both labels available)
        if self._error_monitor is not None and y_pred is not None and y_true is not None:
            error_bit = int(y_pred != y_true)
            events.extend(self._error_monitor.update(error_bit))

        self._history.extend(events)
        self._n_steps += 1
        return events

    # ------------------------------------------------------------------
    def reset(self) -> None:
        """Reset all monitors but keep configuration."""
        self._feature_monitor.reset()
        self._score_monitor.reset()
        if self._error_monitor is not None:
            self._error_monitor.reset()
        self._history.clear()
        self._n_steps = 0
        self._start_time = time.time()

    # ------------------------------------------------------------------
    def report(self) -> dict[str, Any]:
        """Return a JSON-serialisable drift report."""
        return {
            "generated_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self._start_time)
            ),
            "n_steps": self._n_steps,
            "supervised": self.supervised,
            "total_events": len(self._history),
            "events": [e.as_dict() for e in self._history],
            "feature_monitor": self._feature_monitor.summary(),
            "score_monitor": self._score_monitor.summary(),
            "error_monitor": (
                self._error_monitor.summary()
                if self._error_monitor is not None
                else None
            ),
        }

    @property
    def history(self) -> list[DriftEvent]:
        """All DriftEvent instances accumulated so far."""
        return list(self._history)

    @property
    def n_steps(self) -> int:
        return self._n_steps
