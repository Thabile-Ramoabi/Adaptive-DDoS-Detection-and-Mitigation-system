"""Prediction distribution and error-rate drift monitors.

Two complementary monitors for the model output stream:

PredictionScoreMonitor (ADWIN, unsupervised)
--------------------------------------------
Tracks the raw prediction score (probability of attack) using ADWIN.
A drift signal means the model's output distribution has shifted — which
can happen when the input distribution shifts even if the model is not
re-deployed.  Requires NO ground-truth labels.

ErrorRateMonitor (DDM, supervised)
------------------------------------
Tracks the binary error stream (1 = misclassified, 0 = correct) using
DDM.  Requires delayed ground-truth labels — in a production router this
could be satisfied by out-of-band forensic confirmation of attack/benign
traffic.  When labels are unavailable, use PredictionScoreMonitor only.

Usage
-----
    score_mon = PredictionScoreMonitor()
    error_mon = ErrorRateMonitor()

    for score, y_true, y_pred in stream:
        # unsupervised — always available
        events = score_mon.update(score)

        # supervised — only when ground truth arrives
        if y_true is not None:
            error_bit = int(y_pred != y_true)
            events += error_mon.update(error_bit)

        for ev in events:
            handle(ev)
"""

from __future__ import annotations

from typing import Any

from .detectors import ADWINDetector, DDMDetector
from .events import DriftEvent


# ---------------------------------------------------------------------------
# Unsupervised: prediction score distribution
# ---------------------------------------------------------------------------

class PredictionScoreMonitor:
    """ADWIN monitor on the raw model output score.

    Feeds the model's attack probability (float in [0, 1]) to ADWIN.
    Drift indicates the score distribution has changed, which may mean:
      - the input traffic distribution shifted (concept drift),
      - the upstream feature pipeline is producing different values, or
      - an adversary is successfully shifting scores toward the benign region.

    Parameters
    ----------
    delta : float | None
        Forwarded to ADWINDetector.  None uses config default.
    """

    def __init__(self, delta: float | None = None) -> None:
        from .config import ADWIN_DELTA
        _delta = delta if delta is not None else ADWIN_DELTA
        self._detector = ADWINDetector(name="prediction_score", delta=_delta)
        self._n: int = 0
        self._drift_count: int = 0

    def update(self, score: float) -> list[DriftEvent]:
        """Feed one prediction score (float in [0, 1]).

        Returns a list of zero or one DriftEvent.
        """
        ev = self._detector.update(score)
        self._n += 1
        if ev is not None:
            self._drift_count += 1
            return [ev]
        return []

    def reset(self) -> None:
        self._detector.reset()
        self._n = 0
        self._drift_count = 0

    def summary(self) -> dict[str, Any]:
        return {
            "monitor": "PredictionScoreMonitor",
            "detector_type": "ADWIN",
            "n_samples": self._n,
            "drift_events": self._drift_count,
        }


# ---------------------------------------------------------------------------
# Supervised: binary error-rate drift
# ---------------------------------------------------------------------------

class ErrorRateMonitor:
    """DDM monitor on the binary error stream.

    Requires ground-truth labels.  Caller is responsible for supplying
    ``error_bit = int(y_pred != y_true)`` when labels are available.

    In a DDoS context, ground truth arrives with a delay (forensic
    analysis, operator confirmation).  This monitor is therefore best
    used in a replay / retrospective evaluation setting, or in lab
    evaluation (Mininet / O7) where labels are known.

    Parameters
    ----------
    warm_start : int | None
    warning_threshold : float | None
    drift_threshold : float | None
        All forwarded to DDMDetector.  None uses config defaults.
    """

    def __init__(
        self,
        warm_start: int | None = None,
        warning_threshold: float | None = None,
        drift_threshold: float | None = None,
    ) -> None:
        from .config import (
            DDM_DRIFT_THRESHOLD,
            DDM_WARM_START,
            DDM_WARNING_THRESHOLD,
        )
        self._detector = DDMDetector(
            name="error_rate",
            warm_start=warm_start if warm_start is not None else DDM_WARM_START,
            warning_threshold=warning_threshold if warning_threshold is not None else DDM_WARNING_THRESHOLD,
            drift_threshold=drift_threshold if drift_threshold is not None else DDM_DRIFT_THRESHOLD,
        )
        self._n: int = 0
        self._warning_count: int = 0
        self._drift_count: int = 0

    def update(self, error_bit: int) -> list[DriftEvent]:
        """Feed one binary error observation (0 = correct, 1 = wrong).

        Returns a list of zero or one DriftEvent.
        """
        ev = self._detector.update(error_bit)
        self._n += 1
        if ev is not None:
            if ev.kind == "warning":
                self._warning_count += 1
            else:
                self._drift_count += 1
            return [ev]
        return []

    def reset(self) -> None:
        self._detector.reset()
        self._n = 0
        self._warning_count = 0
        self._drift_count = 0

    def summary(self) -> dict[str, Any]:
        return {
            "monitor": "ErrorRateMonitor",
            "detector_type": "DDM",
            "n_samples": self._n,
            "warning_events": self._warning_count,
            "drift_events": self._drift_count,
            "note": (
                "DDM requires ground-truth labels.  Operates in retrospective "
                "or lab (Mininet/O7) mode only."
            ),
        }
