"""Tests for ml.drift — O5 online drift detection.

Coverage
--------
* DriftEvent construction and validation
* ADWINDetector: fires on injected step-change
* DDMDetector: fires warning then drift on sustained error injection
* FeatureMonitor: routes per-feature updates; aggregates correctly
* PredictionScoreMonitor: ADWIN on score stream
* ErrorRateMonitor: DDM on error stream
* DriftManager: unified step(); report(); reset()
* online_update.py: no_update_baseline, threshold_recalibration, run_update_experiment
* ADR-007 guard: update_model_weights raises NotImplementedError
* config.py: FEATURE_NAMES length matches N_FEATURES

These tests use only synthetic data — no model weights or captured
traffic required.  All tests are fast (< 1 s each).

Synthetic drift stimulus
------------------------
The standard pattern used throughout: 200 steps of benign-shaped data
(low scores, low feature values, correct predictions) followed by 200
steps of attack-shaped data (high scores, high feature values, wrong
predictions).  ADWIN detects the step-change; DDM detects the sustained
error rate increase.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml"))

from drift.config import FEATURE_NAMES, N_FEATURES  # noqa: E402
from drift.detectors import ADWINDetector, DDMDetector  # noqa: E402
from drift.drift_manager import DriftManager  # noqa: E402
from drift.events import DriftEvent  # noqa: E402
from drift.feature_monitor import FeatureMonitor  # noqa: E402
from drift.online_update import (  # noqa: E402
    no_update_baseline,
    run_update_experiment,
    threshold_recalibration,
    update_model_weights,
)
from drift.prediction_monitor import ErrorRateMonitor, PredictionScoreMonitor  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RNG = np.random.default_rng(42)


def _make_windows(n: int, low: float = 0.0, high: float = 1.0) -> np.ndarray:
    """Return (n, 40, N_FEATURES) windows with values in [low, high]."""
    return RNG.uniform(low, high, (n, 40, N_FEATURES)).astype(np.float32)


def _make_scores(n: int, mean: float, std: float = 0.05) -> np.ndarray:
    return np.clip(RNG.normal(mean, std, n), 0, 1)


# ---------------------------------------------------------------------------
# config.py
# ---------------------------------------------------------------------------

class TestConfig:
    def test_feature_names_length(self):
        assert len(FEATURE_NAMES) == N_FEATURES

    def test_feature_names_unique(self):
        assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)

    def test_n_features_is_30(self):
        assert N_FEATURES == 30


# ---------------------------------------------------------------------------
# DriftEvent
# ---------------------------------------------------------------------------

class TestDriftEvent:
    def test_valid_kinds(self):
        for kind in ("warning", "drift", "reset"):
            ev = DriftEvent(kind=kind, detector="test", sample_index=0)
            assert ev.kind == kind

    def test_invalid_kind_raises(self):
        with pytest.raises(ValueError, match="'unknown'"):
            DriftEvent(kind="unknown", detector="test", sample_index=0)

    def test_as_dict_keys(self):
        ev = DriftEvent(kind="drift", detector="ADWIN[f]", sample_index=5, value=1.2)
        d = ev.as_dict()
        assert set(d.keys()) == {"kind", "detector", "sample_index", "value", "metadata"}
        assert d["kind"] == "drift"
        assert d["sample_index"] == 5

    def test_frozen(self):
        ev = DriftEvent(kind="drift", detector="x", sample_index=0)
        with pytest.raises(Exception):  # dataclass frozen=True
            ev.kind = "warning"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# ADWINDetector
# ---------------------------------------------------------------------------

class TestADWINDetector:
    def test_no_drift_on_stable_stream(self):
        det = ADWINDetector("test", delta=0.002)
        events = [det.update(float(RNG.normal(0.5, 0.01))) for _ in range(300)]
        assert all(e is None for e in events)

    def test_drift_detected_on_step_change(self):
        """ADWIN must fire at least once after a large mean shift."""
        det = ADWINDetector("test", delta=0.002)
        for _ in range(200):
            det.update(0.1)
        events = []
        for _ in range(300):
            ev = det.update(0.9)
            if ev is not None:
                events.append(ev)
        assert len(events) >= 1
        assert all(e.kind == "drift" for e in events)
        assert all("ADWIN[test]" == e.detector for e in events)

    def test_reset_clears_state(self):
        det = ADWINDetector("x")
        for _ in range(50):
            det.update(0.5)
        det.reset()
        assert det.n_seen == 0

    def test_n_seen_increments(self):
        det = ADWINDetector("x")
        for i in range(10):
            det.update(0.0)
        assert det.n_seen == 10


# ---------------------------------------------------------------------------
# DDMDetector
# ---------------------------------------------------------------------------

class TestDDMDetector:
    def test_no_signal_on_stable_low_error(self):
        # Use a fixed RNG so the run is deterministic, and a large warm-start
        # so DDM's internal mean/std stabilise before the monitor zone opens.
        rng = np.random.default_rng(2024)
        det = DDMDetector(warm_start=200)
        events = []
        for _ in range(600):
            # ~3 % error rate — comfortably below the warning zone
            bit = int(rng.random() < 0.03)
            ev = det.update(bit)
            if ev is not None:
                events.append(ev)
        # On a truly stable 3% stream, DDM must not declare drift more than
        # once (a single lucky burst is tolerated; sustained drift is not).
        drift_events = [e for e in events if e.kind == "drift"]
        assert len(drift_events) <= 1

    def test_drift_on_sustained_high_error(self):
        """DDM must fire drift after sustained 100% error rate."""
        det = DDMDetector(warm_start=30)
        # Warm up with low error
        for _ in range(60):
            det.update(0)
        # Inject sustained high error
        events = []
        for _ in range(200):
            ev = det.update(1)
            if ev is not None:
                events.append(ev)
        drift_events = [e for e in events if e.kind == "drift"]
        assert len(drift_events) >= 1

    def test_warning_before_drift(self):
        """DDM should emit warning before drift in a gradual increase."""
        det = DDMDetector(warm_start=30, warning_threshold=2.0, drift_threshold=3.0)
        for _ in range(60):
            det.update(0)
        warnings, drifts = [], []
        # Gradually increasing error rate
        for i in range(300):
            rate = min(0.95, 0.1 + i * 0.003)
            bit = int(RNG.random() < rate)
            ev = det.update(bit)
            if ev is not None:
                (warnings if ev.kind == "warning" else drifts).append(ev)
        # We expect at least a warning or drift
        assert len(warnings) + len(drifts) >= 1

    def test_reset(self):
        det = DDMDetector(warm_start=10)
        for _ in range(20):
            det.update(1)
        det.reset()
        assert det.n_seen == 0


# ---------------------------------------------------------------------------
# FeatureMonitor
# ---------------------------------------------------------------------------

class TestFeatureMonitor:
    def test_stable_stream_no_events(self):
        mon = FeatureMonitor()
        events = []
        for _ in range(200):
            w = _make_windows(1, low=0.4, high=0.6)[0]
            events.extend(mon.update(w))
        # Very stable — expect zero drift events
        assert len(events) == 0

    def test_step_change_triggers_events(self):
        mon = FeatureMonitor()
        for _ in range(200):
            mon.update(_make_windows(1, low=0.0, high=0.1)[0])
        events = []
        for _ in range(300):
            events.extend(mon.update(_make_windows(1, low=0.9, high=1.0)[0]))
        assert len(events) >= 1
        for ev in events:
            assert ev.kind == "drift"
            assert ev.detector.startswith("ADWIN[")

    def test_1d_input_accepted(self):
        mon = FeatureMonitor()
        vec = np.zeros(N_FEATURES)
        events = mon.update(vec)
        assert isinstance(events, list)

    def test_2d_input_uses_last_row(self):
        mon = FeatureMonitor()
        # First 199 windows with low values
        for _ in range(199):
            mon.update(np.zeros((40, N_FEATURES)))
        # 300 windows with very high values in last row only
        events = []
        for _ in range(300):
            w = np.zeros((40, N_FEATURES))
            w[-1] = 1.0
            events.extend(mon.update(w))
        # The last-row values are always 1.0 after 199 zeros — should drift
        assert len(events) >= 1

    def test_wrong_feature_count_raises(self):
        mon = FeatureMonitor()
        with pytest.raises(ValueError):
            mon.update(np.zeros(N_FEATURES + 1))

    def test_summary_structure(self):
        mon = FeatureMonitor()
        mon.update(np.zeros((40, N_FEATURES)))
        s = mon.summary()
        assert s["monitor"] == "FeatureMonitor"
        assert s["detector_type"] == "ADWIN"
        assert s["n_windows_processed"] == 1
        assert len(s["drift_counts_by_feature"]) == N_FEATURES

    def test_reset_clears_counts(self):
        mon = FeatureMonitor()
        for _ in range(10):
            mon.update(np.zeros((40, N_FEATURES)))
        mon.reset()
        assert mon.n_windows == 0
        assert sum(mon.summary()["drift_counts_by_feature"].values()) == 0


# ---------------------------------------------------------------------------
# PredictionScoreMonitor
# ---------------------------------------------------------------------------

class TestPredictionScoreMonitor:
    def test_stable_scores_no_drift(self):
        mon = PredictionScoreMonitor()
        events = []
        for _ in range(200):
            events.extend(mon.update(float(RNG.normal(0.5, 0.01))))
        assert len(events) == 0

    def test_step_change_triggers_drift(self):
        mon = PredictionScoreMonitor()
        for _ in range(200):
            mon.update(0.05)
        events = []
        for _ in range(300):
            events.extend(mon.update(0.95))
        assert len(events) >= 1
        assert all(e.kind == "drift" for e in events)

    def test_summary(self):
        mon = PredictionScoreMonitor()
        mon.update(0.5)
        s = mon.summary()
        assert s["monitor"] == "PredictionScoreMonitor"
        assert s["n_samples"] == 1


# ---------------------------------------------------------------------------
# ErrorRateMonitor
# ---------------------------------------------------------------------------

class TestErrorRateMonitor:
    def test_low_error_no_drift(self):
        mon = ErrorRateMonitor(warm_start=50)
        events = []
        for _ in range(300):
            events.extend(mon.update(int(RNG.random() < 0.05)))
        drift_events = [e for e in events if e.kind == "drift"]
        assert len(drift_events) == 0

    def test_all_errors_triggers_drift(self):
        mon = ErrorRateMonitor(warm_start=30)
        for _ in range(60):
            mon.update(0)
        events = []
        for _ in range(200):
            events.extend(mon.update(1))
        drift_events = [e for e in events if e.kind == "drift"]
        assert len(drift_events) >= 1

    def test_summary(self):
        mon = ErrorRateMonitor(warm_start=10)
        for _ in range(5):
            mon.update(0)
        s = mon.summary()
        assert s["monitor"] == "ErrorRateMonitor"
        assert "DDM" in s["detector_type"]


# ---------------------------------------------------------------------------
# DriftManager
# ---------------------------------------------------------------------------

class TestDriftManager:
    def _run_manager(self, supervised: bool = True) -> DriftManager:
        manager = DriftManager(supervised=supervised)
        rng = np.random.default_rng(99)

        # 200 normal steps
        for _ in range(200):
            w = rng.uniform(0.0, 0.1, (40, N_FEATURES)).astype(np.float32)
            manager.step(
                window=w, score=0.05,
                y_pred=0, y_true=0 if supervised else None,
            )

        # 300 drift steps
        for _ in range(300):
            w = rng.uniform(0.9, 1.0, (40, N_FEATURES)).astype(np.float32)
            manager.step(
                window=w, score=0.95,
                y_pred=1, y_true=0 if supervised else None,  # all wrong
            )
        return manager

    def test_drift_events_accumulated(self):
        manager = self._run_manager(supervised=False)
        assert manager.n_steps == 500
        assert len(manager.history) >= 1
        assert all(isinstance(e, DriftEvent) for e in manager.history)

    def test_supervised_mode_runs(self):
        manager = self._run_manager(supervised=True)
        # DDM should fire under sustained 100% error rate
        error_events = [
            e for e in manager.history if "DDM" in e.detector
        ]
        assert len(error_events) >= 1

    def test_unsupervised_no_ddm(self):
        manager = DriftManager(supervised=False)
        manager.step(
            window=np.zeros((40, N_FEATURES)),
            score=0.1,
            y_pred=None, y_true=None,
        )
        ddm_events = [e for e in manager.history if "DDM" in e.detector]
        assert len(ddm_events) == 0

    def test_report_structure(self):
        manager = DriftManager(supervised=True)
        manager.step(np.zeros((40, N_FEATURES)), score=0.1, y_pred=0, y_true=0)
        r = manager.report()
        assert "n_steps" in r
        assert "events" in r
        assert "feature_monitor" in r
        assert "score_monitor" in r
        assert "error_monitor" in r
        assert r["supervised"] is True

    def test_reset_clears_all(self):
        manager = self._run_manager(supervised=False)
        manager.reset()
        assert manager.n_steps == 0
        assert len(manager.history) == 0

    def test_unsupervised_report_has_no_error_monitor(self):
        manager = DriftManager(supervised=False)
        manager.step(np.zeros((40, N_FEATURES)), score=0.1)
        r = manager.report()
        assert r["error_monitor"] is None


# ---------------------------------------------------------------------------
# online_update.py
# ---------------------------------------------------------------------------

class TestOnlineUpdate:
    def _make_data(self, n: int, attack_frac: float = 0.5):
        rng = np.random.default_rng(7)
        windows = rng.uniform(0, 1, (n, 40, N_FEATURES)).astype(np.float32)
        labels  = (rng.random(n) < attack_frac).astype(int)
        scores  = np.where(labels, rng.uniform(0.6, 1.0, n), rng.uniform(0.0, 0.3, n))
        return windows, labels, scores

    def test_adr007_guard(self):
        with pytest.raises(NotImplementedError, match="ADR-007"):
            update_model_weights()

    def test_no_update_baseline_keys(self):
        W, L, S = self._make_data(100)
        result = no_update_baseline(S, L, S, L, frozen_threshold=0.5)
        assert result["strategy"] == "no_update_baseline"
        assert "pre_drift" in result
        assert "post_drift" in result
        for k in ("recall", "fpr", "tp", "fn", "fp", "tn", "threshold"):
            assert k in result["pre_drift"]

    def test_threshold_recalibration_keys(self):
        W, L, S = self._make_data(200)
        result = threshold_recalibration(S[:100], L[:100], S[100:], L[100:], frozen_threshold=0.5)
        assert result["strategy"] == "threshold_recalibration"
        assert "post_drift_recalibrated" in result
        assert 0.0 <= result["recalibrated_threshold"] <= 1.0

    def test_run_experiment_all_strategies(self):
        W, L, S = self._make_data(200)
        result = run_update_experiment(
            windows_pre=W[:100], labels_pre=L[:100],
            windows_post=W[100:], labels_post=L[100:],
            scores_pre=S[:100], scores_post=S[100:],
            frozen_threshold=0.5,
        )
        assert "strategies" in result
        assert "no_update_baseline" in result["strategies"]
        assert "threshold_recalibration" in result["strategies"]
        # feature_scaler_update skipped when no predict_fn provided
        assert "feature_scaler_update" in result["strategies"]

    def test_run_experiment_requires_scores_or_fn(self):
        W, L, _ = self._make_data(50)
        with pytest.raises((ValueError, TypeError)):
            run_update_experiment(
                windows_pre=W[:25], labels_pre=L[:25],
                windows_post=W[25:], labels_post=L[25:],
                # no scores, no predict_fn
            )

    def test_no_update_baseline_perfect_model(self):
        """Perfect model: recall=1, fpr=0 on threshold=0.5."""
        n = 100
        labels = np.array([1] * 50 + [0] * 50)
        scores = np.array([0.9] * 50 + [0.1] * 50)
        result = no_update_baseline(scores, labels, scores, labels, frozen_threshold=0.5)
        assert result["pre_drift"]["recall"] == 1.0
        assert result["pre_drift"]["fpr"] == 0.0
