"""Live inference service — unified detection pipeline.

Accepts a stream of per-group, per-50ms-bin feature dicts and produces
verdicts using the full three-model ensemble:

  1. Random Forest     (CIC-DDoS2019 features, 78-dim)
  2. XGBoost           (same feature space, lower threshold)
  3. LSTM              (30-dim window features, 40-bin sequence)

Verdict logic (conservative OR):
  attack = RF_verdict OR XGB_verdict OR LSTM_verdict

Drift monitoring runs in parallel on the LSTM stream using DriftManager.
Drift events are logged but do not change thresholds or model weights
(ADR-007).

Usage (programmatic)
--------------------
    from src.adaptive_ddos.inference.model_loader import load_all
    from src.adaptive_ddos.inference.service import DetectionService

    bundle = load_all()
    svc = DetectionService(bundle)

    # CIC feature vector (78-dim or subset, numpy float32 row)
    # For RF/XGBoost: X_cic shape (1, n_cic_features)
    # For LSTM: raw 40-bin window, shape (1, 40, 30)
    verdict, detail = svc.infer_cic(X_cic)
    verdict, detail = svc.infer_lstm_window(X_lstm_raw)

    # Or feed both together for full ensemble:
    verdict, detail = svc.infer(X_cic=X_cic, X_lstm_raw=X_lstm_raw)

    # Flush drift report at end of run:
    report = svc.drift_report()

Usage (Mininet / VyOS integration)
-----------------------------------
    1. Collect per-group packets into 50 ms bins.
    2. Build the 30-feature vector per bin (see ml/drift/config.py FEATURE_NAMES).
    3. Slide a 40-bin window (stride 1) → shape (1, 40, 30).
    4. For CIC features, extract the 78 CIC-DDoS2019 flow statistics
       for the same group/bin and pass as X_cic.
    5. Call svc.infer(X_cic, X_lstm_raw) every bin.
    6. On ATTACK verdict, raise XDP enforcement signal to Thabile's tier layer.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from .model_loader import ModelBundle


# ---------------------------------------------------------------------------
# Verdict detail record
# ---------------------------------------------------------------------------
@dataclass
class VerdictDetail:
    """Per-step inference result with per-model breakdown.

    Attributes
    ----------
    verdict : bool
        True = ATTACK (any model triggered).
    rf_score : float | None
        RF attack probability (None if CIC features not supplied).
    xgb_score : float | None
        XGBoost attack probability.
    lstm_score : float | None
        LSTM attack probability (None if LSTM window not supplied).
    rf_verdict : bool | None
    xgb_verdict : bool | None
    lstm_verdict : bool | None
    drift_events : list[dict]
        Any drift events raised this step (empty list if none).
    latency_ms : float
        Wall-clock inference time in milliseconds.
    step_index : int
        0-based stream position.
    """
    verdict:      bool
    rf_score:     float | None = None
    xgb_score:    float | None = None
    lstm_score:   float | None = None
    rf_verdict:   bool | None = None
    xgb_verdict:  bool | None = None
    lstm_verdict:  bool | None = None
    drift_events: list[dict] = field(default_factory=list)
    latency_ms:   float = 0.0
    step_index:   int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "step_index":   self.step_index,
            "verdict":      self.verdict,
            "rf_score":     self.rf_score,
            "xgb_score":    self.xgb_score,
            "lstm_score":   self.lstm_score,
            "rf_verdict":   self.rf_verdict,
            "xgb_verdict":  self.xgb_verdict,
            "lstm_verdict":  self.lstm_verdict,
            "drift_events": self.drift_events,
            "latency_ms":   self.latency_ms,
        }


# ---------------------------------------------------------------------------
# Detection service
# ---------------------------------------------------------------------------
class DetectionService:
    """Unified inference service wrapping RF, XGBoost, LSTM, and drift monitor.

    Parameters
    ----------
    bundle : ModelBundle
        Loaded model bundle from model_loader.load_all().
    supervised_drift : bool
        Pass ground-truth labels to the DDM error monitor.
        Set False (default) for live deployment where labels are unknown.
    """

    def __init__(self, bundle: ModelBundle, supervised_drift: bool = False) -> None:
        self._bundle = bundle
        self._step = 0

        # Lazy-import drift manager (river dependency)
        from ml.drift.drift_manager import DriftManager  # noqa: PLC0415
        self._drift = DriftManager(supervised=supervised_drift)

    # ------------------------------------------------------------------
    def infer(
        self,
        X_cic:     np.ndarray | None = None,
        X_lstm_raw: np.ndarray | None = None,
        y_true:    int | None = None,
    ) -> tuple[bool, VerdictDetail]:
        """Run full ensemble inference for one step.

        Parameters
        ----------
        X_cic : np.ndarray | None
            CIC-DDoS2019 flow feature vector, shape (1, n_cic_features).
            Required for RF and XGBoost verdicts.
        X_lstm_raw : np.ndarray | None
            Raw (unscaled) LSTM window, shape (1, 40, 30).
            Required for LSTM verdict and drift monitoring.
        y_true : int | None
            Ground-truth label (1=ATTACK, 0=BENIGN).  Used only by the
            DDM error monitor when supervised_drift=True.

        Returns
        -------
        (verdict, detail)
            verdict : True = ATTACK detected by any model.
            detail  : VerdictDetail with per-model breakdown.
        """
        t0 = time.perf_counter()
        rf_score = xgb_score = lstm_score = None
        rf_v = xgb_v = lstm_v = None
        drift_events: list[dict] = []

        # --- RF + XGBoost (CIC features) -----------------------------------
        if X_cic is not None:
            rf_score  = float(self._bundle.rf_pipeline.predict_proba(X_cic)[0, 1])
            xgb_score = float(self._bundle.xgb_pipeline.predict_proba(X_cic)[0, 1])
            rf_v   = rf_score  >= self._bundle.rf_threshold
            xgb_v  = xgb_score >= self._bundle.xgb_threshold

        # --- LSTM + drift ---------------------------------------------------
        if X_lstm_raw is not None:
            lstm_score = float(self._bundle.lstm_scores(X_lstm_raw)[0])
            lstm_v = lstm_score >= self._bundle.lstm_threshold

            # Feed drift manager
            window = X_lstm_raw[0]   # (40, 30)
            y_pred_int = int(lstm_v)
            evs = self._drift.step(
                window=window,
                score=lstm_score,
                y_pred=y_pred_int,
                y_true=y_true,
            )
            drift_events = [e.as_dict() for e in evs]

        # --- Ensemble verdict (conservative OR) ----------------------------
        active = [v for v in (rf_v, xgb_v, lstm_v) if v is not None]
        verdict = any(active) if active else False

        latency_ms = (time.perf_counter() - t0) * 1000
        detail = VerdictDetail(
            verdict=verdict,
            rf_score=rf_score,
            xgb_score=xgb_score,
            lstm_score=lstm_score,
            rf_verdict=rf_v,
            xgb_verdict=xgb_v,
            lstm_verdict=lstm_v,
            drift_events=drift_events,
            latency_ms=latency_ms,
            step_index=self._step,
        )
        self._step += 1
        return verdict, detail

    # ------------------------------------------------------------------
    def infer_cic(
        self, X_cic: np.ndarray
    ) -> tuple[bool, VerdictDetail]:
        """RF + XGBoost only (no LSTM window required)."""
        return self.infer(X_cic=X_cic)

    def infer_lstm_window(
        self, X_lstm_raw: np.ndarray, y_true: int | None = None
    ) -> tuple[bool, VerdictDetail]:
        """LSTM + drift only (no CIC features required)."""
        return self.infer(X_lstm_raw=X_lstm_raw, y_true=y_true)

    # ------------------------------------------------------------------
    def drift_report(self) -> dict[str, Any]:
        """Return serialisable drift report from DriftManager."""
        return self._drift.report()

    def reset_drift(self) -> None:
        """Reset drift monitors without reloading models."""
        self._drift.reset()

    @property
    def step(self) -> int:
        return self._step
