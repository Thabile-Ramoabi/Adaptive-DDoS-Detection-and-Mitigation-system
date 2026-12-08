"""Versioned model loading for all three classifiers.

Loads RF, XGBoost, and LSTM models from their artifact directories with
SHA256 integrity checks.  Returns a unified ModelBundle that the inference
service uses to serve predictions.

Frozen constants (ADR-007 — never modify):
  RF_THRESHOLD  = 0.06613759832355048
  XGB_THRESHOLD = 0.005002391524612904
  LSTM_THRESHOLD = 0.7693862915039062
  LSTM_WEIGHTS_SHA256 = "ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066"
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import joblib
import numpy as np

# ---------------------------------------------------------------------------
# Frozen production constants (ADR-007)
# ---------------------------------------------------------------------------
RF_THRESHOLD:   float = 0.06613759832355048
XGB_THRESHOLD:  float = 0.005002391524612904
LSTM_THRESHOLD: float = 0.7693862915039062

LSTM_WEIGHTS_SHA256 = "ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066"

# ---------------------------------------------------------------------------
# Paths relative to repo root
# ---------------------------------------------------------------------------
_HERE = Path(__file__).resolve()
_REPO_ROOT = _HERE.parents[2]   # src/adaptive_ddos/inference -> repo root

RF_MODEL_PATH    = _REPO_ROOT / "artifacts/models/cic-ddos-binary/random-forest-all.joblib"
XGB_MODEL_PATH   = _REPO_ROOT / "artifacts/models/xgboost-comparison-replay-2026-10-09/xgboost-all.joblib"
LSTM_WEIGHTS_PATH = _REPO_ROOT / "artifacts/models/lstm-lab-v1/lstm_weights.npz"
LSTM_SCALER_PATH  = _REPO_ROOT / "artifacts/models/lstm-lab-v1/scaler.pkl"


# ---------------------------------------------------------------------------
# SHA256 helper
# ---------------------------------------------------------------------------
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# LSTM loader (dynamic import — avoids adding ml/ to global sys.path)
# ---------------------------------------------------------------------------
def _load_lstm_class():
    spec = importlib.util.spec_from_file_location(
        "lstm_model",
        _REPO_ROOT / "ml" / "models" / "lstm.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.LSTMModel


# ---------------------------------------------------------------------------
# Bundle returned to callers
# ---------------------------------------------------------------------------
@dataclass
class ModelBundle:
    """All three models + their frozen thresholds, ready for inference.

    Attributes
    ----------
    rf_pipeline :
        sklearn Pipeline containing the fitted RandomForest and its
        pre-processing.  Call ``rf_pipeline.predict_proba(X)[:, 1]``
        to get attack probabilities.  X shape: (N, n_cic_features).

    xgb_pipeline :
        Fitted XGBClassifier (joblib).  Call
        ``xgb_pipeline.predict_proba(X)[:, 1]``.  Same feature space as RF.

    lstm_model :
        LSTMModel instance with weights loaded.  Call
        ``lstm_model.predict_proba(X_scaled)`` where X_scaled is
        already StandardScaler-transformed.  Shape: (N, 40, 30).

    lstm_scaler :
        Fitted StandardScaler for LSTM features (30-dim).
        Apply before passing windows to lstm_model.

    rf_threshold  : float — frozen RF decision threshold.
    xgb_threshold : float — frozen XGBoost decision threshold.
    lstm_threshold : float — frozen LSTM decision threshold.
    """
    rf_pipeline:    object          # sklearn Pipeline
    xgb_pipeline:   object          # XGBClassifier
    lstm_model:     object          # LSTMModel
    lstm_scaler:    object          # StandardScaler
    rf_threshold:   float = RF_THRESHOLD
    xgb_threshold:  float = XGB_THRESHOLD
    lstm_threshold: float = LSTM_THRESHOLD

    # Convenience predict methods -------------------------------------------
    def rf_predict(self, X: np.ndarray) -> np.ndarray:
        """Return binary verdicts (1=ATTACK) using RF + frozen threshold."""
        scores = self.rf_pipeline.predict_proba(X)[:, 1]
        return (scores >= self.rf_threshold).astype(int)

    def xgb_predict(self, X: np.ndarray) -> np.ndarray:
        """Return binary verdicts using XGBoost + frozen threshold."""
        scores = self.xgb_pipeline.predict_proba(X)[:, 1]
        return (scores >= self.xgb_threshold).astype(int)

    def lstm_predict(self, X_raw: np.ndarray) -> np.ndarray:
        """Scale + run LSTM inference.  X_raw: (N, 40, 30) unscaled float32.

        Returns binary verdicts (1=ATTACK).
        """
        N = X_raw.shape[0]
        X_flat = X_raw.reshape(N * 40, 30)
        X_scaled = self.lstm_scaler.transform(X_flat).reshape(N, 40, 30).astype(np.float32)
        scores = self.lstm_model.predict_proba(X_scaled)
        return (scores >= self.lstm_threshold).astype(int)

    def lstm_scores(self, X_raw: np.ndarray) -> np.ndarray:
        """Return raw attack probabilities for drift monitoring.  Shape: (N,)."""
        N = X_raw.shape[0]
        X_flat = X_raw.reshape(N * 40, 30)
        X_scaled = self.lstm_scaler.transform(X_flat).reshape(N, 40, 30).astype(np.float32)
        return self.lstm_model.predict_proba(X_scaled)


# ---------------------------------------------------------------------------
# Public loader
# ---------------------------------------------------------------------------
def load_all(
    rf_path:     Path | None = None,
    xgb_path:    Path | None = None,
    lstm_weights: Path | None = None,
    lstm_scaler:  Path | None = None,
    verify_sha256: bool = True,
) -> ModelBundle:
    """Load RF, XGBoost, and LSTM models from disk.

    Parameters
    ----------
    rf_path, xgb_path, lstm_weights, lstm_scaler :
        Override default artifact paths.  None uses the project defaults.
    verify_sha256 :
        If True (default), verify the LSTM weights SHA256 before loading.
        Set False only in tests that use synthetic weight files.

    Returns
    -------
    ModelBundle
        All models loaded and ready for inference.

    Raises
    ------
    FileNotFoundError
        If any artifact file does not exist.
    ValueError
        If the LSTM weights SHA256 does not match the expected value.
    """
    rf_path      = Path(rf_path)      if rf_path      else RF_MODEL_PATH
    xgb_path     = Path(xgb_path)     if xgb_path     else XGB_MODEL_PATH
    lstm_weights  = Path(lstm_weights) if lstm_weights  else LSTM_WEIGHTS_PATH
    lstm_scaler   = Path(lstm_scaler)  if lstm_scaler   else LSTM_SCALER_PATH

    for p in (rf_path, xgb_path, lstm_weights, lstm_scaler):
        if not p.exists():
            raise FileNotFoundError(f"Model artifact not found: {p}")

    # LSTM weights integrity check
    if verify_sha256:
        actual = _sha256(lstm_weights)
        if actual != LSTM_WEIGHTS_SHA256:
            raise ValueError(
                f"LSTM weights SHA256 mismatch.\n"
                f"  expected: {LSTM_WEIGHTS_SHA256}\n"
                f"  actual:   {actual}\n"
                f"  path:     {lstm_weights}"
            )

    rf_pipeline  = joblib.load(rf_path)
    xgb_pipeline = joblib.load(xgb_path)
    scaler       = joblib.load(lstm_scaler)

    LSTMModel = _load_lstm_class()
    lstm_model = LSTMModel.load(lstm_weights)

    return ModelBundle(
        rf_pipeline=rf_pipeline,
        xgb_pipeline=xgb_pipeline,
        lstm_model=lstm_model,
        lstm_scaler=scaler,
    )
