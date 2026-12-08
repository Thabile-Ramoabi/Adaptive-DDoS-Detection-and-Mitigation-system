#!/usr/bin/env python3
"""Isolated routing lab observation — full three-model ensemble.

Runs the same conservative-OR ensemble used in the paper:
  attack = RF_verdict OR XGBoost_verdict OR LSTM_verdict

RF and XGBoost receive CIC-DDoS2019-compatible features built from the last
time-step of each LSTM bin window via the semantic bridge in
ml/compare_classifiers.py.  LSTM receives the full 40-bin (40, 30) window.

Model files (all checked in under artifacts/):
  LSTM   : artifacts/models/lstm-lab-v1/lstm_weights.npz
  Scaler : artifacts/models/lstm-lab-v1/scaler.pkl
  RF     : artifacts/models/cic-ddos-binary/random-forest-all.joblib
  XGB    : artifacts/models/xgboost-comparison-replay-2026-10-09/xgboost-all.joblib

Frozen thresholds (ADR-007 — never change):
  RF_THRESHOLD   = 0.06613759832355048
  XGB_THRESHOLD  = 0.005002391524612904
  LSTM_THRESHOLD = 0.7693862915039062
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_REPO))

import joblib
import numpy as np

from network.mininet.ml_inference import (
    BinAccumulator, InferenceHarness, LSTM_FEATURES,
    load_model, load_scaler,
    DEFAULT_WEIGHTS_PATH, DEFAULT_SCALER_PATH,
    _pcap_records,
)
from ml.compare_classifiers import (
    build_cic_feature_matrix, load_cic_medians, LSTM_TO_CIC,
)

# ---------------------------------------------------------------------------
# ADR-007 frozen thresholds — DO NOT CHANGE
# ---------------------------------------------------------------------------
RF_THRESHOLD   = 0.06613759832355048
XGB_THRESHOLD  = 0.005002391524612904
LSTM_THRESHOLD = 0.7693862915039062  # already embedded in InferenceHarness

_DEFAULT_RF_PATH  = _REPO / "artifacts/models/cic-ddos-binary/random-forest-all.joblib"
_DEFAULT_XGB_PATH = _REPO / "artifacts/models/xgboost-comparison-replay-2026-10-09/xgboost-all.joblib"


# ---------------------------------------------------------------------------
# Lightweight CIC model wrapper
# ---------------------------------------------------------------------------
class _CICModel:
    """Wraps a joblib RF or XGBoost artifact dict and applies a frozen threshold."""

    def __init__(self, path: Path, threshold: float, label: str) -> None:
        self.label = label
        self.threshold = threshold
        artifact = joblib.load(path)
        self._pipeline  = artifact["pipeline"]
        self._features  = artifact["features"]   # ordered list[str]
        self._medians: dict[str, float] = {}
        # Extract imputer medians for feature bridge imputation
        try:
            imputer = self._pipeline.steps[0][1]
            if hasattr(imputer, "statistics_"):
                self._medians = {f: float(v)
                                 for f, v in zip(self._features, imputer.statistics_)}
        except Exception:
            pass

    def predict_score(self, X_lstm_window: np.ndarray) -> float:
        """Score one LSTM window (shape 1×40×30) → attack probability [0,1]."""
        X_cic = build_cic_feature_matrix(
            X_lstm_window, self._features, self._medians
        )
        prob = self._pipeline.predict_proba(X_cic)[0, 1]
        return float(prob)

    def verdict(self, X_lstm_window: np.ndarray) -> tuple[float, bool]:
        score = self.predict_score(X_lstm_window)
        return score, score >= self.threshold


# ---------------------------------------------------------------------------
# Ensemble result
# ---------------------------------------------------------------------------
def _ensemble_verdict(
    lstm_score: float | None,
    lstm_attack: bool | None,
    rf_score: float | None,
    rf_attack: bool | None,
    xgb_score: float | None,
    xgb_attack: bool | None,
) -> tuple[str, float | None]:
    """Conservative OR: any single ATTACK → ensemble ATTACK."""
    votes = [v for v in (lstm_attack, rf_attack, xgb_attack) if v is not None]
    label = "ATTACK" if any(votes) else "BENIGN"
    # Representative score: LSTM preferred, else max of available
    scores = [s for s in (lstm_score, rf_score, xgb_score) if s is not None]
    score = lstm_score if lstm_score is not None else (max(scores) if scores else None)
    return label, score


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser(
        description="Live routing-lab detection — LSTM + RF + XGBoost ensemble"
    )
    p.add_argument("--pid", type=int, required=True,
                   help="PID of the Mininet server namespace process")
    p.add_argument("--mode", choices=["rules", "ml"], default="rules",
                   help="'rules' = PPS threshold only; 'ml' = full three-model ensemble")
    p.add_argument("--threshold-pps", type=float, default=100,
                   help="PPS threshold for rules mode")
    p.add_argument("--weights",   type=Path, default=DEFAULT_WEIGHTS_PATH,
                   help="Path to lstm_weights.npz")
    p.add_argument("--scaler",    type=Path, default=DEFAULT_SCALER_PATH,
                   help="Path to scaler.pkl")
    p.add_argument("--rf",        type=Path, default=_DEFAULT_RF_PATH,
                   help="Path to random-forest-all.joblib")
    p.add_argument("--xgb",       type=Path, default=_DEFAULT_XGB_PATH,
                   help="Path to xgboost-all.joblib")
    p.add_argument("--log",       type=Path, default=Path("/tmp/ddos-live.jsonl"))
    p.add_argument("--no-rf",     action="store_true",
                   help="Skip RF inference (e.g. if xgboost not installed)")
    p.add_argument("--no-xgb",    action="store_true",
                   help="Skip XGBoost inference")
    a = p.parse_args()

    target = "10.20.1.10"
    iface  = "sd0"

    if a.pid <= 1 or a.threshold_pps <= 0:
        p.error("Invalid PID or threshold")

    # Verify interface
    address = subprocess.check_output(
        ["mnexec", "-a", str(a.pid), "ip", "-4", "addr", "show", "dev", iface],
        text=True,
    )
    if target + "/24" not in address:
        raise RuntimeError("Expected isolated lab server interface not found")

    # Load models
    lstm_harness: InferenceHarness | None = None
    rf_model:  _CICModel | None = None
    xgb_model: _CICModel | None = None

    if a.mode == "ml":
        print("Loading LSTM model ...", flush=True)
        lstm_harness = InferenceHarness(
            load_model(a.weights), load_scaler(a.scaler), enable_drift=False
        )

        if not a.no_rf:
            try:
                print("Loading RF model ...", flush=True)
                rf_model = _CICModel(a.rf, RF_THRESHOLD, "RF")
            except Exception as exc:
                print(f"[WARN] RF load failed ({exc}); RF disabled", flush=True)

        if not a.no_xgb:
            try:
                print("Loading XGBoost model ...", flush=True)
                xgb_model = _CICModel(a.xgb, XGB_THRESHOLD, "XGB")
            except Exception as exc:
                print(f"[WARN] XGBoost load failed ({exc}); XGB disabled", flush=True)

        active = ["LSTM"] + (["RF"] if rf_model else []) + (["XGB"] if xgb_model else [])
        print(f"Ensemble active: {', '.join(active)}", flush=True)

    # Buffer to build LSTM windows for RF/XGB scoring
    # InferenceHarness accumulates its own window; we keep a parallel raw
    # window buffer here so we can pass it to the CIC models.
    _raw_window: list[np.ndarray] = []   # list of (30,) vectors
    WINDOW_LEN = 40

    acc = BinAccumulator(protected_address=target)
    cmd = ["mnexec", "-a", str(a.pid), "tcpdump", "-i", iface,
           "-s", "96", "-B", "4096", "--immediate-mode", "-U",
           "-w", "-", "host", target]

    a.log.parent.mkdir(parents=True, exist_ok=True)
    print(f"Observing {target} on {iface}; mode={a.mode}", flush=True)

    with a.log.open("w", buffering=1) as log:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)
        try:
            for packet in _pcap_records(proc.stdout, target):
                # Let the LSTM harness ingest (builds its internal 40-bin window)
                lstm_preds = lstm_harness.ingest(packet) if lstm_harness else []

                # Also accumulate per-bin feature vectors
                for vec in acc.add(packet):
                    f = dict(zip(LSTM_FEATURES, vec))
                    pps = f["win_in_records"] * 20

                    base_event = {
                        "timestamp": time.time(),
                        "mode": a.mode,
                        "target": target,
                        "incoming_pps": pps,
                        "outgoing_pps": f["win_out_records"] * 20,
                        "incoming_ip_bps": f["win_in_original_length_sum_bytes"] * 160,
                        "features": f,
                    }

                    if not lstm_harness:
                        # Rules mode
                        label = "ATTACK" if pps >= a.threshold_pps else "BENIGN"
                        base_event.update(label=label, score=None,
                                          threshold_pps=a.threshold_pps)
                        log.write(json.dumps(base_event) + "\n")
                        if pps or base_event["outgoing_pps"]:
                            print(f"RULE {label} incoming={pps:.0f} pps", flush=True)
                    else:
                        # ML mode — accumulate raw window for CIC bridge
                        _raw_window.append(np.array(vec, dtype=np.float32))
                        if len(_raw_window) > WINDOW_LEN:
                            _raw_window.pop(0)
                        log.write(json.dumps(base_event) + "\n")

                # Process LSTM predictions and augment with RF/XGB
                for pred in lstm_preds:
                    lstm_score  = float(pred.score)
                    lstm_attack = pred.label == "ATTACK"

                    rf_score = rf_attack = None
                    xgb_score = xgb_attack = None

                    if len(_raw_window) == WINDOW_LEN:
                        win = np.array(_raw_window, dtype=np.float32)[np.newaxis]  # (1,40,30)
                        if rf_model:
                            try:
                                rf_score, rf_attack = rf_model.verdict(win)
                            except Exception as exc:
                                print(f"[WARN] RF inference error: {exc}", flush=True)
                        if xgb_model:
                            try:
                                xgb_score, xgb_attack = xgb_model.verdict(win)
                            except Exception as exc:
                                print(f"[WARN] XGB inference error: {exc}", flush=True)

                    ensemble_label, rep_score = _ensemble_verdict(
                        lstm_score, lstm_attack,
                        rf_score, rf_attack,
                        xgb_score, xgb_attack,
                    )

                    event = {
                        **pred.as_dict(),
                        "mode": "ml",
                        "target": target,
                        "event": "prediction",
                        # Ensemble result (what dashboard shows)
                        "label": ensemble_label,
                        "score": rep_score,
                        # Per-model breakdown
                        "lstm_score":  lstm_score,
                        "lstm_label":  pred.label,
                        "rf_score":    rf_score,
                        "rf_label":    ("ATTACK" if rf_attack else "BENIGN") if rf_attack is not None else None,
                        "xgb_score":   xgb_score,
                        "xgb_label":   ("ATTACK" if xgb_attack else "BENIGN") if xgb_attack is not None else None,
                    }
                    log.write(json.dumps(event) + "\n")

                    parts = [f"LSTM={lstm_score:.4f}({'A' if lstm_attack else 'B'})"]
                    if rf_score is not None:
                        parts.append(f"RF={rf_score:.4f}({'A' if rf_attack else 'B'})")
                    if xgb_score is not None:
                        parts.append(f"XGB={xgb_score:.4f}({'A' if xgb_attack else 'B'})")
                    print(f"ENSEMBLE {ensemble_label}  {' '.join(parts)}", flush=True)

            if proc.wait() != 0:
                raise RuntimeError("Capture exited unsuccessfully")
        except KeyboardInterrupt:
            pass
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
