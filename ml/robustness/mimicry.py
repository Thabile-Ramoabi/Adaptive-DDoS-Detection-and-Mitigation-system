"""Controlled mimicry experiment.

Simulates three DDoS evasion strategies against all three frozen classifiers
and measures detection robustness.  Each strategy manipulates the statistical
footprint of an ATTACK sequence to resemble BENIGN traffic:

Strategy 1 — Low-and-slow (rate throttling)
  Packet counts and byte volumes are scaled down by a throttle factor τ ∈ [0, 1].
  At τ=1.0 the sequence is unmodified; at τ=0.1 only 10 % of normal attack
  volume is present.  IAT statistics are scaled reciprocally (fewer packets
  → higher inter-arrival times).  This models a slow-rate DDoS (R-U-Dead-Yet,
  RUDY-style).

Strategy 2 — Payload padding
  Packet lengths (mean, std, max) are inflated by a padding factor π ≥ 1.
  Total byte volume stays proportional; packet counts are unchanged.
  This models an attacker who pads packets to masquerade as large file transfer.

Strategy 3 — Feature blending (mimicry)
  Attack feature vectors are linearly interpolated toward the nearest BENIGN
  centroid in the test set:  x̃ = (1-β)·x_attack + β·centroid_benign.
  β = 0.0 → pure attack; β = 1.0 → pure benign centroid.
  This is an oracle upper-bound: a real attacker does not have access to the
  model's training distribution, but it bounds the worst-case mimicry impact.

For each strategy, the experiment sweeps the control parameter and measures
recall degradation across both native LSTM sequences and CIC-mapped features.

Frozen model constraints:
  - SHA256-verified model loading
  - RF threshold: RF_THRESHOLD (production constant)
  - LSTM threshold: selected on validation split (FPR ≤ 1 %)
  - No retraining, no parameter changes

Outputs:
  report.json        — full per-strategy recall curves
  mimicry.svg        — 3-panel recall vs control parameter chart
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
ML_DIR = ROOT / "ml"
sys.path.insert(0, str(ML_DIR))

# Frozen constants
RF_SHA256 = "816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b"
RF_THRESHOLD = 0.06613759832355048
LSTM_WEIGHTS_SHA256 = "ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066"
LSTM_MAX_FPR = 0.01

# XGBoost threshold frozen from validation split (selection-frozen-before-test.json).
# Policy: maximize validation attack recall subject to FPR ≤ 1 %.
# Must NOT be re-selected on the test data — doing so is a threshold-selection leak.
XGB_THRESHOLD = 0.005002391524612904
SEQUENCE_LENGTH = 40
N_FEATURES = 30

# Experiment parameters
THROTTLE_LEVELS   = [1.0, 0.75, 0.5, 0.3, 0.2, 0.1, 0.05]  # τ ∈ (0, 1]
PADDING_LEVELS    = [1.0, 1.5, 2.0, 3.0, 5.0, 10.0]          # π ≥ 1
BLEND_LEVELS      = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.75, 1.0]  # β ∈ [0, 1]

LSTM_FEATURES = [
    "win_in_records",
    "win_in_captured_length_sum_bytes",
    "win_in_original_length_sum_bytes",
    "win_in_original_length_mean_bytes",
    "win_in_original_length_std_bytes",
    "win_in_original_length_min_bytes",
    "win_in_original_length_max_bytes",
    "win_in_iat_mean_us",
    "win_in_iat_std_us",
    "win_in_iat_min_us",
    "win_in_iat_max_us",
    "win_in_tcp_syn_records",
    "win_in_tcp_ack_records",
    "win_in_tcp_rst_records",
    "win_in_tcp_fin_records",
    "win_out_records",
    "win_out_captured_length_sum_bytes",
    "win_out_original_length_sum_bytes",
    "win_out_original_length_mean_bytes",
    "win_out_original_length_std_bytes",
    "win_out_original_length_min_bytes",
    "win_out_original_length_max_bytes",
    "win_out_iat_mean_us",
    "win_out_iat_std_us",
    "win_out_iat_min_us",
    "win_out_iat_max_us",
    "win_out_tcp_syn_records",
    "win_out_tcp_ack_records",
    "win_out_tcp_rst_records",
    "win_out_tcp_fin_records",
]

LSTM_TO_CIC = {
    "win_in_records":                     "Total Fwd Packets",
    "win_in_captured_length_sum_bytes":   "Total Length of Fwd Packets",
    "win_in_original_length_sum_bytes":   "Total Length of Fwd Packets",
    "win_in_original_length_mean_bytes":  "Fwd Packet Length Mean",
    "win_in_original_length_std_bytes":   "Fwd Packet Length Std",
    "win_in_original_length_min_bytes":   "Fwd Packet Length Min",
    "win_in_original_length_max_bytes":   "Fwd Packet Length Max",
    "win_in_iat_mean_us":                 "Fwd IAT Mean",
    "win_in_iat_std_us":                  "Fwd IAT Std",
    "win_in_iat_min_us":                  "Fwd IAT Min",
    "win_in_iat_max_us":                  "Fwd IAT Max",
    "win_in_tcp_syn_records":             "SYN Flag Count",
    "win_in_tcp_ack_records":             "ACK Flag Count",
    "win_in_tcp_rst_records":             "RST Flag Count",
    "win_in_tcp_fin_records":             "FIN Flag Count",
    "win_out_records":                    "Total Backward Packets",
    "win_out_captured_length_sum_bytes":  "Total Length of Bwd Packets",
    "win_out_original_length_sum_bytes":  "Total Length of Bwd Packets",
    "win_out_original_length_mean_bytes": "Bwd Packet Length Mean",
    "win_out_original_length_std_bytes":  "Bwd Packet Length Std",
    "win_out_original_length_min_bytes":  "Bwd Packet Length Min",
    "win_out_original_length_max_bytes":  "Bwd Packet Length Max",
    "win_out_iat_mean_us":               "Bwd IAT Mean",
    "win_out_iat_std_us":                "Bwd IAT Std",
    "win_out_iat_min_us":                "Bwd IAT Min",
    "win_out_iat_max_us":                "Bwd IAT Max",
}

# LSTM feature indices for each category (index into LSTM_FEATURES)
_FEAT = {name: i for i, name in enumerate(LSTM_FEATURES)}

# Record count features (throttle scales these down)
RECORD_FEATS = [
    "win_in_records", "win_out_records",
    "win_in_tcp_syn_records", "win_in_tcp_ack_records",
    "win_in_tcp_rst_records", "win_in_tcp_fin_records",
    "win_out_tcp_syn_records", "win_out_tcp_ack_records",
    "win_out_tcp_rst_records", "win_out_tcp_fin_records",
]
# Byte sum features (throttle scales these down; padding scales up)
BYTE_SUM_FEATS = [
    "win_in_captured_length_sum_bytes", "win_in_original_length_sum_bytes",
    "win_out_captured_length_sum_bytes", "win_out_original_length_sum_bytes",
]
# IAT features (throttle scales UP — fewer packets → larger inter-arrival)
IAT_FEATS = [
    "win_in_iat_mean_us", "win_in_iat_std_us", "win_in_iat_min_us", "win_in_iat_max_us",
    "win_out_iat_mean_us", "win_out_iat_std_us", "win_out_iat_min_us", "win_out_iat_max_us",
]
# Packet size features (padding scales these up)
SIZE_FEATS = [
    "win_in_original_length_mean_bytes", "win_in_original_length_std_bytes",
    "win_in_original_length_min_bytes", "win_in_original_length_max_bytes",
    "win_out_original_length_mean_bytes", "win_out_original_length_std_bytes",
    "win_out_original_length_min_bytes", "win_out_original_length_max_bytes",
]


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_lstm_module():
    spec = importlib.util.spec_from_file_location(
        "lstm_model", ML_DIR / "models" / "lstm.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def attack_recall(y: np.ndarray, preds: np.ndarray) -> float | None:
    pos = y == 1
    if not pos.any():
        return None
    return float(preds[pos].mean())


def select_threshold(y: np.ndarray, scores: np.ndarray, max_fpr: float = LSTM_MAX_FPR) -> float:
    order = np.argsort(-scores, kind="stable")
    sorted_s, labels = scores[order], y[order]
    ends = np.r_[np.flatnonzero(np.diff(sorted_s) != 0), len(scores) - 1]
    tp = np.r_[0, np.cumsum(labels == 1)[ends]]
    fp = np.r_[0, np.cumsum(labels == 0)[ends]]
    thresholds = np.r_[np.nextafter(sorted_s[0], np.inf), sorted_s[ends]]
    n_neg = (y == 0).sum()
    feasible = np.flatnonzero(fp / n_neg <= max_fpr)
    if len(feasible) == 0:
        feasible = np.array([int(np.argmin(fp / n_neg))])
    best = max(feasible, key=lambda i: (tp[i], -fp[i], thresholds[i]))
    return float(thresholds[best])


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_sequences(collection_dir: Path, split: str) -> tuple[np.ndarray, np.ndarray]:
    X_parts, y_parts = [], []
    for sess_dir in sorted(collection_dir.iterdir()):
        label_report = sess_dir / "label-export" / "report.json"
        if not label_report.exists():
            continue
        report = json.loads(label_report.read_text())
        if report.get("reserved_split") != split:
            continue
        label_idx: dict[tuple[str, int], str] = {}
        with (sess_dir / "label-export" / "labels.jsonl").open() as fh:
            for line in fh:
                r = json.loads(line)
                label_idx[(r["group_id"], r["bin_index"])] = r["label"]
        bin_idx: dict[tuple[str, int], list] = {}
        with (sess_dir / "feature-export" / "bins.jsonl").open() as fh:
            for line in fh:
                b = json.loads(line)
                feats = [0.0 if v is None else float(v) for v in b["features"]]
                bin_idx[(b["group_id"], b["bin_index"])] = feats
        with (sess_dir / "feature-export" / "sequences.jsonl").open() as fh:
            for line in fh:
                s = json.loads(line)
                gid = s["group_id"]
                start, end_excl = s["start_bin"], s["end_bin_exclusive"]
                target_bin = end_excl - 1
                lbl = label_idx.get((gid, target_bin), "UNKNOWN")
                if lbl not in ("ATTACK", "BENIGN"):
                    continue
                window = np.zeros((SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
                ok = True
                for step, bi in enumerate(range(start, end_excl)):
                    feats = bin_idx.get((gid, bi))
                    if feats is None:
                        ok = False
                        break
                    window[step] = feats[:N_FEATURES]
                if not ok:
                    continue
                X_parts.append(window)
                y_parts.append(1.0 if lbl == "ATTACK" else 0.0)
    if not X_parts:
        raise RuntimeError(f"No labelled sequences for split={split!r}")
    return np.stack(X_parts), np.array(y_parts, dtype=np.float32)


def build_cic_matrix(X_raw: np.ndarray, cic_features: list[str], medians: dict[str, float]) -> np.ndarray:
    last_step = X_raw[:, -1, :]
    lstm_feat_idx = {name: i for i, name in enumerate(LSTM_FEATURES)}
    cic_from_lstm: dict[str, str] = {}
    for lstm_feat, cic_feat in LSTM_TO_CIC.items():
        if cic_feat not in cic_from_lstm:
            cic_from_lstm[cic_feat] = lstm_feat
    out = np.zeros((len(X_raw), len(cic_features)), dtype=np.float32)
    for ci, cic_feat in enumerate(cic_features):
        if cic_feat in cic_from_lstm:
            lstm_feat = cic_from_lstm[cic_feat]
            fi = lstm_feat_idx.get(lstm_feat)
            if fi is not None:
                out[:, ci] = last_step[:, fi]
            else:
                out[:, ci] = float(medians.get(cic_feat, 0.0))
        else:
            out[:, ci] = float(medians.get(cic_feat, 0.0))
    return out


# ---------------------------------------------------------------------------
# Strategy 1: Low-and-slow throttling
# ---------------------------------------------------------------------------

def throttle_lstm(X: np.ndarray, tau: float) -> np.ndarray:
    """Apply rate-throttling to LSTM sequences.

    Scales record counts and byte sums by τ, scales IAT features by 1/τ
    (fewer packets → larger inter-arrival times).  Clip to ≥ 0.
    """
    X2 = X.copy()
    for feat in RECORD_FEATS + BYTE_SUM_FEATS:
        fi = _FEAT.get(feat)
        if fi is not None:
            X2[:, :, fi] *= tau
    for feat in IAT_FEATS:
        fi = _FEAT.get(feat)
        if fi is not None and tau > 0:
            X2[:, :, fi] *= (1.0 / tau)
    return np.clip(X2, 0.0, None)


def throttle_cic(X_cic: np.ndarray, cic_features: list[str], tau: float) -> np.ndarray:
    """Apply rate-throttling to CIC-mapped feature vectors."""
    X2 = X_cic.copy()
    count_feats = {
        "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets",
        "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "FIN Flag Count",
        "Flow Packets/s", "Flow Bytes/s",
    }
    iat_feats = {
        "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
        "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    }
    for ci, feat in enumerate(cic_features):
        if feat in count_feats:
            X2[:, ci] *= tau
        elif feat in iat_feats and tau > 0:
            X2[:, ci] *= (1.0 / tau)
    return np.clip(X2, 0.0, None)


def run_throttle_strategy(
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    X_cic_test: np.ndarray,
    cic_features: list[str],
    lstm_predict,
    rf_predict,
    xgb_predict,
    lstm_threshold: float,
) -> dict[str, Any]:
    results = {}
    for model_name, predict_fn, threshold in [
        ("LSTM", lstm_predict, lstm_threshold),
        ("RandomForest", rf_predict, RF_THRESHOLD),
        ("XGBoost", xgb_predict, None),  # threshold set below
    ]:
        curve = []
        for tau in THROTTLE_LEVELS:
            if model_name == "LSTM":
                X_manip = throttle_lstm(X_test_raw, tau)
            else:
                X_manip = throttle_cic(X_cic_test, cic_features, tau)

            scores = predict_fn(X_manip)
            if threshold is None:
                # DEF-001 fix: use frozen validation threshold, not test-set selection.
                # Previous code called select_threshold(y_test, ...) — a threshold-
                # selection leak that inflates reported metrics.
                th = XGB_THRESHOLD
            else:
                th = threshold

            preds = (scores >= th).astype(int)
            recall = attack_recall(y_test, preds)
            curve.append({"tau": float(tau), "recall": recall})
            print(f"  {model_name:14s} τ={tau:.2f} → recall {recall:.4f}", flush=True)
        results[model_name] = curve
    return results


# ---------------------------------------------------------------------------
# Strategy 2: Payload padding
# ---------------------------------------------------------------------------

def pad_lstm(X: np.ndarray, pi: float) -> np.ndarray:
    """Apply payload padding to LSTM sequences.

    Scales packet size statistics by π; byte sums scale proportionally;
    record counts and IAT are unchanged.
    """
    X2 = X.copy()
    for feat in SIZE_FEATS + BYTE_SUM_FEATS:
        fi = _FEAT.get(feat)
        if fi is not None:
            X2[:, :, fi] *= pi
    return np.clip(X2, 0.0, None)


def pad_cic(X_cic: np.ndarray, cic_features: list[str], pi: float) -> np.ndarray:
    """Apply payload padding to CIC-mapped feature vectors."""
    X2 = X_cic.copy()
    size_feats = {
        "Fwd Packet Length Max", "Fwd Packet Length Min",
        "Fwd Packet Length Mean", "Fwd Packet Length Std",
        "Bwd Packet Length Max", "Bwd Packet Length Min",
        "Bwd Packet Length Mean", "Bwd Packet Length Std",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets",
        "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    }
    for ci, feat in enumerate(cic_features):
        if feat in size_feats:
            X2[:, ci] *= pi
    return np.clip(X2, 0.0, None)


def run_padding_strategy(
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    X_cic_test: np.ndarray,
    cic_features: list[str],
    lstm_predict,
    rf_predict,
    xgb_predict,
    lstm_threshold: float,
) -> dict[str, Any]:
    results = {}
    for model_name, predict_fn, threshold in [
        ("LSTM", lstm_predict, lstm_threshold),
        ("RandomForest", rf_predict, RF_THRESHOLD),
        ("XGBoost", xgb_predict, None),
    ]:
        curve = []
        for pi in PADDING_LEVELS:
            if model_name == "LSTM":
                X_manip = pad_lstm(X_test_raw, pi)
            else:
                X_manip = pad_cic(X_cic_test, cic_features, pi)

            scores = predict_fn(X_manip)
            if threshold is None:
                # DEF-001 fix: use frozen validation threshold, not test-set selection.
                th = XGB_THRESHOLD
            else:
                th = threshold

            preds = (scores >= th).astype(int)
            recall = attack_recall(y_test, preds)
            curve.append({"pi": float(pi), "recall": recall})
            print(f"  {model_name:14s} π={pi:.1f} → recall {recall:.4f}", flush=True)
        results[model_name] = curve
    return results


# ---------------------------------------------------------------------------
# Strategy 3: Feature blending (mimicry toward benign centroid)
# ---------------------------------------------------------------------------

def run_blend_strategy(
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    X_cic_test: np.ndarray,
    lstm_predict,
    rf_predict,
    xgb_predict,
    lstm_threshold: float,
) -> dict[str, Any]:
    """Oracle mimicry: blend attack features toward the benign centroid.

    Benign centroid is the mean of BENIGN test sequences (last time step for CIC).
    β = 0 → unchanged attack; β = 1 → pure benign centroid.
    """
    attack_mask = y_test == 1
    benign_mask = y_test == 0

    # LSTM: benign centroid per time step, per feature
    benign_centroid_lstm = X_test_raw[benign_mask].mean(axis=0)  # (T, F)
    # CIC: benign centroid per feature
    benign_centroid_cic = X_cic_test[benign_mask].mean(axis=0)  # (80,)

    results = {}
    for model_name, predict_fn, threshold, is_lstm in [
        ("LSTM", lstm_predict, lstm_threshold, True),
        ("RandomForest", rf_predict, RF_THRESHOLD, False),
        ("XGBoost", xgb_predict, None, False),
    ]:
        curve = []
        for beta in BLEND_LEVELS:
            X_manip = X_test_raw.copy() if is_lstm else X_cic_test.copy()
            if is_lstm:
                # Only blend attack sequences
                X_manip[attack_mask] = (
                    (1.0 - beta) * X_test_raw[attack_mask]
                    + beta * benign_centroid_lstm[np.newaxis, ...]
                )
            else:
                X_manip[attack_mask] = (
                    (1.0 - beta) * X_cic_test[attack_mask]
                    + beta * benign_centroid_cic[np.newaxis, :]
                )

            scores = predict_fn(X_manip)
            if threshold is None:
                # DEF-001 fix: use frozen validation threshold, not test-set selection.
                th = XGB_THRESHOLD
            else:
                th = threshold

            preds = (scores >= th).astype(int)
            recall = attack_recall(y_test, preds)
            curve.append({"beta": float(beta), "recall": recall})
            print(f"  {model_name:14s} β={beta:.2f} → recall {recall:.4f}", flush=True)
        results[model_name] = curve
    return results


# ---------------------------------------------------------------------------
# SVG: 3-panel chart
# ---------------------------------------------------------------------------

def _mimicry_svg(
    throttle: dict,
    padding: dict,
    blending: dict,
) -> str:
    colors = {"LSTM": "#dc2626", "RandomForest": "#2563eb", "XGBoost": "#16a34a"}
    panels = [
        ("Low-and-Slow (τ)", "tau", THROTTLE_LEVELS, throttle, True),
        ("Payload Padding (π)", "pi", PADDING_LEVELS, padding, False),
        ("Feature Blending (β)", "beta", BLEND_LEVELS, blending, False),
    ]

    panel_w = 280
    panel_h = 200
    h_pad = 60
    v_pad = 80
    chart_w = len(panels) * (panel_w + h_pad) + 60
    chart_h = panel_h + v_pad + 80

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{chart_w}" height="{chart_h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{chart_w // 2}" y="22" text-anchor="middle" font-family="monospace" '
        f'font-size="13" font-weight="bold" fill="#111">Mimicry Robustness — Attack Recall</text>',
    ]

    # Legend
    lx = 50
    for mname, mcolor in colors.items():
        lines.append(
            f'<rect x="{lx}" y="34" width="18" height="4" fill="{mcolor}"/>'
            f'<text x="{lx + 24}" y="44" font-family="monospace" font-size="10" fill="#222">'
            f'{mname}</text>'
        )
        lx += 130

    top = 60
    for pi, (title, param_key, param_levels, data, invert_x) in enumerate(panels):
        px = 50 + pi * (panel_w + h_pad)
        py = top
        bx, by = px + 40, py + panel_h

        # Panel title
        lines.append(
            f'<text x="{px + panel_w // 2}" y="{py - 10}" text-anchor="middle" '
            f'font-family="monospace" font-size="11" font-weight="bold" fill="#333">'
            f'{title}</text>'
        )
        # Axes
        lines.append(
            f'<line x1="{bx}" y1="{py}" x2="{bx}" y2="{by}" stroke="#555" stroke-width="1.5"/>'
            f'<line x1="{bx}" y1="{by}" x2="{bx + panel_w - 40}" y2="{by}" stroke="#555" stroke-width="1.5"/>'
        )
        # Y grid
        for tick in [0.0, 0.5, 1.0]:
            y = by - int(tick * panel_h)
            lines.append(
                f'<line x1="{bx - 4}" y1="{y}" x2="{bx + panel_w - 40}" y2="{y}" '
                f'stroke="#e5e7eb" stroke-width="1"/>'
                f'<text x="{bx - 6}" y="{y + 4}" text-anchor="end" '
                f'font-family="monospace" font-size="8" fill="#999">{tick:.1f}</text>'
            )
        # X labels (first, middle, last)
        pmax = max(param_levels) or 1.0
        pmin = min(param_levels) if not invert_x else max(param_levels)
        prange = max(param_levels) - min(param_levels)
        for pv in [param_levels[0], param_levels[len(param_levels) // 2], param_levels[-1]]:
            frac = (pv - min(param_levels)) / prange if prange > 0 else 0.0
            if invert_x:
                frac = 1.0 - frac
            x = bx + int(frac * (panel_w - 40))
            lines.append(
                f'<text x="{x}" y="{by + 14}" text-anchor="middle" '
                f'font-family="monospace" font-size="8" fill="#888">{pv}</text>'
            )

        # Lines for each model
        for mname, mcolor in colors.items():
            curve = data.get(mname, [])
            pts = []
            for entry in curve:
                pv = entry[param_key]
                recall = entry.get("recall")
                if recall is None:
                    continue
                frac = (pv - min(param_levels)) / prange if prange > 0 else 0.0
                if invert_x:
                    frac = 1.0 - frac
                x = bx + int(frac * (panel_w - 40))
                y = by - int(recall * panel_h)
                pts.append((x, y))

            if len(pts) >= 2:
                path_d = "M " + " L ".join(f"{x},{y}" for x, y in pts)
                lines.append(
                    f'<path d="{path_d}" stroke="{mcolor}" stroke-width="2" fill="none"/>'
                )
            for x, y in pts:
                lines.append(f'<circle cx="{x}" cy="{y}" r="3" fill="{mcolor}"/>')

    # Y label (global)
    lines.append(
        f'<text x="12" y="{top + panel_h // 2}" text-anchor="middle" '
        f'transform="rotate(-90, 12, {top + panel_h // 2})" '
        f'font-family="monospace" font-size="10" fill="#444">Attack Recall</text>'
    )

    lines.append('</svg>')
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collection", type=Path,
                        default=ROOT / "artifacts/lstm-lab-collection-v1")
    parser.add_argument("--lstm-model-dir", type=Path,
                        default=ROOT / "artifacts/models/lstm-lab-v1")
    parser.add_argument("--rf-model-dir", type=Path,
                        default=ROOT / "artifacts/models/cic-ddos-binary")
    parser.add_argument("--xgb-model-dir", type=Path,
                        default=ROOT / "artifacts/models/xgboost-comparison-replay-2026-10-09")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    errors: dict[str, str] = {}

    # Load test data
    print("Loading test sequences...", flush=True)
    try:
        X_test_raw, y_test = load_sequences(args.collection, "test")
        print(f"  {len(y_test):,} sequences — ATTACK {int(y_test.sum())} "
              f"BENIGN {int((y_test == 0).sum())}", flush=True)
    except Exception as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        sys.exit(1)

    # Load models
    print("Loading LSTM...", flush=True)
    lstm_predict = None
    lstm_threshold = None
    try:
        actual_sha = sha256_file(args.lstm_model_dir / "lstm_weights.npz")
        if actual_sha != LSTM_WEIGHTS_SHA256:
            raise ValueError(f"LSTM SHA256 mismatch: {actual_sha}")
        lstm_mod = _load_lstm_module()
        model = lstm_mod.LSTMModel.load(
            args.lstm_model_dir / "lstm_weights.npz", N_FEATURES, 64
        )
        scaler = joblib.load(args.lstm_model_dir / "scaler.pkl")

        def lstm_predict(X_raw):
            N, T, F = X_raw.shape
            X_sc = scaler.transform(X_raw.reshape(-1, F)).astype(np.float32).reshape(N, T, F)
            return model.predict_proba(X_sc)

        # Validation threshold
        X_val_raw, y_val = load_sequences(args.collection, "validation")
        scores_val = lstm_predict(X_val_raw)
        lstm_threshold = select_threshold(y_val, scores_val, LSTM_MAX_FPR)
        print(f"  LSTM threshold: {lstm_threshold:.6f}", flush=True)
    except Exception as exc:
        print(f"LSTM load FAILED: {exc}", file=sys.stderr)
        errors["LSTM_load"] = str(exc)

    print("Loading RF...", flush=True)
    rf_predict = None
    cic_features = []
    cic_medians = {}
    X_cic_test = None
    try:
        actual_sha = sha256_file(args.rf_model_dir / "random-forest-all.joblib")
        if actual_sha != RF_SHA256:
            raise ValueError(f"RF SHA256 mismatch: {actual_sha}")
        rf_art = joblib.load(args.rf_model_dir / "random-forest-all.joblib")
        rf_pipeline = rf_art["pipeline"]
        cic_features = rf_art["features"]
        imputer = rf_pipeline.steps[0][1]
        if hasattr(imputer, "statistics_"):
            cic_medians = {f: float(v) for f, v in zip(cic_features, imputer.statistics_)}
        rf_predict = lambda X: rf_pipeline.predict_proba(X)[:, 1]  # noqa: E731
        X_cic_test = build_cic_matrix(X_test_raw, cic_features, cic_medians)
        print(f"  RF loaded. CIC matrix: {X_cic_test.shape}", flush=True)
    except Exception as exc:
        print(f"RF load FAILED: {exc}", file=sys.stderr)
        errors["RF_load"] = str(exc)

    print("Loading XGBoost...", flush=True)
    xgb_predict = None
    try:
        xgb_art = joblib.load(args.xgb_model_dir / "xgboost-all.joblib")
        xgb_pipeline = xgb_art["pipeline"]
        xgb_predict = lambda X: xgb_pipeline.predict_proba(X)[:, 1]  # noqa: E731
        print("  XGBoost loaded.", flush=True)
    except Exception as exc:
        print(f"XGBoost load FAILED: {exc}", file=sys.stderr)
        errors["XGBoost_load"] = str(exc)

    strategies: dict[str, Any] = {}

    # Strategy 1: Throttling
    if lstm_predict and rf_predict and xgb_predict and X_cic_test is not None:
        print("\nStrategy 1: Low-and-slow throttling...", flush=True)
        try:
            strategies["throttle"] = run_throttle_strategy(
                X_test_raw, y_test, X_cic_test, cic_features,
                lstm_predict, rf_predict, xgb_predict, lstm_threshold,
            )
        except Exception as exc:
            print(f"Throttle FAILED: {exc}", file=sys.stderr)
            errors["throttle"] = str(exc)

        print("\nStrategy 2: Payload padding...", flush=True)
        try:
            strategies["padding"] = run_padding_strategy(
                X_test_raw, y_test, X_cic_test, cic_features,
                lstm_predict, rf_predict, xgb_predict, lstm_threshold,
            )
        except Exception as exc:
            print(f"Padding FAILED: {exc}", file=sys.stderr)
            errors["padding"] = str(exc)

        print("\nStrategy 3: Feature blending (oracle mimicry)...", flush=True)
        try:
            strategies["blending"] = run_blend_strategy(
                X_test_raw, y_test, X_cic_test,
                lstm_predict, rf_predict, xgb_predict, lstm_threshold,
            )
        except Exception as exc:
            print(f"Blending FAILED: {exc}", file=sys.stderr)
            errors["blending"] = str(exc)

    report = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "strategies": {
            "throttle": {
                "description": (
                    "Low-and-slow rate throttling. Scales record counts and "
                    "byte volumes by τ; IAT statistics scaled by 1/τ. "
                    "Models a slow-rate DDoS (R-U-Dead-Yet style)."
                ),
                "control_param": "tau",
                "levels": THROTTLE_LEVELS,
                "results": strategies.get("throttle", {}),
            },
            "padding": {
                "description": (
                    "Payload padding. Scales packet size statistics by π. "
                    "Models an attacker who pads packets to masquerade as "
                    "large file transfer traffic."
                ),
                "control_param": "pi",
                "levels": PADDING_LEVELS,
                "results": strategies.get("padding", {}),
            },
            "blending": {
                "description": (
                    "Oracle feature blending. Attack features interpolated "
                    "toward benign test centroid: x̃ = (1-β)·x + β·centroid. "
                    "β=0 → unchanged attack. β=1 → pure benign centroid. "
                    "Oracle upper-bound: real attacker cannot access centroid."
                ),
                "control_param": "beta",
                "levels": BLEND_LEVELS,
                "results": strategies.get("blending", {}),
            },
        },
        "evaluation_surface": "lstm_lab_test_sequences",
        "feature_bridge_note": (
            "RF and XGBoost: approximate CIC-DDoS-2019 feature bridge applied. "
            "Manipulations are applied in the native feature space of each model family."
        ),
    }
    if errors:
        report["errors"] = errors

    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\n  saved → {report_path.relative_to(ROOT)}", flush=True)

    if "throttle" in strategies and "padding" in strategies and "blending" in strategies:
        svg = _mimicry_svg(
            strategies["throttle"],
            strategies["padding"],
            strategies["blending"],
        )
        svg_path = out / "mimicry.svg"
        svg_path.write_text(svg, encoding="utf-8")
        print(f"  saved → {svg_path.relative_to(ROOT)}", flush=True)

    if errors:
        print(f"\nCompleted with {len(errors)} error(s).", file=sys.stderr)
    else:
        print(f"\nMimicry experiment complete → {out.relative_to(ROOT)}", flush=True)


if __name__ == "__main__":
    main()
