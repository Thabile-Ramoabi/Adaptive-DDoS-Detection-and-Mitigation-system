"""Alpha sweep: parametric noise injection robustness measurement.

Measures detection robustness of all three frozen classifiers as a function
of a noise magnitude parameter α ∈ [0, 1].  For each α, Gaussian noise
N(0, α·σ_f) is injected into each feature f (where σ_f is the per-feature
standard deviation of the test set), and the recall degradation curve is
computed.  The sweep answers: "at what noise level does the detector fail?"

Noise model
-----------
  x̃_{t,f} = x_{t,f} + ε,  ε ~ N(0, α·σ_f)

α = 0.0 → no perturbation (baseline)
α = 0.1 → 10 % of per-feature std per step
α = 1.0 → std-sized perturbation (heavy noise)

For LSTM: noise is applied per time step, per feature.
For RF/XGBoost: noise is applied to the CIC-mapped feature vector (last step).

Each α level is repeated N_REPEATS times with different seeds and results
are averaged to reduce sampling variance.

Outputs:
  report.json        — full sweep results for all three classifiers
  alpha_sweep.svg    — recall vs α line chart for all three classifiers

Usage:
  python -m ml.robustness.alpha_sweep --output-dir artifacts/robustness/alpha-sweep-01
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

# Sweep parameters
ALPHA_LEVELS = [0.0, 0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0]
N_REPEATS = 5
SEED = 42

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
# Data loading (from LSTM lab collection)
# ---------------------------------------------------------------------------

def load_sequences(collection_dir: Path, split: str) -> tuple[np.ndarray, np.ndarray]:
    """Load raw (unscaled) sequences for a split.  Returns (X_raw, y)."""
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
    """Map LSTM raw sequences (last step only) to CIC-DDoS feature vectors."""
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
# Alpha sweep core
# ---------------------------------------------------------------------------

def inject_noise_lstm(X: np.ndarray, alpha: float, sigma: np.ndarray, rng) -> np.ndarray:
    """Inject Gaussian noise scaled by alpha into LSTM sequences.

    Args:
        X: (N, T, F) float32 sequences.
        alpha: noise magnitude in units of per-feature std.
        sigma: (F,) per-feature standard deviations from the test set.
        rng: numpy random generator.

    Returns:
        (N, T, F) perturbed sequences, clipped to >= 0 (counts/bytes can't be negative).
    """
    if alpha == 0.0:
        return X.copy()
    noise = rng.normal(0.0, alpha, X.shape).astype(np.float32)
    noise *= sigma[np.newaxis, np.newaxis, :]
    return np.clip(X + noise, 0.0, None)


def inject_noise_cic(X_cic: np.ndarray, alpha: float, sigma: np.ndarray, rng) -> np.ndarray:
    """Inject Gaussian noise into CIC-DDoS feature vectors."""
    if alpha == 0.0:
        return X_cic.copy()
    noise = rng.normal(0.0, alpha, X_cic.shape).astype(np.float32)
    noise *= sigma[np.newaxis, :]
    return np.clip(X_cic + noise, 0.0, None)


def sweep_lstm(
    model,
    scaler,
    X_test_raw: np.ndarray,
    y_test: np.ndarray,
    threshold: float,
) -> list[dict[str, Any]]:
    """Run alpha sweep for LSTM.  Returns one dict per alpha level."""
    N, T, F = X_test_raw.shape
    sigma = X_test_raw.reshape(-1, F).std(axis=0).astype(np.float32)
    sigma = np.where(sigma < 1e-8, 1e-8, sigma)

    results = []
    for alpha in ALPHA_LEVELS:
        recalls = []
        for rep in range(N_REPEATS):
            rng = np.random.default_rng(SEED + rep * 1000)
            X_noisy = inject_noise_lstm(X_test_raw, alpha, sigma, rng)
            # Apply scaler to noisy sequences
            X_scaled = scaler.transform(
                X_noisy.reshape(-1, F)
            ).astype(np.float32).reshape(N, T, F)
            scores = model.predict_proba(X_scaled)
            preds = (scores >= threshold).astype(int)
            r = attack_recall(y_test, preds)
            if r is not None:
                recalls.append(r)

        results.append({
            "alpha": float(alpha),
            "recall_mean": float(np.mean(recalls)) if recalls else None,
            "recall_std":  float(np.std(recalls)) if recalls else None,
            "recall_min":  float(np.min(recalls)) if recalls else None,
            "recall_max":  float(np.max(recalls)) if recalls else None,
            "n_repeats": len(recalls),
        })
        print(f"  LSTM  α={alpha:.2f} → recall {results[-1]['recall_mean']:.4f} "
              f"± {results[-1]['recall_std']:.4f}", flush=True)

    return results


def sweep_rf(
    pipeline,
    X_cic_test: np.ndarray,
    y_test: np.ndarray,
    threshold: float,
) -> list[dict[str, Any]]:
    """Run alpha sweep for RF."""
    sigma = X_cic_test.std(axis=0).astype(np.float32)
    sigma = np.where(sigma < 1e-8, 1e-8, sigma)

    results = []
    for alpha in ALPHA_LEVELS:
        recalls = []
        for rep in range(N_REPEATS):
            rng = np.random.default_rng(SEED + rep * 1000 + 1)
            X_noisy = inject_noise_cic(X_cic_test, alpha, sigma, rng)
            scores = pipeline.predict_proba(X_noisy)[:, 1]
            preds = (scores >= threshold).astype(int)
            r = attack_recall(y_test, preds)
            if r is not None:
                recalls.append(r)

        results.append({
            "alpha": float(alpha),
            "recall_mean": float(np.mean(recalls)) if recalls else None,
            "recall_std":  float(np.std(recalls)) if recalls else None,
            "recall_min":  float(np.min(recalls)) if recalls else None,
            "recall_max":  float(np.max(recalls)) if recalls else None,
            "n_repeats": len(recalls),
        })
        print(f"  RF    α={alpha:.2f} → recall {results[-1]['recall_mean']:.4f} "
              f"± {results[-1]['recall_std']:.4f}", flush=True)

    return results


def sweep_xgboost(
    pipeline,
    X_cic_test: np.ndarray,
    y_test: np.ndarray,
    threshold: float,
) -> list[dict[str, Any]]:
    """Run alpha sweep for XGBoost."""
    sigma = X_cic_test.std(axis=0).astype(np.float32)
    sigma = np.where(sigma < 1e-8, 1e-8, sigma)

    results = []
    for alpha in ALPHA_LEVELS:
        recalls = []
        for rep in range(N_REPEATS):
            rng = np.random.default_rng(SEED + rep * 1000 + 2)
            X_noisy = inject_noise_cic(X_cic_test, alpha, sigma, rng)
            scores = pipeline.predict_proba(X_noisy)[:, 1]
            preds = (scores >= threshold).astype(int)
            r = attack_recall(y_test, preds)
            if r is not None:
                recalls.append(r)

        results.append({
            "alpha": float(alpha),
            "recall_mean": float(np.mean(recalls)) if recalls else None,
            "recall_std":  float(np.std(recalls)) if recalls else None,
            "recall_min":  float(np.min(recalls)) if recalls else None,
            "recall_max":  float(np.max(recalls)) if recalls else None,
            "n_repeats": len(recalls),
        })
        print(f"  XGB   α={alpha:.2f} → recall {results[-1]['recall_mean']:.4f} "
              f"± {results[-1]['recall_std']:.4f}", flush=True)

    return results


# ---------------------------------------------------------------------------
# SVG: recall vs alpha line chart
# ---------------------------------------------------------------------------

def _sweep_svg(sweep_results: dict[str, list[dict]]) -> str:
    colors = {"LSTM": "#dc2626", "RandomForest": "#2563eb", "XGBoost": "#16a34a"}
    left_margin = 60
    right_margin = 30
    top_margin = 70
    bottom_margin = 60
    chart_w = 700
    chart_h = 400
    plot_w = chart_w - left_margin - right_margin
    plot_h = chart_h - top_margin - bottom_margin

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{chart_w}" height="{chart_h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{chart_w // 2}" y="22" text-anchor="middle" font-family="monospace" '
        f'font-size="13" font-weight="bold" fill="#111">Attack Recall vs Noise Level (α)</text>',
        f'<text x="{chart_w // 2}" y="40" text-anchor="middle" font-family="monospace" '
        f'font-size="10" fill="#666">Gaussian noise N(0, α·σ_f) per feature · '
        f'{N_REPEATS} repeats per level</text>',
    ]

    # Legend
    lx = left_margin
    for mname, mcolor in colors.items():
        lines.append(
            f'<rect x="{lx}" y="52" width="18" height="4" fill="{mcolor}"/>'
            f'<text x="{lx + 24}" y="62" font-family="monospace" font-size="10" fill="#222">'
            f'{mname}</text>'
        )
        lx += 130

    # Axes
    bx, by = left_margin, top_margin + plot_h
    # X axis
    lines.append(
        f'<line x1="{bx}" y1="{by}" x2="{bx + plot_w}" y2="{by}" stroke="#333" stroke-width="1.5"/>'
        f'<text x="{bx + plot_w // 2}" y="{by + 40}" text-anchor="middle" '
        f'font-family="monospace" font-size="11" fill="#444">α (noise magnitude / feature std)</text>'
    )
    # Y axis
    lines.append(
        f'<line x1="{bx}" y1="{top_margin}" x2="{bx}" y2="{by}" stroke="#333" stroke-width="1.5"/>'
    )
    # Gridlines and tick labels
    for tick in [0.0, 0.25, 0.5, 0.75, 1.0]:
        y = by - int(tick * plot_h)
        lines.append(
            f'<line x1="{bx - 5}" y1="{y}" x2="{bx + plot_w}" y2="{y}" '
            f'stroke="#e5e7eb" stroke-width="1"/>'
            f'<text x="{bx - 10}" y="{y + 4}" text-anchor="end" '
            f'font-family="monospace" font-size="9" fill="#999">{tick:.2f}</text>'
        )
    # X tick labels
    alpha_max = max(ALPHA_LEVELS)
    for alpha in ALPHA_LEVELS:
        x = bx + int((alpha / alpha_max) * plot_w)
        lines.append(
            f'<line x1="{x}" y1="{by}" x2="{x}" y2="{by + 5}" stroke="#333" stroke-width="1"/>'
            f'<text x="{x}" y="{by + 18}" text-anchor="middle" '
            f'font-family="monospace" font-size="9" fill="#666">{alpha}</text>'
        )

    # Lines
    for mname, sweep in sweep_results.items():
        mcolor = colors.get(mname, "#888")
        pts = []
        for entry in sweep:
            alpha = entry["alpha"]
            recall = entry.get("recall_mean")
            if recall is None:
                continue
            x = bx + int((alpha / alpha_max) * plot_w)
            y = by - int(recall * plot_h)
            pts.append((x, y))
        if len(pts) >= 2:
            path_d = "M " + " L ".join(f"{x},{y}" for x, y in pts)
            lines.append(
                f'<path d="{path_d}" stroke="{mcolor}" stroke-width="2.5" fill="none"/>'
            )
        for x, y in pts:
            lines.append(
                f'<circle cx="{x}" cy="{y}" r="4" fill="{mcolor}"/>'
            )

    # Y label
    lines.append(
        f'<text x="14" y="{top_margin + plot_h // 2}" text-anchor="middle" '
        f'transform="rotate(-90, 14, {top_margin + plot_h // 2})" '
        f'font-family="monospace" font-size="11" fill="#444">Attack Recall</text>'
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
    parser.add_argument("--alphas", type=float, nargs="+", default=None,
                        help="Override alpha levels (default: %(default)s)")
    args = parser.parse_args()

    global ALPHA_LEVELS
    if args.alphas:
        ALPHA_LEVELS = sorted(args.alphas)

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    errors: dict[str, str] = {}
    sweep_results: dict[str, list[dict]] = {}

    # Load lab test sequences (raw, unscaled)
    print("Loading test sequences...", flush=True)
    try:
        X_test_raw, y_test = load_sequences(args.collection, "test")
        print(f"  {len(y_test):,} sequences — ATTACK {int(y_test.sum())} BENIGN {int((y_test == 0).sum())}", flush=True)
    except Exception as exc:
        print(f"FATAL: cannot load test sequences: {exc}", file=sys.stderr)
        sys.exit(1)

    # --- LSTM ---
    print("\nLSTM alpha sweep...", flush=True)
    try:
        actual_sha = sha256_file(args.lstm_model_dir / "lstm_weights.npz")
        if actual_sha != LSTM_WEIGHTS_SHA256:
            raise ValueError(f"LSTM SHA256 mismatch: {actual_sha}")
        lstm_mod = _load_lstm_module()
        model = lstm_mod.LSTMModel.load(
            args.lstm_model_dir / "lstm_weights.npz", N_FEATURES, 64
        )
        scaler = joblib.load(args.lstm_model_dir / "scaler.pkl")
        # Threshold: select on validation
        X_val_raw, y_val = load_sequences(args.collection, "validation")
        N_v, T_v, F_v = X_val_raw.shape
        X_val_sc = scaler.transform(
            X_val_raw.reshape(-1, F_v)
        ).astype(np.float32).reshape(N_v, T_v, F_v)
        scores_val = model.predict_proba(X_val_sc)
        threshold = select_threshold(y_val, scores_val, LSTM_MAX_FPR)
        print(f"  LSTM threshold (val, FPR≤1%): {threshold:.6f}", flush=True)
        lstm_sweep = sweep_lstm(model, scaler, X_test_raw, y_test, threshold)
        sweep_results["LSTM"] = lstm_sweep
    except Exception as exc:
        print(f"LSTM sweep FAILED: {exc}", file=sys.stderr)
        errors["LSTM"] = str(exc)

    # Build CIC feature matrix for RF/XGBoost
    print("\nBuilding CIC feature bridge...", flush=True)
    X_cic = None
    cic_threshold = RF_THRESHOLD
    try:
        actual_sha = sha256_file(args.rf_model_dir / "random-forest-all.joblib")
        if actual_sha != RF_SHA256:
            raise ValueError(f"RF SHA256 mismatch: {actual_sha}")
        rf_art = joblib.load(args.rf_model_dir / "random-forest-all.joblib")
        cic_features = rf_art["features"]
        rf_pipeline = rf_art["pipeline"]
        # CIC medians from RF imputer
        imputer = rf_pipeline.steps[0][1]
        medians = {}
        if hasattr(imputer, "statistics_"):
            medians = {f: float(v) for f, v in zip(cic_features, imputer.statistics_)}
        X_cic = build_cic_matrix(X_test_raw, cic_features, medians)
        print(f"  CIC matrix: {X_cic.shape}", flush=True)
    except Exception as exc:
        print(f"CIC bridge FAILED: {exc}", file=sys.stderr)
        errors["cic_bridge"] = str(exc)

    # --- RF ---
    if X_cic is not None:
        print("\nRF alpha sweep...", flush=True)
        try:
            rf_art = joblib.load(args.rf_model_dir / "random-forest-all.joblib")
            rf_pipeline = rf_art["pipeline"]
            rf_sweep = sweep_rf(rf_pipeline, X_cic, y_test, RF_THRESHOLD)
            sweep_results["RandomForest"] = rf_sweep
        except Exception as exc:
            print(f"RF sweep FAILED: {exc}", file=sys.stderr)
            errors["RandomForest"] = str(exc)

        # --- XGBoost ---
        print("\nXGBoost alpha sweep...", flush=True)
        try:
            xgb_art = joblib.load(args.xgb_model_dir / "xgboost-all.joblib")
            xgb_pipeline = xgb_art["pipeline"]
            # DEF-001 fix: use frozen validation threshold, not test-set selection.
            # Previous code called select_threshold(y_test, scores_clean, ...) which
            # selects the threshold on the same data being evaluated — a leak.
            xgb_threshold = XGB_THRESHOLD
            print(f"  XGBoost frozen threshold (validation, FPR≤1%): {xgb_threshold:.6f}", flush=True)
            xgb_sweep = sweep_xgboost(xgb_pipeline, X_cic, y_test, xgb_threshold)
            sweep_results["XGBoost"] = xgb_sweep
        except Exception as exc:
            print(f"XGBoost sweep FAILED: {exc}", file=sys.stderr)
            errors["XGBoost"] = str(exc)

    # Write report
    report = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "noise_model": "Gaussian: x̃ = x + N(0, α·σ_f)  for each feature f",
        "alpha_levels": ALPHA_LEVELS,
        "n_repeats": N_REPEATS,
        "seed": SEED,
        "evaluation_surface": "lstm_lab_test_sequences",
        "feature_bridge_note": (
            "RF and XGBoost use an approximate CIC-DDoS-2019 feature bridge. "
            "Noise is injected on the mapped feature space; the per-feature σ "
            "is computed from the mapped test set, not the original CIC-DDoS training set."
        ),
        "sweep": sweep_results,
    }
    if errors:
        report["errors"] = errors

    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\n  saved → {report_path.relative_to(ROOT)}", flush=True)

    if sweep_results:
        svg = _sweep_svg(sweep_results)
        svg_path = out / "alpha_sweep.svg"
        svg_path.write_text(svg, encoding="utf-8")
        print(f"  saved → {svg_path.relative_to(ROOT)}", flush=True)

    if errors:
        print(f"\nCompleted with {len(errors)} error(s).", file=sys.stderr)
        sys.exit(1 if "cic_bridge" in errors and X_cic is None else 0)
    else:
        print(f"\nAlpha sweep complete → {out.relative_to(ROOT)}", flush=True)


if __name__ == "__main__":
    main()
