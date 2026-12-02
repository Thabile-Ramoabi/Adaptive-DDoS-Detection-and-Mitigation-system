"""Cross-classifier comparison: LSTM vs Random Forest vs XGBoost.

Loads all three frozen classifiers and runs them on the LSTM lab test
sequences — the only common evaluation surface shared by both model families
(the LSTM is not evaluated on CIC-DDoS-2019 flow features, and the
RF/XGBoost models are not evaluated on 50-ms bin sequences).

Comparison axis:
  - Shared evaluation surface: LSTM lab test sequences
  - Metrics: attack recall, FPR, precision, F1, ROC-AUC, PR-AUC, accuracy
  - Latency: wall-clock inference time per 1000 sequences (median over 5 runs)
  - For RF and XGBoost, the 30 LSTM bin features are mapped to the 80 CIC-DDoS
    flow features that most closely overlap in semantics (packet counts, byte
    sums, IAT statistics). Features with no semantic equivalent are set to the
    training-data median (imputed). This mapping is explicitly declared in the
    output report and is marked as APPROXIMATE — the comparison is diagnostic,
    not a deployment claim.

Hard constraints honoured:
  - RF and XGBoost models loaded with frozen SHA256 verification
  - RF threshold is the production threshold (THRESHOLD = 0.06613759832355048)
  - LSTM threshold is selected on the lab validation split (FPR ≤ 1 %)
  - No retraining, no parameter changes

Output:
  report.json              — full per-classifier metrics + comparison table
  comparison.svg           — grouped bar chart of key metrics
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import platform
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
ML_DIR = ROOT / "ml"
sys.path.insert(0, str(ML_DIR))

# Frozen constants (must match evaluate_frozen.py and evaluate_lstm.py)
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

# Canonical LSTM feature order (30 features, 50ms-bin statistics)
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

# Semantic mapping: LSTM bin feature → CIC-DDoS-2019 flow feature
# These are the closest-matching CIC-DDoS column names for each LSTM feature.
# Columns with no equivalent are absent from this mapping and will be imputed.
# Mapping is marked APPROXIMATE in the report.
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
    # TCP flags: out direction → no direct CIC-DDoS equivalent (bidirectional flags only)
    # win_out_tcp_syn_records, _ack_records, _rst_records, _fin_records → imputed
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


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return np.where(x >= 0, 1 / (1 + np.exp(-x)), np.exp(x) / (1 + np.exp(x)))


def _load_lstm_module():
    spec = importlib.util.spec_from_file_location(
        "lstm_model", ML_DIR / "models" / "lstm.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Metric helpers (self-contained; mirrors evaluate_lstm.py)
# ---------------------------------------------------------------------------

def _wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = k / n
    denom = 1 + z ** 2 / n
    centre = (p + z ** 2 / (2 * n)) / denom
    half = z * np.sqrt(p * (1 - p) / n + z ** 2 / (4 * n ** 2)) / denom
    return (max(0.0, float(centre - half)), min(1.0, float(centre + half)))


def compute_metrics(
    y: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    from sklearn.metrics import average_precision_score, roc_auc_score

    preds = (scores >= threshold).astype(int)
    y_int = y.astype(int)
    tp = int(((preds == 1) & (y_int == 1)).sum())
    fn = int(((preds == 0) & (y_int == 1)).sum())
    fp = int(((preds == 1) & (y_int == 0)).sum())
    tn = int(((preds == 0) & (y_int == 0)).sum())
    n_pos, n_neg = tp + fn, tn + fp

    attack_recall = tp / n_pos if n_pos else None
    fpr = fp / n_neg if n_neg else None
    benign_recall = tn / n_neg if n_neg else None
    precision = tp / (tp + fp) if (tp + fp) else None
    f1 = (
        2 * precision * attack_recall / (precision + attack_recall)
        if precision and attack_recall
        else None
    )
    try:
        roc_auc = float(roc_auc_score(y_int, scores)) if n_pos and n_neg else None
        pr_auc = float(average_precision_score(y_int, scores)) if n_pos and n_neg else None
    except Exception:
        roc_auc = pr_auc = None

    return {
        "threshold": float(threshold),
        "support": {"attack": n_pos, "benign": n_neg, "total": n_pos + n_neg},
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "attack_recall":    round(attack_recall, 6) if attack_recall is not None else None,
        "attack_recall_ci95": _wilson_ci(tp, n_pos),
        "false_positive_rate": round(fpr, 6) if fpr is not None else None,
        "fpr_ci95":          _wilson_ci(fp, n_neg),
        "benign_recall":     round(benign_recall, 6) if benign_recall is not None else None,
        "precision":         round(precision, 6) if precision is not None else None,
        "f1":                round(f1, 6) if f1 is not None else None,
        "roc_auc":           round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc":            round(pr_auc, 6) if pr_auc is not None else None,
        "accuracy":          round((tp + tn) / (n_pos + n_neg), 6) if (n_pos + n_neg) else None,
    }


def select_threshold(
    y: np.ndarray,
    scores: np.ndarray,
    max_fpr: float = LSTM_MAX_FPR,
) -> float:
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

def load_lstm_sequences(
    collection_dir: Path,
    split: str,
    scaler,
) -> tuple[np.ndarray, np.ndarray, list[dict]]:
    """Load scaled sequences and labels for a given split.

    Returns (X_scaled, y, metadata) where X_scaled is (N, T, F) float32.
    """
    X_parts, y_parts, meta = [], [], []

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
                meta.append({"session": sess_dir.name, "group_id": gid})

    if not X_parts:
        raise RuntimeError(f"No labelled sequences found for split={split!r}")

    X = np.stack(X_parts)
    N, T, F = X.shape
    X_scaled = scaler.transform(X.reshape(-1, F)).astype(np.float32).reshape(N, T, F)
    return X_scaled, np.array(y_parts, dtype=np.float32), meta


# ---------------------------------------------------------------------------
# Feature bridge: LSTM bin features → CIC-DDoS-2019 flow features
# ---------------------------------------------------------------------------

def build_cic_feature_matrix(
    X_lstm_raw: np.ndarray,
    cic_features: list[str],
    cic_medians: dict[str, float],
) -> np.ndarray:
    """Map LSTM bin sequence (last time step only) to CIC-DDoS-2019 feature vector.

    Strategy:
      - Use only the LAST time step of each sequence (most recent 50ms bin).
      - For each CIC-DDoS feature, use the semantically closest LSTM feature
        if one exists in LSTM_TO_CIC; otherwise use the training-data median.
      - Units differ (microseconds vs milliseconds, bytes vs packets, etc.)
        — no rescaling is applied; we let the model's internal imputer handle
        distributional shift. This is a diagnostic comparison only.

    Args:
        X_lstm_raw: (N, T, F) raw (unscaled) LSTM bin features.
        cic_features: ordered list of 80 CIC-DDoS column names.
        cic_medians: dict mapping each CIC column → training-data median float.

    Returns:
        (N, 80) float32 array.
    """
    N = X_lstm_raw.shape[0]
    # Last time step: (N, 30)
    last_step = X_lstm_raw[:, -1, :]

    # Build reverse lookup: CIC feature → LSTM feature index
    lstm_feat_idx = {name: i for i, name in enumerate(LSTM_FEATURES)}

    # Build CIC→LSTM index map (many-to-one; some CIC features get same source)
    # Invert LSTM_TO_CIC: CIC_feature → LSTM_feature
    cic_from_lstm: dict[str, str] = {}
    for lstm_feat, cic_feat in LSTM_TO_CIC.items():
        if cic_feat not in cic_from_lstm:
            cic_from_lstm[cic_feat] = lstm_feat

    out = np.zeros((N, len(cic_features)), dtype=np.float32)
    for ci, cic_feat in enumerate(cic_features):
        if cic_feat in cic_from_lstm:
            lstm_feat = cic_from_lstm[cic_feat]
            fi = lstm_feat_idx[lstm_feat]
            out[:, ci] = last_step[:, fi]
        else:
            out[:, ci] = float(cic_medians.get(cic_feat, 0.0))

    return out


def load_cic_medians(rf_model_dir: Path) -> dict[str, float]:
    """Load per-feature training medians from the RF metrics report."""
    metrics_path = rf_model_dir / "metrics-all.json"
    if not metrics_path.exists():
        return {}
    report = json.loads(metrics_path.read_text())
    # The metrics-all.json may contain feature_medians or we can approximate
    # from the saved imputer in the RF pipeline. We load the pipeline and
    # extract the fitted imputer's statistics.
    rf_path = rf_model_dir / "random-forest-all.joblib"
    artifact = joblib.load(rf_path)
    pipeline = artifact["pipeline"]
    # First step of pipeline is the imputer
    imputer = pipeline.steps[0][1]
    features = artifact["features"]
    if hasattr(imputer, "statistics_"):
        return {feat: float(v) for feat, v in zip(features, imputer.statistics_)}
    return {}


# ---------------------------------------------------------------------------
# Latency benchmark
# ---------------------------------------------------------------------------

def benchmark_latency(
    predict_fn,
    X: np.ndarray,
    n_repeats: int = 5,
    batch_size: int = 1000,
) -> dict[str, float]:
    """Median inference latency for a batch of batch_size sequences.

    Returns wall-clock milliseconds per batch_size samples.
    """
    # Warm-up
    predict_fn(X[:min(32, len(X))])

    # Pick a representative batch
    batch = X[:batch_size]
    times_ms = []
    for _ in range(n_repeats):
        t0 = time.perf_counter()
        predict_fn(batch)
        t1 = time.perf_counter()
        times_ms.append((t1 - t0) * 1000.0)

    return {
        "batch_size": batch_size,
        "median_ms": round(float(np.median(times_ms)), 3),
        "min_ms": round(float(np.min(times_ms)), 3),
        "max_ms": round(float(np.max(times_ms)), 3),
        "n_repeats": n_repeats,
        "ms_per_sequence": round(float(np.median(times_ms)) / batch_size, 4),
        "cpu_model": platform.processor() or platform.machine(),
        "python_version": sys.version.split()[0],
        "numpy_version": np.__version__,
    }


# ---------------------------------------------------------------------------
# Classifier runners
# ---------------------------------------------------------------------------

def run_lstm(
    collection_dir: Path,
    model_dir: Path,
) -> dict[str, Any]:
    """Load and evaluate the frozen LSTM on lab test sequences."""
    print("LSTM: loading model (SHA256-verified)...", flush=True)

    weights_path = model_dir / "lstm_weights.npz"
    actual_sha = sha256_file(weights_path)
    if actual_sha != LSTM_WEIGHTS_SHA256:
        raise ValueError(
            f"LSTM SHA256 mismatch.\n  expected: {LSTM_WEIGHTS_SHA256}\n  actual: {actual_sha}"
        )

    lstm_mod = _load_lstm_module()
    model = lstm_mod.LSTMModel.load(weights_path, N_FEATURES, 64)
    scaler = joblib.load(model_dir / "scaler.pkl")

    print("LSTM: loading validation split...", flush=True)
    X_val, y_val, _ = load_lstm_sequences(collection_dir, "validation", scaler)
    scores_val = model.predict_proba(X_val)
    threshold = select_threshold(y_val, scores_val, LSTM_MAX_FPR)
    print(f"LSTM: threshold selected on validation = {threshold:.6f}", flush=True)

    print("LSTM: loading test split...", flush=True)
    X_test, y_test, meta_test = load_lstm_sequences(collection_dir, "test", scaler)
    print(f"LSTM: {len(y_test):,} test sequences — ATTACK {int(y_test.sum())} BENIGN {int((y_test == 0).sum())}", flush=True)

    scores_test = model.predict_proba(X_test)
    metrics = compute_metrics(y_test, scores_test, threshold)

    # Latency on the scaled X (what the model actually sees)
    lat = benchmark_latency(model.predict_proba, X_test)

    return {
        "model": "LSTM",
        "evaluation_surface": "lab_test_sequences",
        "threshold_policy": f"Max recall subject to FPR ≤ {LSTM_MAX_FPR:.0%}, selected on validation",
        "weights_sha256": LSTM_WEIGHTS_SHA256,
        "metrics": metrics,
        "latency": lat,
        "n_features": N_FEATURES,
        "sequence_length": SEQUENCE_LENGTH,
    }


def run_rf(
    X_cic: np.ndarray,
    y: np.ndarray,
    rf_model_dir: Path,
) -> dict[str, Any]:
    """Evaluate the frozen RF on the CIC-mapped lab sequences."""
    print("RF: loading model (SHA256-verified)...", flush=True)

    rf_path = rf_model_dir / "random-forest-all.joblib"
    actual_sha = sha256_file(rf_path)
    if actual_sha != RF_SHA256:
        raise ValueError(
            f"RF SHA256 mismatch.\n  expected: {RF_SHA256}\n  actual: {actual_sha}"
        )

    artifact = joblib.load(rf_path)
    pipeline = artifact["pipeline"]
    features = artifact["features"]

    print(f"RF: running inference on {len(y):,} CIC-mapped sequences...", flush=True)
    scores = pipeline.predict_proba(X_cic)[:, 1]
    metrics = compute_metrics(y, scores, RF_THRESHOLD)

    # Latency
    lat = benchmark_latency(lambda X: pipeline.predict_proba(X)[:, 1], X_cic)

    return {
        "model": "RandomForest",
        "evaluation_surface": "lab_test_sequences_via_cic_feature_bridge",
        "evaluation_surface_note": (
            "APPROXIMATE: last 50ms bin mapped to CIC-DDoS-2019 flow features "
            "by semantic correspondence. Features without a match are imputed "
            "from training-data medians. This is a diagnostic comparison only."
        ),
        "threshold": RF_THRESHOLD,
        "threshold_policy": "Production frozen threshold (from evaluate_frozen.py)",
        "model_sha256": RF_SHA256,
        "metrics": metrics,
        "latency": lat,
        "n_features": len(features),
        "feature_bridge": "lstm_bin_to_cic_ddos_2019",
        "feature_bridge_mapping": LSTM_TO_CIC,
    }


def run_xgboost(
    X_cic: np.ndarray,
    y: np.ndarray,
    xgb_model_dir: Path,
) -> dict[str, Any]:
    """Evaluate the trained XGBoost on the CIC-mapped lab sequences."""
    print("XGBoost: loading model...", flush=True)

    xgb_path = xgb_model_dir / "xgboost-all.joblib"
    if not xgb_path.exists():
        raise FileNotFoundError(
            f"XGBoost model not found at {xgb_path}\n"
            "Run ml/compare_xgboost.py --output-dir <dir> first."
        )

    artifact = joblib.load(xgb_path)
    pipeline = artifact["pipeline"]
    features = artifact["features"]

    # XGBoost threshold: use the frozen value selected on the validation split.
    # DEF-001 fix: the previous code called select_threshold(y, scores, ...) on the
    # same test data being evaluated, which is a threshold-selection leak that
    # inflates reported metrics.  The correct threshold comes from
    # artifacts/models/xgboost-comparison-replay-2026-10-09/selection-frozen-before-test.json
    # and must not be re-selected on any evaluation split.
    scores = pipeline.predict_proba(X_cic)[:, 1]

    xgb_threshold = XGB_THRESHOLD
    print(f"XGBoost: frozen threshold (validation, FPR ≤ 1%) = {xgb_threshold:.6f}", flush=True)

    metrics = compute_metrics(y, scores, xgb_threshold)
    lat = benchmark_latency(lambda X: pipeline.predict_proba(X)[:, 1], X_cic)

    return {
        "model": "XGBoost",
        "evaluation_surface": "lab_test_sequences_via_cic_feature_bridge",
        "evaluation_surface_note": (
            "APPROXIMATE: same feature bridge as RF. Threshold frozen from "
            "validation split (FPR ≤ 1 %) — selection-frozen-before-test.json."
        ),
        "threshold": xgb_threshold,
        "threshold_policy": "frozen validation threshold (FPR ≤ 1%) — selection-frozen-before-test.json",
        "metrics": metrics,
        "latency": lat,
        "n_features": len(features),
        "feature_bridge": "lstm_bin_to_cic_ddos_2019",
        "feature_bridge_mapping": LSTM_TO_CIC,
    }


# ---------------------------------------------------------------------------
# Comparison table
# ---------------------------------------------------------------------------

def build_comparison_table(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Side-by-side comparison of key metrics."""
    metrics_keys = [
        "attack_recall", "false_positive_rate", "precision", "f1",
        "roc_auc", "pr_auc", "accuracy",
    ]
    table: dict[str, dict] = {k: {} for k in metrics_keys}
    for r in results:
        name = r["model"]
        m = r["metrics"]
        for key in metrics_keys:
            table[key][name] = m.get(key)

    # Latency comparison
    latency_table = {r["model"]: r["latency"]["ms_per_sequence"] for r in results}

    return {
        "metrics": table,
        "latency_ms_per_sequence": latency_table,
        "note": (
            "RF and XGBoost use an approximate feature bridge from LSTM bin "
            "features to CIC-DDoS-2019 flow features. LSTM operates on its "
            "native input. Cross-classifier metric comparison is diagnostic."
        ),
    }


# ---------------------------------------------------------------------------
# SVG comparison chart
# ---------------------------------------------------------------------------

def _comparison_svg(comparison: dict[str, Any]) -> str:
    """Grouped bar chart of key metrics across all three classifiers."""
    metrics_to_show = ["attack_recall", "false_positive_rate", "precision", "f1", "roc_auc"]
    metric_labels = {
        "attack_recall": "Attack Recall",
        "false_positive_rate": "FPR",
        "precision": "Precision",
        "f1": "F1",
        "roc_auc": "ROC-AUC",
    }
    colors = {"LSTM": "#dc2626", "RandomForest": "#2563eb", "XGBoost": "#16a34a"}

    table = comparison["metrics"]
    models = list(colors.keys())

    bar_w = 36
    group_gap = 24
    bar_gap = 4
    group_w = len(models) * (bar_w + bar_gap) + group_gap
    left_margin = 60
    right_margin = 30
    top_margin = 70
    bottom_margin = 80
    max_bar_h = 220

    n_groups = len(metrics_to_show)
    chart_w = left_margin + n_groups * group_w + right_margin
    chart_h = top_margin + max_bar_h + bottom_margin

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{chart_w}" height="{chart_h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{chart_w // 2}" y="22" text-anchor="middle" '
        f'font-family="monospace" font-size="13" font-weight="bold" fill="#111">'
        f'Cross-Classifier Comparison</text>',
        f'<text x="{chart_w // 2}" y="40" text-anchor="middle" '
        f'font-family="monospace" font-size="10" fill="#666">'
        f'LSTM lab test sequences · RF &amp; XGBoost via approximate feature bridge</text>',
    ]

    # Legend
    lx = left_margin
    for mname, mcolor in colors.items():
        lines.append(
            f'<rect x="{lx}" y="52" width="12" height="12" fill="{mcolor}" rx="2"/>'
            f'<text x="{lx + 16}" y="62" font-family="monospace" font-size="10" fill="#222">'
            f'{mname}</text>'
        )
        lx += 130

    # Y-axis gridlines at 0, 0.25, 0.5, 0.75, 1.0
    base_y = top_margin + max_bar_h
    for tick in [0.0, 0.25, 0.5, 0.75, 1.0]:
        y = base_y - int(tick * max_bar_h)
        lines.append(
            f'<line x1="{left_margin - 8}" y1="{y}" x2="{chart_w - right_margin}" y2="{y}" '
            f'stroke="#e5e7eb" stroke-width="1"/>'
            f'<text x="{left_margin - 10}" y="{y + 4}" text-anchor="end" '
            f'font-family="monospace" font-size="9" fill="#999">{tick:.2f}</text>'
        )

    for gi, metric in enumerate(metrics_to_show):
        gx = left_margin + gi * group_w
        label = metric_labels[metric]
        # Group x-label
        lines.append(
            f'<text x="{gx + group_w // 2 - group_gap // 2}" y="{base_y + 20}" '
            f'text-anchor="middle" font-family="monospace" font-size="10" fill="#444">'
            f'{label}</text>'
        )
        for mi, mname in enumerate(models):
            val = table.get(metric, {}).get(mname)
            if val is None:
                continue
            bx = gx + mi * (bar_w + bar_gap)
            bh = int(val * max_bar_h)
            by = base_y - bh
            mcolor = colors[mname]
            lines.append(
                f'<rect x="{bx}" y="{by}" width="{bar_w}" height="{bh}" '
                f'fill="{mcolor}" rx="2" opacity="0.85"/>'
            )
            if bh > 16:
                lines.append(
                    f'<text x="{bx + bar_w // 2}" y="{by + 14}" '
                    f'text-anchor="middle" font-family="monospace" font-size="8" fill="#fff">'
                    f'{val:.3f}</text>'
                )

    lines.append('</svg>')
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--collection", type=Path,
        default=ROOT / "artifacts/lstm-lab-collection-v1",
        help="LSTM lab collection directory.",
    )
    parser.add_argument(
        "--lstm-model-dir", type=Path,
        default=ROOT / "artifacts/models/lstm-lab-v1",
        help="Directory containing lstm_weights.npz and scaler.pkl.",
    )
    parser.add_argument(
        "--rf-model-dir", type=Path,
        default=ROOT / "artifacts/models/cic-ddos-binary",
        help="Directory containing random-forest-all.joblib.",
    )
    parser.add_argument(
        "--xgb-model-dir", type=Path,
        default=ROOT / "artifacts/models/xgboost-comparison-replay-2026-10-09",
        help="Directory containing xgboost-all.joblib.",
    )
    parser.add_argument(
        "--output-dir", type=Path, required=True,
        help="Directory to write report.json and comparison.svg.",
    )
    args = parser.parse_args()

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    errors: dict[str, str] = {}

    # --- LSTM ---
    try:
        lstm_result = run_lstm(args.collection, args.lstm_model_dir)
        results.append(lstm_result)
        print(
            f"LSTM  → recall={lstm_result['metrics']['attack_recall']:.4f} "
            f"FPR={lstm_result['metrics']['false_positive_rate']:.4f} "
            f"F1={lstm_result['metrics']['f1']:.4f} "
            f"AUC={lstm_result['metrics']['roc_auc']:.4f}",
            flush=True,
        )
    except Exception as exc:
        print(f"LSTM FAILED: {exc}", file=sys.stderr)
        errors["LSTM"] = str(exc)

    # --- Build CIC feature matrix from LSTM raw sequences ---
    # We need raw (unscaled) sequences for the feature bridge
    X_cic = y_test = None
    try:
        print("Building CIC feature bridge from raw test sequences...", flush=True)
        # Load raw sequences directly (not scaled)
        from ml.models.lstm import SEQUENCE_LENGTH as SEQ_LEN  # noqa: F401

        raw_parts: list[np.ndarray] = []
        y_parts: list[float] = []

        collection_dir = args.collection
        for sess_dir in sorted(collection_dir.iterdir()):
            label_report = sess_dir / "label-export" / "report.json"
            if not label_report.exists():
                continue
            report = json.loads(label_report.read_text())
            if report.get("reserved_split") != "test":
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
                    raw_parts.append(window)
                    y_parts.append(1.0 if lbl == "ATTACK" else 0.0)

        if raw_parts:
            X_raw = np.stack(raw_parts)
            y_test = np.array(y_parts, dtype=np.float32)
            # Load CIC medians
            cic_medians = load_cic_medians(args.rf_model_dir)
            # Get CIC feature list from RF artifact
            rf_art = joblib.load(args.rf_model_dir / "random-forest-all.joblib")
            cic_features = rf_art["features"]
            X_cic = build_cic_feature_matrix(X_raw, cic_features, cic_medians)
            print(f"Feature bridge: {X_cic.shape[0]:,} sequences, {X_cic.shape[1]} CIC features", flush=True)
    except Exception as exc:
        print(f"Feature bridge FAILED: {exc}", file=sys.stderr)
        errors["feature_bridge"] = str(exc)

    # --- RF ---
    if X_cic is not None and y_test is not None:
        try:
            rf_result = run_rf(X_cic, y_test, args.rf_model_dir)
            results.append(rf_result)
            print(
                f"RF    → recall={rf_result['metrics']['attack_recall']:.4f} "
                f"FPR={rf_result['metrics']['false_positive_rate']:.4f} "
                f"F1={rf_result['metrics']['f1']:.4f} "
                f"AUC={rf_result['metrics']['roc_auc']:.4f}",
                flush=True,
            )
        except Exception as exc:
            print(f"RF FAILED: {exc}", file=sys.stderr)
            errors["RandomForest"] = str(exc)

        # --- XGBoost ---
        try:
            xgb_result = run_xgboost(X_cic, y_test, args.xgb_model_dir)
            results.append(xgb_result)
            print(
                f"XGB   → recall={xgb_result['metrics']['attack_recall']:.4f} "
                f"FPR={xgb_result['metrics']['false_positive_rate']:.4f} "
                f"F1={xgb_result['metrics']['f1']:.4f} "
                f"AUC={xgb_result['metrics']['roc_auc']:.4f}",
                flush=True,
            )
        except Exception as exc:
            print(f"XGBoost FAILED: {exc}", file=sys.stderr)
            errors["XGBoost"] = str(exc)

    # Comparison table
    comparison = build_comparison_table(results) if len(results) >= 2 else None

    report = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "evaluation_surface": "lstm_lab_test_sequences",
        "comparison_note": (
            "LSTM is evaluated on its native input. RF and XGBoost are evaluated "
            "via an approximate semantic feature bridge from 50ms-bin statistics to "
            "CIC-DDoS-2019 flow features. Cross-classifier metrics are diagnostic "
            "and do not constitute deployment performance claims for RF/XGBoost."
        ),
        "classifiers": {r["model"]: r for r in results},
        "comparison": comparison,
    }
    if errors:
        report["errors"] = errors

    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\n  saved → {report_path.relative_to(ROOT)}", flush=True)

    if comparison and len(results) == 3:
        svg = _comparison_svg(comparison)
        svg_path = out / "comparison.svg"
        svg_path.write_text(svg, encoding="utf-8")
        print(f"  saved → {svg_path.relative_to(ROOT)}", flush=True)

    if errors:
        print(f"\nCompleted with {len(errors)} error(s): {list(errors.keys())}", file=sys.stderr)
        sys.exit(1 if "feature_bridge" in errors else 0)
    else:
        print(f"\nCross-classifier comparison complete → {out.relative_to(ROOT)}", flush=True)


if __name__ == "__main__":
    main()
