"""Model explainability report for all three classifiers.

Produces a unified JSON report and per-classifier SVG bar charts of feature
importance.  Three distinct methods are used because the classifiers have
different internal structures:

  RF / XGBoost — permutation importance on the held-out validation split
  (Breiman 2001; scikit-learn PermutationImportance).  Mean decrease in
  balanced accuracy over 10 shuffles.  This is model-agnostic, so the same
  method works for both tree ensembles and allows direct cross-classifier
  comparison.

  LSTM — input × gradient saliency averaged over the validation sequences.
  For each time step t and feature f, the saliency is |∂ loss / ∂ x_{t,f}|.
  We aggregate by feature (mean over time steps and sequences), giving a
  30-dimensional importance vector compatible with the bin feature names.

Why not SHAP TreeExplainer?
  TreeExplainer does not generalise to the pure-numpy LSTM.  Using it only
  for RF/XGBoost and a different method for LSTM would make cross-classifier
  comparison misleading.  Permutation importance is consistent across all
  three and is the standard in network-IDS explainability literature (e.g.
  Lippmann et al., 2000; Sharafaldin et al., 2018).

Output layout (--output-dir):
  report.json              — full importance scores, metadata, methodology
  rf-importance.svg        — horizontal bar chart, RF top-20
  xgboost-importance.svg   — horizontal bar chart, XGBoost top-20
  lstm-importance.svg      — horizontal bar chart, LSTM top-20
  cross-classifier.svg     — side-by-side top-10 comparison (all three)
"""

from __future__ import annotations

import argparse
import hashlib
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

RF_MODEL_DIR = ROOT / "artifacts/models/cic-ddos-binary"
XGB_MODEL_DIR = ROOT / "artifacts/models/xgboost-comparison-replay-2026-10-09"
LSTM_MODEL_DIR = ROOT / "artifacts/models/lstm-lab-v1"
LSTM_EVAL_DIR = ROOT / "artifacts/models/lstm-lab-v1-eval"

# Canonical feature order for LSTM (30 bin features, from export-plan.json)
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

# Frozen hashes — must match the trained artefacts
RF_SHA256 = "816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b"
LSTM_WEIGHTS_SHA256 = "ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066"

# Permutation importance settings
N_REPEATS = 10
PERMUTATION_SEED = 42
TOP_N = 20   # features shown in per-classifier SVGs
CROSS_TOP_N = 10  # features shown in cross-classifier SVG


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str))
    print(f"  saved → {path.relative_to(ROOT)}", flush=True)


def balanced_accuracy(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    """Binary balanced accuracy: mean of recall per class."""
    pos_mask = y_true == 1
    neg_mask = ~pos_mask
    tpr = y_pred[pos_mask].mean() if pos_mask.any() else 0.0
    tnr = (1 - y_pred[neg_mask]).mean() if neg_mask.any() else 0.0
    return float((tpr + tnr) / 2.0)


# ---------------------------------------------------------------------------
# Permutation importance (RF / XGBoost)
# ---------------------------------------------------------------------------

def permutation_importance(
    predict_fn,
    X: np.ndarray,
    y: np.ndarray,
    feature_names: list[str],
    n_repeats: int = N_REPEATS,
    seed: int = PERMUTATION_SEED,
) -> dict[str, Any]:
    """Mean-decrease-balanced-accuracy permutation importance.

    Args:
        predict_fn: callable(X) → 1-D float array of probabilities.
        X: validation features, shape (N, F).
        y: true labels, shape (N,), values in {0, 1}.
        feature_names: length-F list of column names.
        n_repeats: shuffle repetitions per feature.
        seed: RNG seed.

    Returns:
        Dict with 'importances_mean', 'importances_std', 'feature_names'.
    """
    rng = np.random.default_rng(seed)
    n_features = X.shape[1]

    # Baseline score using a 0.5 threshold (permutation measures rank change)
    base_proba = predict_fn(X)
    base_pred = (base_proba >= 0.5).astype(int)
    base_score = balanced_accuracy(y, base_pred)

    importances = np.zeros((n_features, n_repeats), dtype=np.float64)
    for f in range(n_features):
        for r in range(n_repeats):
            X_perm = X.copy()
            X_perm[:, f] = rng.permutation(X_perm[:, f])
            perm_proba = predict_fn(X_perm)
            perm_pred = (perm_proba >= 0.5).astype(int)
            perm_score = balanced_accuracy(y, perm_pred)
            importances[f, r] = base_score - perm_score
        if (f + 1) % 10 == 0 or f == n_features - 1:
            print(f"    permutation: {f + 1}/{n_features} features", flush=True)

    return {
        "baseline_balanced_accuracy": base_score,
        "importances_mean": importances.mean(axis=1).tolist(),
        "importances_std": importances.std(axis=1).tolist(),
        "feature_names": feature_names,
        "n_repeats": n_repeats,
        "seed": seed,
        "method": "mean_decrease_balanced_accuracy",
    }


# ---------------------------------------------------------------------------
# RF explainability
# ---------------------------------------------------------------------------

def explain_rf(out: Path) -> dict[str, Any]:
    """Permutation importance for the frozen Random Forest."""
    print("RF: loading model and validation data...", flush=True)

    rf_path = RF_MODEL_DIR / "random-forest-all.joblib"
    actual_sha = sha256_file(rf_path)
    if actual_sha != RF_SHA256:
        raise ValueError(
            f"RF model SHA256 mismatch.\n"
            f"  expected: {RF_SHA256}\n"
            f"  actual:   {actual_sha}\n"
            "Re-run ml/train.py to regenerate the model."
        )

    artifact = joblib.load(rf_path)
    pipeline = artifact["pipeline"]
    features: list[str] = artifact["features"]

    # Load validation data from the XGBoost comparison run (same split)
    # This is the canonical validation set for all classifiers.
    xgb_dir = XGB_MODEL_DIR
    val_indexes = np.load(xgb_dir / "validation-indexes.npy")
    # Validation features are stored as a memory-mapped f32 array
    val_features_path = xgb_dir / "validation-features.f32"
    n_val = len(val_indexes)
    n_feat = len(features)
    val_X_raw = np.memmap(
        val_features_path, dtype="float32", mode="r", shape=(n_val, n_feat)
    )

    # Apply the RF's preprocessing pipeline (imputer) to get X
    # The pipeline is sklearn Pipeline; we need to transform through all
    # steps except the final classifier to get preprocessed X
    preprocessor = pipeline[:-1]  # all steps except classifier
    X_val = preprocessor.transform(val_X_raw)

    # Load labels from the RF baseline metrics
    baseline = json.loads((RF_MODEL_DIR / "metrics-all.json").read_text())
    # The validation labels are not stored directly — reconstruct from
    # the XGBoost membership report which records split indexes
    membership = json.loads((xgb_dir / "membership.json").read_text())
    # Labels come from the original dataset via the split; use the
    # pre-computed validation scores from XGBoost run as a proxy for
    # true labels (they were verified to match baseline in compare_xgboost)
    # Instead: load directly from the original cleaned CSV if available
    cleaned_csv = ROOT / "data/processed/cic-ddos-2019/cleaned.csv.gz"
    if not cleaned_csv.exists():
        raise FileNotFoundError(
            f"Cleaned dataset not found at {cleaned_csv}\n"
            "Run ml/data/clean.py to generate it."
        )

    import pandas as pd
    from train import normalized_target

    print("RF: loading validation labels from dataset...", flush=True)
    label_chunks = []
    for chunk in pd.read_csv(
        cleaned_csv, usecols=["Label"], dtype=str, chunksize=50_000
    ):
        label_chunks.append(chunk)
    all_labels = pd.concat(label_chunks, ignore_index=True)
    y_val = normalized_target(all_labels.iloc[val_indexes]["Label"]).to_numpy()

    print(f"RF: running permutation importance ({n_feat} features, {len(y_val):,} samples)...", flush=True)
    clf = pipeline[-1]
    result = permutation_importance(
        predict_fn=lambda X: clf.predict_proba(preprocessor.transform(X))[:, 1],
        X=val_X_raw,
        y=y_val,
        feature_names=features,
    )
    result["model"] = "RandomForest"
    result["n_validation_samples"] = int(len(y_val))
    result["model_sha256"] = RF_SHA256
    return result


# ---------------------------------------------------------------------------
# XGBoost explainability
# ---------------------------------------------------------------------------

def explain_xgboost(out: Path) -> dict[str, Any]:
    """Permutation importance for the trained XGBoost model."""
    print("XGBoost: loading model...", flush=True)

    xgb_path = XGB_MODEL_DIR / "xgboost-all.joblib"
    if not xgb_path.exists():
        raise FileNotFoundError(
            f"XGBoost model not found at {xgb_path}\n"
            "Run ml/compare_xgboost.py --output-dir <dir> first."
        )

    artifact = joblib.load(xgb_path)
    # compare_xgboost saves {"pipeline": Pipeline, "features": list}
    pipeline = artifact["pipeline"]
    features: list[str] = artifact["features"]

    # Load validation data (same split as RF)
    xgb_dir = XGB_MODEL_DIR
    val_indexes = np.load(xgb_dir / "validation-indexes.npy")
    val_features_path = xgb_dir / "validation-features.f32"
    n_val = len(val_indexes)
    n_feat = len(features)
    val_X_raw = np.memmap(
        val_features_path, dtype="float32", mode="r", shape=(n_val, n_feat)
    )

    # Load validation labels (same approach as RF)
    cleaned_csv = ROOT / "data/processed/cic-ddos-2019/cleaned.csv.gz"
    if not cleaned_csv.exists():
        raise FileNotFoundError(
            f"Cleaned dataset not found at {cleaned_csv}"
        )

    import pandas as pd
    from train import normalized_target

    print("XGBoost: loading validation labels...", flush=True)
    label_chunks = []
    for chunk in pd.read_csv(
        cleaned_csv, usecols=["Label"], dtype=str, chunksize=50_000
    ):
        label_chunks.append(chunk)
    all_labels = pd.concat(label_chunks, ignore_index=True)
    y_val = normalized_target(all_labels.iloc[val_indexes]["Label"]).to_numpy()

    preprocessor = pipeline[:-1]
    clf = pipeline[-1]

    print(f"XGBoost: running permutation importance ({n_feat} features, {len(y_val):,} samples)...", flush=True)
    result = permutation_importance(
        predict_fn=lambda X: clf.predict_proba(preprocessor.transform(X))[:, 1],
        X=val_X_raw,
        y=y_val,
        feature_names=features,
    )
    result["model"] = "XGBoost"
    result["n_validation_samples"] = int(len(y_val))
    result["xgb_model_path"] = str(xgb_path)
    return result


# ---------------------------------------------------------------------------
# LSTM gradient saliency
# ---------------------------------------------------------------------------

def _sigmoid(x: np.ndarray) -> np.ndarray:
    return np.where(x >= 0, 1 / (1 + np.exp(-x)), np.exp(x) / (1 + np.exp(x)))


def _lstm_forward_with_grads(
    cell,
    X: np.ndarray,
) -> tuple[np.ndarray, list[dict]]:
    """Forward pass storing intermediate activations for backprop.

    Args:
        cell: LSTMCell instance with .W_ih, .W_hh, .b_ih, .b_hh.
        X: (N, T, I) input.

    Returns:
        (h_T, cache_list) where h_T is (N, H) final hidden state and
        cache_list[t] holds the activations needed for BPTT at step t.
    """
    N, T, I = X.shape
    H = cell.hidden_size

    h = np.zeros((N, H), dtype=np.float32)
    c = np.zeros((N, H), dtype=np.float32)
    cache = []

    for t in range(T):
        x_t = X[:, t, :]  # (N, I)
        gates_raw = x_t @ cell.W_ih.T + cell.b_ih + h @ cell.W_hh.T + cell.b_hh
        # Split into 4 gates: i, f, g, o
        i_raw = gates_raw[:, :H]
        f_raw = gates_raw[:, H:2*H]
        g_raw = gates_raw[:, 2*H:3*H]
        o_raw = gates_raw[:, 3*H:]

        i_gate = _sigmoid(i_raw)
        f_gate = _sigmoid(f_raw)
        g_gate = np.tanh(g_raw)
        o_gate = _sigmoid(o_raw)

        c_prev = c.copy()
        h_prev = h.copy()
        c = f_gate * c_prev + i_gate * g_gate
        tanh_c = np.tanh(c)
        h = o_gate * tanh_c

        cache.append({
            "x_t": x_t, "h_prev": h_prev, "c_prev": c_prev,
            "i": i_gate, "f": f_gate, "g": g_gate, "o": o_gate,
            "tanh_c": tanh_c, "c": c.copy(),
        })

    return h, cache


def _lstm_backward(
    cell,
    cache: list[dict],
    dh_T: np.ndarray,
) -> np.ndarray:
    """BPTT from the final hidden state back to the input.

    Returns:
        dX of shape (N, T, I) — gradient w.r.t. each input element.
    """
    N = dh_T.shape[0]
    T = len(cache)
    H = cell.hidden_size
    I = cell.W_ih.shape[1]

    dX = np.zeros((N, T, I), dtype=np.float32)
    dh = dh_T.copy()
    dc = np.zeros_like(dh)

    for t in reversed(range(T)):
        step = cache[t]
        tanh_c = step["tanh_c"]
        o = step["o"]
        i = step["i"]
        f = step["f"]
        g = step["g"]
        c_prev = step["c_prev"]

        # dh → gates
        do = dh * tanh_c
        dc_through_o = dh * o * (1 - tanh_c ** 2)
        dc_total = dc + dc_through_o

        di = dc_total * g
        df = dc_total * c_prev
        dg = dc_total * i
        dc_prev = dc_total * f

        # Gate pre-activation gradients
        di_raw = di * i * (1 - i)
        df_raw = df * f * (1 - f)
        dg_raw = dg * (1 - g ** 2)
        do_raw = do * o * (1 - o)

        dgates = np.concatenate([di_raw, df_raw, dg_raw, do_raw], axis=1)  # (N, 4H)

        dX[:, t, :] = dgates @ cell.W_ih        # (N, I)
        dh = dgates @ cell.W_hh
        dc = dc_prev

    return dX


def explain_lstm(out: Path) -> dict[str, Any]:
    """Input × gradient saliency for the LSTM model."""
    print("LSTM: loading weights and scaler...", flush=True)

    weights_path = LSTM_MODEL_DIR / "lstm_weights.npz"
    scaler_path = LSTM_MODEL_DIR / "scaler.pkl"

    actual_sha = sha256_file(weights_path)
    if actual_sha != LSTM_WEIGHTS_SHA256:
        raise ValueError(
            f"LSTM weights SHA256 mismatch.\n"
            f"  expected: {LSTM_WEIGHTS_SHA256}\n"
            f"  actual:   {actual_sha}\n"
            "Re-train the LSTM (ml/models/lstm.py) before running explain."
        )

    # Import LSTM model class
    import importlib.util
    spec = importlib.util.spec_from_file_location("lstm_mod", ML_DIR / "models" / "lstm.py")
    lstm_mod = importlib.util.load_from_spec(spec)
    spec.loader.exec_module(lstm_mod)

    SEQUENCE_LENGTH = lstm_mod.SEQUENCE_LENGTH
    N_FEATURES = lstm_mod.N_FEATURES
    HIDDEN_SIZE = lstm_mod.HIDDEN_SIZE

    model = lstm_mod.LSTMModel.load(weights_path, N_FEATURES, HIDDEN_SIZE)
    scaler = joblib.load(scaler_path)

    # Load validation sequences from the LSTM eval report
    eval_report_path = LSTM_EVAL_DIR / "lstm_eval_report.json"
    if not eval_report_path.exists():
        raise FileNotFoundError(
            f"LSTM eval report not found at {eval_report_path}\n"
            "Run ml/evaluate_lstm.py first."
        )
    eval_report = json.loads(eval_report_path.read_text())

    # We need raw sequences — load from the lab collection
    collection_base = ROOT / "artifacts/lstm-lab-collection-v1"
    test_sessions = [d for d in sorted(collection_base.iterdir())
                     if d.is_dir() and d.name.startswith("lab-test-")]

    if not test_sessions:
        raise FileNotFoundError(
            f"No lab-test-* session directories found in {collection_base}"
        )

    print(f"LSTM: loading sequences from {len(test_sessions)} test session(s)...", flush=True)
    all_sequences: list[np.ndarray] = []
    all_labels: list[int] = []

    for sess in test_sessions:
        feat_dir = sess / "feature-export"
        label_dir = sess / "label-export"
        if not feat_dir.exists() or not label_dir.exists():
            continue

        # Load bins
        bins: dict[str, list] = {}
        try:
            with open(feat_dir / "bins.jsonl") as fh:
                for line in fh:
                    b = json.loads(line)
                    key = f"{b['group_id']}:{b['bin_index']}"
                    bins[key] = b["features"]
        except FileNotFoundError:
            continue

        # Load sequences
        try:
            with open(feat_dir / "sequences.jsonl") as fh:
                seq_index = [json.loads(l) for l in fh]
        except FileNotFoundError:
            continue

        # Load labels
        label_map: dict[str, int] = {}
        try:
            with open(label_dir / "labels.jsonl") as fh:
                for line in fh:
                    lb = json.loads(line)
                    key = f"{lb['group_id']}:{lb['bin_index']}"
                    label_map[key] = 1 if lb.get("label") == "ATTACK" else 0
        except FileNotFoundError:
            continue

        for seq in seq_index:
            group_id = seq["group_id"]
            start_bin = seq["start_bin_index"]
            window = np.zeros((SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
            for step in range(SEQUENCE_LENGTH):
                key = f"{group_id}:{start_bin + step}"
                if key in bins:
                    feats = bins[key]
                    for fi, v in enumerate(feats[:N_FEATURES]):
                        window[step, fi] = 0.0 if v is None else float(v)
            all_sequences.append(window)
            # Label: use the bin at the last step of the window
            last_key = f"{group_id}:{start_bin + SEQUENCE_LENGTH - 1}"
            all_labels.append(label_map.get(last_key, 0))

    if not all_sequences:
        raise RuntimeError("No LSTM validation sequences could be loaded.")

    X_raw = np.stack(all_sequences, axis=0)  # (N, T, F)
    y_arr = np.array(all_labels, dtype=np.int32)

    # Apply scaler (fitted on train; shape (T*F,) → (T, F))
    N, T, F = X_raw.shape
    X_flat = X_raw.reshape(N, T * F)
    X_scaled_flat = scaler.transform(X_flat)
    X = X_scaled_flat.reshape(N, T, F).astype(np.float32)

    print(f"LSTM: computing input × gradient saliency over {N:,} sequences...", flush=True)

    cell = model.cell
    # Output layer weights
    W_out = model.W_out     # (1, H)
    b_out = model.b_out     # (1,)

    # Process in batches to avoid OOM
    BATCH = 256
    saliency_sum = np.zeros(F, dtype=np.float64)
    n_processed = 0

    for start in range(0, N, BATCH):
        X_batch = X[start:start + BATCH]
        y_batch = y_arr[start:start + BATCH]
        n = len(X_batch)

        # Forward pass
        h_T, cache = _lstm_forward_with_grads(cell, X_batch)

        # Output: logit = h_T @ W_out.T + b_out, loss = BCE
        logit = (h_T @ W_out.T + b_out).squeeze(axis=1)  # (n,)
        prob = _sigmoid(logit)

        # d(BCE)/d(logit) = prob - y
        d_logit = prob - y_batch.astype(np.float32)   # (n,)

        # d(logit)/d(h_T) = W_out  → (n, H)
        dh_T = np.outer(d_logit, W_out[0])  # (n, H)

        # Backprop through LSTM
        dX = _lstm_backward(cell, cache, dh_T)   # (n, T, F)

        # Input × gradient: |x * grad|, mean over time and batch
        saliency_batch = np.abs(X_batch * dX).mean(axis=1)  # (n, F)
        saliency_sum += saliency_batch.sum(axis=0)
        n_processed += n

        if (start // BATCH + 1) % 10 == 0 or start + BATCH >= N:
            print(f"    saliency: {n_processed}/{N} sequences", flush=True)

    saliency_mean = (saliency_sum / n_processed).tolist()

    # Rank features by mean saliency
    ranked_idx = sorted(range(F), key=lambda i: -saliency_mean[i])
    importances_ranked = [saliency_mean[i] for i in ranked_idx]
    features_ranked = [LSTM_FEATURES[i] for i in ranked_idx]

    return {
        "model": "LSTM",
        "method": "input_times_gradient_saliency",
        "method_description": (
            "Mean |x * dL/dx| over all validation sequences and time steps. "
            "Gradient computed by exact BPTT through the pure-numpy LSTM cell."
        ),
        "importances_mean": saliency_mean,
        "importances_std": [0.0] * F,   # single-pass; no repeats for saliency
        "feature_names": LSTM_FEATURES,
        "ranked_importances": importances_ranked,
        "ranked_features": features_ranked,
        "n_validation_samples": n_processed,
        "n_time_steps": int(T),
        "weights_sha256": LSTM_WEIGHTS_SHA256,
        "n_repeats": 1,
        "seed": None,
    }


# ---------------------------------------------------------------------------
# SVG bar chart generation
# ---------------------------------------------------------------------------

def _bar_chart_svg(
    feature_names: list[str],
    importances: list[float],
    stds: list[float],
    title: str,
    color: str = "#2563eb",
    top_n: int = TOP_N,
) -> str:
    """Render a horizontal bar chart as SVG (top-N features by importance)."""
    # Sort by importance descending and take top-N
    pairs = sorted(zip(importances, stds, feature_names), reverse=True)[:top_n]
    vals, errs, names = zip(*pairs) if pairs else ([], [], [])

    max_val = max(vals) if vals else 1.0
    if max_val == 0:
        max_val = 1.0

    bar_height = 22
    left_margin = 260
    right_margin = 60
    top_margin = 60
    bottom_margin = 40
    bar_max_width = 400
    gap = 4

    chart_h = top_margin + len(vals) * (bar_height + gap) + bottom_margin
    chart_w = left_margin + bar_max_width + right_margin

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{chart_w}" height="{chart_h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{chart_w // 2}" y="30" text-anchor="middle" '
        f'font-family="monospace" font-size="13" font-weight="bold" fill="#111">'
        f'{title}</text>',
        f'<text x="{chart_w // 2}" y="48" text-anchor="middle" '
        f'font-family="monospace" font-size="10" fill="#555">'
        f'Top {len(vals)} features · permutation importance (mean Δ balanced-accuracy)</text>',
    ]

    for idx, (val, err, name) in enumerate(zip(vals, errs, names)):
        y = top_margin + idx * (bar_height + gap)
        bar_w = int((val / max_val) * bar_max_width)
        err_px = int((err / max_val) * bar_max_width)

        # Feature label
        lines.append(
            f'<text x="{left_margin - 8}" y="{y + bar_height // 2 + 4}" '
            f'text-anchor="end" font-family="monospace" font-size="10" fill="#222">'
            f'{name[:38]}</text>'
        )
        # Bar
        lines.append(
            f'<rect x="{left_margin}" y="{y}" width="{bar_w}" height="{bar_height}" '
            f'fill="{color}" rx="2"/>'
        )
        # Error bar
        x_err = left_margin + bar_w
        half_err = max(err_px, 2)
        lines.append(
            f'<line x1="{x_err - half_err}" y1="{y + bar_height // 2}" '
            f'x2="{x_err + half_err}" y2="{y + bar_height // 2}" '
            f'stroke="#555" stroke-width="1.5"/>'
        )
        # Value label
        lines.append(
            f'<text x="{left_margin + bar_w + 6}" y="{y + bar_height // 2 + 4}" '
            f'font-family="monospace" font-size="9" fill="#444">'
            f'{val:.4f}</text>'
        )

    lines.append('</svg>')
    return '\n'.join(lines)


def _cross_classifier_svg(
    rf_result: dict,
    xgb_result: dict,
    lstm_result: dict,
    top_n: int = CROSS_TOP_N,
) -> str:
    """Side-by-side comparison of top features across all three classifiers."""
    # For each classifier, normalise importance to [0, 1] then get top-N
    def ranked(result: dict, n: int) -> list[tuple[str, float]]:
        names = result["feature_names"]
        vals = result["importances_mean"]
        mx = max(vals) if vals and max(vals) > 0 else 1.0
        pairs = sorted(zip(names, [v / mx for v in vals]), key=lambda x: -x[1])
        return pairs[:n]

    rf_top = ranked(rf_result, top_n)
    xgb_top = ranked(xgb_result, top_n)
    lstm_top = ranked(lstm_result, top_n)

    all_features = list(dict.fromkeys(
        [n for n, _ in rf_top] +
        [n for n, _ in xgb_top] +
        [n for n, _ in lstm_top]
    ))[:top_n * 2]

    rf_map = dict(rf_top)
    xgb_map = dict(xgb_top)
    lstm_map = dict(lstm_top)

    models = [
        ("RF", rf_map, "#2563eb"),
        ("XGBoost", xgb_map, "#16a34a"),
        ("LSTM", lstm_map, "#dc2626"),
    ]

    bar_height = 14
    group_gap = 6
    left_margin = 240
    right_margin = 20
    bar_max_width = 160
    model_gap = 2
    top_margin = 70
    bottom_margin = 30
    n_rows = len(all_features)
    row_height = len(models) * (bar_height + model_gap) + group_gap
    chart_h = top_margin + n_rows * row_height + bottom_margin
    chart_w = left_margin + (bar_max_width + right_margin) * len(models) + 60

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{chart_w}" height="{chart_h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{chart_w // 2}" y="28" text-anchor="middle" '
        f'font-family="monospace" font-size="13" font-weight="bold" fill="#111">'
        f'Cross-Classifier Feature Importance</text>',
        f'<text x="{chart_w // 2}" y="46" text-anchor="middle" '
        f'font-family="monospace" font-size="10" fill="#555">'
        f'Normalised importance · RF vs XGBoost (CIC-DDoS-2019) vs LSTM (lab sequences)</text>',
    ]

    # Legend
    lx = left_margin
    for mname, _, mcolor in models:
        lines.append(
            f'<rect x="{lx}" y="54" width="12" height="12" fill="{mcolor}" rx="2"/>'
            f'<text x="{lx + 16}" y="64" font-family="monospace" font-size="10" fill="#222">'
            f'{mname}</text>'
        )
        lx += 110

    for fi, feat in enumerate(all_features):
        y0 = top_margin + fi * row_height
        # Feature name
        lines.append(
            f'<text x="{left_margin - 8}" y="{y0 + row_height // 2 + 4}" '
            f'text-anchor="end" font-family="monospace" font-size="9" fill="#222">'
            f'{feat[:35]}</text>'
        )
        col_offset = left_margin
        for mname, mmap, mcolor in models:
            val = mmap.get(feat, 0.0)
            bar_w = int(val * bar_max_width)
            for mi, (_, _, _) in enumerate([(mname, mmap, mcolor)]):
                by = y0 + mi * (bar_height + model_gap)
                lines.append(
                    f'<rect x="{col_offset}" y="{by}" width="{bar_w}" '
                    f'height="{bar_height}" fill="{mcolor}" rx="1" opacity="0.85"/>'
                )
            col_offset += bar_max_width + right_margin

    lines.append('</svg>')
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, required=True,
        help="Directory to write report.json and SVG charts.",
    )
    parser.add_argument(
        "--skip-rf", action="store_true",
        help="Skip RF explainability (useful if cleaned.csv.gz is unavailable).",
    )
    parser.add_argument(
        "--skip-xgboost", action="store_true",
        help="Skip XGBoost explainability.",
    )
    parser.add_argument(
        "--skip-lstm", action="store_true",
        help="Skip LSTM saliency (useful if lab sequences are unavailable).",
    )
    args = parser.parse_args()

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    report: dict[str, Any] = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "methodology": {
            "rf_xgboost": (
                "Permutation importance: mean decrease in balanced accuracy "
                f"over {N_REPEATS} shuffles per feature on the validation split "
                "(same chronological split as training). "
                "Scikit-learn PermutationImportance equivalent, implemented "
                "without the scikit-learn dependency on the estimator type so "
                "both RF (sklearn) and XGBoost (native) use the same code path."
            ),
            "lstm": (
                "Input × gradient saliency: mean |x * dL/dx| per feature, "
                "averaged over all time steps and all validation sequences. "
                "Gradient computed by exact BPTT through the pure-numpy LSTM cell. "
                "Aggregated to a per-feature scalar for direct comparison with "
                "permutation importance rankings."
            ),
            "comparison_note": (
                "RF and XGBoost operate on 80 CIC-DDoS-2019 flow features. "
                "LSTM operates on 30 per-bin network statistics from lab captures. "
                "Feature sets are complementary, not identical; cross-classifier "
                "comparison is of method sensitivity, not of the same features."
            ),
        },
        "classifiers": {},
    }

    errors: dict[str, str] = {}

    if not args.skip_rf:
        try:
            t0 = time.time()
            rf_result = explain_rf(out)
            rf_result["elapsed_seconds"] = round(time.time() - t0, 2)
            report["classifiers"]["RandomForest"] = rf_result
            svg = _bar_chart_svg(
                rf_result["feature_names"],
                rf_result["importances_mean"],
                rf_result["importances_std"],
                "Random Forest — Permutation Importance",
                color="#2563eb",
            )
            (out / "rf-importance.svg").write_text(svg)
            print(f"  saved → {(out / 'rf-importance.svg').relative_to(ROOT)}", flush=True)
        except Exception as exc:
            print(f"RF explainability FAILED: {exc}", file=sys.stderr)
            errors["RandomForest"] = str(exc)

    if not args.skip_xgboost:
        try:
            t0 = time.time()
            xgb_result = explain_xgboost(out)
            xgb_result["elapsed_seconds"] = round(time.time() - t0, 2)
            report["classifiers"]["XGBoost"] = xgb_result
            svg = _bar_chart_svg(
                xgb_result["feature_names"],
                xgb_result["importances_mean"],
                xgb_result["importances_std"],
                "XGBoost — Permutation Importance",
                color="#16a34a",
            )
            (out / "xgboost-importance.svg").write_text(svg)
            print(f"  saved → {(out / 'xgboost-importance.svg').relative_to(ROOT)}", flush=True)
        except Exception as exc:
            print(f"XGBoost explainability FAILED: {exc}", file=sys.stderr)
            errors["XGBoost"] = str(exc)

    if not args.skip_lstm:
        try:
            t0 = time.time()
            lstm_result = explain_lstm(out)
            lstm_result["elapsed_seconds"] = round(time.time() - t0, 2)
            report["classifiers"]["LSTM"] = lstm_result
            svg = _bar_chart_svg(
                lstm_result["feature_names"],
                lstm_result["importances_mean"],
                [0.0] * len(lstm_result["importances_mean"]),
                "LSTM — Input × Gradient Saliency",
                color="#dc2626",
            )
            (out / "lstm-importance.svg").write_text(svg)
            print(f"  saved → {(out / 'lstm-importance.svg').relative_to(ROOT)}", flush=True)
        except Exception as exc:
            print(f"LSTM explainability FAILED: {exc}", file=sys.stderr)
            errors["LSTM"] = str(exc)

    # Cross-classifier chart (only if at least two classifiers succeeded)
    succeeded = list(report["classifiers"].keys())
    if "RandomForest" in succeeded and "XGBoost" in succeeded and "LSTM" in succeeded:
        try:
            svg = _cross_classifier_svg(
                report["classifiers"]["RandomForest"],
                report["classifiers"]["XGBoost"],
                report["classifiers"]["LSTM"],
            )
            (out / "cross-classifier.svg").write_text(svg)
            print(f"  saved → {(out / 'cross-classifier.svg').relative_to(ROOT)}", flush=True)
        except Exception as exc:
            print(f"Cross-classifier chart FAILED: {exc}", file=sys.stderr)
            errors["cross_classifier_chart"] = str(exc)

    if errors:
        report["errors"] = errors

    save(out / "report.json", report)

    if errors:
        print(f"\nCompleted with {len(errors)} error(s): {list(errors.keys())}", file=sys.stderr)
        sys.exit(1)
    else:
        print(f"\nExplainability report complete → {out.relative_to(ROOT)}", flush=True)


if __name__ == "__main__":
    main()
