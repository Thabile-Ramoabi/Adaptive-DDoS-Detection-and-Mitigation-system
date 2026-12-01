"""Online update experiment — post-drift response protocol (O5).

This module implements the *experiment* layer on top of the drift
detection system: given a stream that has drifted, what update
strategies are available and how much do they recover detection
performance?

Three strategies are evaluated
--------------------------------
1. ``threshold_recalibration``
   After drift is flagged, re-select the XGBoost or RF decision
   threshold using a fresh window of recent data.  Does NOT retrain.
   Fast; legal under ADR-007 (threshold selection, not model training).
   Only legal on data received AFTER the drift signal — never on the
   original test partition.

2. ``feature_scaler_update``
   Re-fit the StandardScaler on recent data and replay inference.
   The frozen model weights are unchanged; only the pre-processing
   layer is updated.  Legal under ADR-007.

3. ``no_update_baseline``
   Run inference without any adaptation after drift.  Provides the
   lower-bound recall degradation baseline for comparison.

ADR-007 enforcement
-------------------
This module explicitly prohibits model retraining and test-set
threshold re-selection.  The ``update_model_weights`` function raises
``NotImplementedError`` unconditionally so that callers cannot
accidentally trigger a retraining step.

Usage (programmatic)
--------------------
    from ml.drift.online_update import run_update_experiment

    result = run_update_experiment(
        windows_pre=windows_before_drift,   # shape (N_pre, T, F)
        labels_pre=labels_before_drift,
        windows_post=windows_after_drift,   # shape (N_post, T, F)
        labels_post=labels_after_drift,
        predict_fn=lambda X: pipeline.predict_proba(X)[:, 1],
        frozen_threshold=0.005002391524612904,
    )
    print(result)

Usage (CLI)
-----------
    python -m ml.drift.online_update \\
        --windows-pre   path/to/pre_windows.npy \\
        --labels-pre    path/to/pre_labels.npy \\
        --windows-post  path/to/post_windows.npy \\
        --labels-post   path/to/post_labels.npy \\
        --scores-pre    path/to/pre_scores.npy \\
        --scores-post   path/to/post_scores.npy \\
        --frozen-threshold 0.005002391524612904 \\
        --output-dir    artifacts/drift/update-experiment-01
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Callable

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml"))


# ---------------------------------------------------------------------------
# ADR-007 guard
# ---------------------------------------------------------------------------

def update_model_weights(*args, **kwargs) -> None:  # type: ignore[return]
    """Intentionally disabled — model retraining violates ADR-007.

    This function exists as a named symbol so callers that accidentally
    import it get a clear error rather than a silent no-op.
    """
    raise NotImplementedError(
        "update_model_weights() is prohibited by ADR-007 (frozen independent "
        "evaluation gate).  To improve detection performance after drift, use "
        "threshold_recalibration() or feature_scaler_update() instead."
    )


# ---------------------------------------------------------------------------
# Helper metrics
# ---------------------------------------------------------------------------

def _compute_recall_fpr(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> dict:
    preds = (scores >= threshold).astype(int)
    tp = int(((preds == 1) & (y_true == 1)).sum())
    fn = int(((preds == 0) & (y_true == 1)).sum())
    fp = int(((preds == 1) & (y_true == 0)).sum())
    tn = int(((preds == 0) & (y_true == 0)).sum())
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "recall": round(recall, 6),
        "fpr": round(fpr, 6),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "threshold": threshold,
    }


def _select_threshold_on_data(
    y: np.ndarray,
    scores: np.ndarray,
    max_fpr: float = 0.01,
) -> float:
    """Select threshold on SUPPLIED data under FPR constraint.

    This is ONLY legal when called on post-drift data (not the original
    test partition).  Callers must enforce this — this function does not
    know the provenance of its inputs.
    """
    thresholds = np.unique(scores)[::-1]
    best = float(thresholds[-1]) if len(thresholds) > 0 else 0.5
    for t in thresholds:
        preds = (scores >= t).astype(int)
        fp = int(((preds == 1) & (y == 0)).sum())
        tn = int(((preds == 0) & (y == 0)).sum())
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        if fpr <= max_fpr:
            best = float(t)
            break
    return best


# ---------------------------------------------------------------------------
# Strategy implementations
# ---------------------------------------------------------------------------

def no_update_baseline(
    scores_pre: np.ndarray,
    labels_pre: np.ndarray,
    scores_post: np.ndarray,
    labels_post: np.ndarray,
    frozen_threshold: float,
) -> dict:
    """Baseline: apply the frozen threshold to both pre- and post-drift data.

    Returns metrics for both partitions so the recall degradation due to
    drift can be measured without any adaptation.
    """
    return {
        "strategy": "no_update_baseline",
        "pre_drift": _compute_recall_fpr(labels_pre, scores_pre, frozen_threshold),
        "post_drift": _compute_recall_fpr(labels_post, scores_post, frozen_threshold),
    }


def threshold_recalibration(
    scores_pre: np.ndarray,
    labels_pre: np.ndarray,
    scores_post: np.ndarray,
    labels_post: np.ndarray,
    frozen_threshold: float,
    max_fpr: float = 0.01,
) -> dict:
    """Recalibrate threshold on a recent window of post-drift data.

    The new threshold is selected on the first half of the post-drift
    window (calibration split), then evaluated on the second half
    (evaluation split).  This avoids using the same data for both
    threshold selection and evaluation.

    Legal under ADR-007: threshold selection on new data, not retraining.
    """
    n_post = len(scores_post)
    cal_n = max(1, n_post // 2)
    scores_cal, labels_cal = scores_post[:cal_n], labels_post[:cal_n]
    scores_eval, labels_eval = scores_post[cal_n:], labels_post[cal_n:]

    if len(scores_eval) == 0:
        # Not enough post-drift data for a split — evaluate on full set
        scores_eval, labels_eval = scores_post, labels_post

    new_threshold = _select_threshold_on_data(labels_cal, scores_cal, max_fpr)

    return {
        "strategy": "threshold_recalibration",
        "note": (
            "Threshold re-selected on first half of post-drift window "
            "(calibration split), evaluated on second half."
        ),
        "pre_drift_frozen": _compute_recall_fpr(labels_pre, scores_pre, frozen_threshold),
        "post_drift_frozen": _compute_recall_fpr(labels_post, scores_post, frozen_threshold),
        "post_drift_recalibrated": _compute_recall_fpr(labels_eval, scores_eval, new_threshold),
        "recalibrated_threshold": new_threshold,
        "calibration_n": cal_n,
        "evaluation_n": len(scores_eval),
    }


def feature_scaler_update(
    windows_pre: np.ndarray,
    labels_pre: np.ndarray,
    windows_post: np.ndarray,
    labels_post: np.ndarray,
    predict_fn: Callable[[np.ndarray], np.ndarray],
    frozen_threshold: float,
    max_fpr: float = 0.01,
) -> dict:
    """Re-fit feature scaler on post-drift data; evaluate with frozen model.

    Uses scikit-learn StandardScaler.  The model weights are NOT changed.
    Windows are assumed to be (N, T, F); only the last time step is scaled
    for the CIC feature bridge path.  For LSTM inference the full tensor
    is scaled per-feature across the N×T axis.

    Legal under ADR-007: pre-processing update only.
    """
    try:
        from sklearn.preprocessing import StandardScaler
    except ImportError:
        return {
            "strategy": "feature_scaler_update",
            "error": "scikit-learn not available; cannot fit StandardScaler.",
        }

    n_post = len(windows_post)
    cal_n = max(1, n_post // 2)

    # Fit scaler on first half of post-drift data
    W_cal = windows_post[:cal_n]
    W_eval = windows_post[cal_n:] if n_post > 1 else windows_post
    L_eval = labels_post[cal_n:] if n_post > 1 else labels_post

    # Flatten time dimension for scaling: (N*T, F) → fit → (N, T, F)
    orig_shape = W_cal.shape
    if W_cal.ndim == 3:
        N, T, F = orig_shape
        scaler = StandardScaler().fit(W_cal.reshape(N * T, F))
        W_eval_scaled = scaler.transform(
            W_eval.reshape(-1, F)
        ).reshape(W_eval.shape)
    else:
        scaler = StandardScaler().fit(W_cal)
        W_eval_scaled = scaler.transform(W_eval)

    # Scores with updated scaler
    scores_post_scaled = predict_fn(W_eval_scaled)
    # Scores without update (baseline comparison)
    scores_post_raw = predict_fn(W_eval)
    scores_pre = predict_fn(windows_pre)

    # Threshold recalibration on scaled calibration set
    scores_cal_scaled = predict_fn(scaler.transform(
        W_cal.reshape(-1, orig_shape[-1])
    ).reshape(W_cal.shape))
    new_threshold = _select_threshold_on_data(labels_post[:cal_n], scores_cal_scaled, max_fpr)

    return {
        "strategy": "feature_scaler_update",
        "note": (
            "StandardScaler re-fitted on first half of post-drift window. "
            "Threshold re-selected on same calibration set. "
            "Frozen model weights unchanged."
        ),
        "pre_drift": _compute_recall_fpr(labels_pre, scores_pre, frozen_threshold),
        "post_drift_no_update": _compute_recall_fpr(L_eval, scores_post_raw, frozen_threshold),
        "post_drift_updated": _compute_recall_fpr(L_eval, scores_post_scaled, new_threshold),
        "recalibrated_threshold": new_threshold,
        "calibration_n": cal_n,
        "evaluation_n": len(W_eval),
    }


# ---------------------------------------------------------------------------
# Experiment runner
# ---------------------------------------------------------------------------

def run_update_experiment(
    windows_pre: np.ndarray,
    labels_pre: np.ndarray,
    windows_post: np.ndarray,
    labels_post: np.ndarray,
    predict_fn: Callable[[np.ndarray], np.ndarray] | None = None,
    scores_pre: np.ndarray | None = None,
    scores_post: np.ndarray | None = None,
    frozen_threshold: float = 0.005002391524612904,
    max_fpr: float = 0.01,
) -> dict:
    """Run all three update strategies and return a combined report.

    Either ``predict_fn`` or ``scores_pre``/``scores_post`` must be provided.
    If ``predict_fn`` is given, scores are computed from windows.
    If pre-computed scores are given, ``predict_fn`` is used only for the
    ``feature_scaler_update`` strategy (which rescales the windows first).
    """
    if scores_pre is None and predict_fn is not None:
        scores_pre = predict_fn(windows_pre)
    if scores_post is None and predict_fn is not None:
        scores_post = predict_fn(windows_post)
    if scores_pre is None or scores_post is None:
        raise ValueError(
            "Provide either predict_fn or both scores_pre and scores_post."
        )

    t0 = time.time()
    results: dict = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "frozen_threshold": frozen_threshold,
        "max_fpr_constraint": max_fpr,
        "n_pre": len(windows_pre),
        "n_post": len(windows_post),
        "strategies": {},
    }

    results["strategies"]["no_update_baseline"] = no_update_baseline(
        scores_pre, labels_pre, scores_post, labels_post, frozen_threshold
    )
    results["strategies"]["threshold_recalibration"] = threshold_recalibration(
        scores_pre, labels_pre, scores_post, labels_post, frozen_threshold, max_fpr
    )
    if predict_fn is not None:
        results["strategies"]["feature_scaler_update"] = feature_scaler_update(
            windows_pre, labels_pre, windows_post, labels_post,
            predict_fn, frozen_threshold, max_fpr,
        )
    else:
        results["strategies"]["feature_scaler_update"] = {
            "strategy": "feature_scaler_update",
            "skipped": "predict_fn not provided; cannot rescale and re-score.",
        }

    results["elapsed_seconds"] = round(time.time() - t0, 3)
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Online update experiment: compare adaptation strategies after drift."
    )
    p.add_argument("--windows-pre", type=Path, required=True)
    p.add_argument("--labels-pre", type=Path, required=True)
    p.add_argument("--windows-post", type=Path, required=True)
    p.add_argument("--labels-post", type=Path, required=True)
    p.add_argument("--scores-pre", type=Path, default=None,
                   help="Pre-computed scores for pre-drift windows (optional).")
    p.add_argument("--scores-post", type=Path, default=None,
                   help="Pre-computed scores for post-drift windows (optional).")
    p.add_argument("--frozen-threshold", type=float, default=0.005002391524612904)
    p.add_argument("--max-fpr", type=float, default=0.01)
    p.add_argument("--output-dir", type=Path, required=True)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)

    windows_pre  = np.load(args.windows_pre)
    labels_pre   = np.load(args.labels_pre)
    windows_post = np.load(args.windows_post)
    labels_post  = np.load(args.labels_post)
    scores_pre   = np.load(args.scores_pre)  if args.scores_pre  else None
    scores_post  = np.load(args.scores_post) if args.scores_post else None

    result = run_update_experiment(
        windows_pre=windows_pre,
        labels_pre=labels_pre,
        windows_post=windows_post,
        labels_post=labels_post,
        scores_pre=scores_pre,
        scores_post=scores_post,
        frozen_threshold=args.frozen_threshold,
        max_fpr=args.max_fpr,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out = args.output_dir / "update_experiment.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Report written to {out}", flush=True)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
