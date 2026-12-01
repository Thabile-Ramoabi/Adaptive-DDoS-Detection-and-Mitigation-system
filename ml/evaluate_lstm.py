"""Held-out evaluation of the frozen LSTM lab classifier.

Protocol
--------
1.  Load the saved weights (lstm_weights.npz) and scaler (scaler.pkl) by
    SHA256 hash — any mismatch raises immediately.
2.  Select a decision threshold on the **validation** split using the same
    FPR-constrained maximisation rule as threshold_analysis.py (max FPR ≤ 1 %).
3.  Apply that threshold to the **test** split.  No re-training, no parameter
    changes, no second threshold search on test data.
4.  Report aggregate, per-group, and per-session metrics with Wilson 95 % CI
    on the two most important rates (attack recall, FPR).
5.  Write a fully self-contained JSON report to the output directory and print
    a human-readable summary.

The evaluation is intentionally conservative: UNKNOWN-labelled sequences are
excluded from the denominator so they cannot inflate benign recall.  Partial
observation windows at session edges are therefore correctly treated as
unevaluable rather than benign.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import math
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
WEIGHTS_SHA256 = "ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066"
SEQUENCE_LENGTH = 40
N_FEATURES = 30
MAX_FPR_FOR_THRESHOLD = 0.01       # validation-side constraint
COLLECTION_ID = "lstm-lab-collection-v1"

# ---------------------------------------------------------------------------
# Hash helper (Python 3.10 compat — no hashlib.file_digest)
# ---------------------------------------------------------------------------

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Load LSTM model (re-uses the class from ml/models/lstm.py)
# ---------------------------------------------------------------------------

def _load_lstm_module(repo_root: Path):
    spec = importlib.util.spec_from_file_location(
        "lstm_model",
        repo_root / "ml" / "models" / "lstm.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_model(model_dir: Path, repo_root: Path):
    weights_path = model_dir / "lstm_weights.npz"
    actual_sha = _sha256_file(weights_path)
    if actual_sha != WEIGHTS_SHA256:
        raise ValueError(
            f"Weight file hash mismatch.\n"
            f"  expected: {WEIGHTS_SHA256}\n"
            f"  actual:   {actual_sha}\n"
            "Re-training or weight replacement is not permitted at evaluation time."
        )
    mod = _load_lstm_module(repo_root)
    model = mod.LSTMModel.load(weights_path, N_FEATURES, 64)
    scaler: StandardScaler = joblib.load(model_dir / "scaler.pkl")
    return model, scaler, mod


# ---------------------------------------------------------------------------
# Data loading (mirrors lstm.py but returns per-sequence metadata too)
# ---------------------------------------------------------------------------

def load_split_with_meta(collection_dir: Path, split: str, scaler: StandardScaler):
    """Return (X_scaled, y, metadata_rows) where metadata has group_id/session."""
    X_parts, y_parts, meta_parts = [], [], []

    for sess_dir in sorted(collection_dir.iterdir()):
        label_report = sess_dir / "label-export" / "report.json"
        if not label_report.exists():
            continue
        report = json.loads(label_report.read_text())
        if report.get("reserved_split") != split:
            continue
        sess_name = sess_dir.name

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
                    window[step] = feats
                if not ok:
                    continue
                X_parts.append(window)
                y_parts.append(1.0 if lbl == "ATTACK" else 0.0)
                meta_parts.append({"session": sess_name, "group_id": gid,
                                   "start_bin": start, "target_bin": target_bin})

    if not X_parts:
        raise RuntimeError(f"No labelled sequences found for split={split}")

    X = np.stack(X_parts)
    # Apply scaler: flatten time axis, transform, reshape
    N, T, F = X.shape
    X_scaled = scaler.transform(X.reshape(-1, F)).astype(np.float32).reshape(N, T, F)
    y = np.array(y_parts, dtype=np.float32)
    return X_scaled, y, meta_parts


# ---------------------------------------------------------------------------
# Threshold selection (identical logic to threshold_analysis.select_threshold)
# ---------------------------------------------------------------------------

def select_threshold(y: np.ndarray, scores: np.ndarray, max_fpr: float = MAX_FPR_FOR_THRESHOLD) -> float:
    order = np.argsort(-scores, kind="stable")
    sorted_s, labels = scores[order], y[order]
    ends = np.r_[np.flatnonzero(np.diff(sorted_s) != 0), len(scores) - 1]
    tp = np.r_[0, np.cumsum(labels == 1)[ends]]
    fp = np.r_[0, np.cumsum(labels == 0)[ends]]
    thresholds = np.r_[np.nextafter(sorted_s[0], np.inf), sorted_s[ends]]
    n_neg = (y == 0).sum()
    feasible = np.flatnonzero(fp / n_neg <= max_fpr)
    if len(feasible) == 0:
        # Relax: take the threshold with lowest FPR
        feasible = np.array([int(np.argmin(fp / n_neg))])
    best = max(feasible, key=lambda i: (tp[i], -fp[i], thresholds[i]))
    return float(thresholds[best])


# ---------------------------------------------------------------------------
# Wilson 95 % confidence interval for a proportion
# ---------------------------------------------------------------------------

def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


# ---------------------------------------------------------------------------
# Metric computation
# ---------------------------------------------------------------------------

def compute_metrics(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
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
    f1 = (2 * precision * attack_recall / (precision + attack_recall)
          if precision and attack_recall else None)
    roc_auc = float(roc_auc_score(y_int, scores)) if n_pos and n_neg else None
    pr_auc = float(average_precision_score(y_int, scores)) if n_pos and n_neg else None
    return {
        "threshold": threshold,
        "support": {"attack": n_pos, "benign": n_neg, "total": n_pos + n_neg},
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "attack_recall": round(attack_recall, 6) if attack_recall is not None else None,
        "attack_recall_ci95": wilson_ci(tp, n_pos) if n_pos else None,
        "false_positive_rate": round(fpr, 6) if fpr is not None else None,
        "fpr_ci95": wilson_ci(fp, n_neg) if n_neg else None,
        "benign_recall": round(benign_recall, 6) if benign_recall is not None else None,
        "precision": round(precision, 6) if precision is not None else None,
        "f1": round(f1, 6) if f1 is not None else None,
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        "accuracy": round((tp + tn) / (n_pos + n_neg), 6) if (n_pos + n_neg) else None,
    }


def predict_in_batches(model, X: np.ndarray, batch: int = 256) -> np.ndarray:
    out = []
    for i in range(0, len(X), batch):
        out.append(model.predict_proba(X[i:i + batch]))
    return np.concatenate(out)


# ---------------------------------------------------------------------------
# Main evaluation
# ---------------------------------------------------------------------------

def evaluate(
    collection_dir: Path,
    model_dir: Path,
    repo_root: Path,
    output_dir: Path,
):
    print("=" * 60)
    print("LSTM Lab Collection — Held-Out Evaluation")
    print("=" * 60)

    # 1. Load model (hash-verified)
    print(f"\n[1/5] Loading model from {model_dir} …")
    model, scaler, mod = load_model(model_dir, repo_root)
    print(f"      Weights SHA256: {WEIGHTS_SHA256}")
    print(f"      Verified OK.")

    # 2. Load validation split and select threshold
    print("\n[2/5] Loading validation split …")
    X_val, y_val, meta_val = load_split_with_meta(collection_dir, "validation", scaler)
    print(f"      {X_val.shape[0]} sequences — ATTACK {int(y_val.sum())}  BENIGN {int((y_val == 0).sum())}")

    scores_val = predict_in_batches(model, X_val)
    threshold = select_threshold(y_val, scores_val, MAX_FPR_FOR_THRESHOLD)
    val_metrics = compute_metrics(y_val, scores_val, threshold)
    print(f"      Selected threshold (val, FPR ≤ {MAX_FPR_FOR_THRESHOLD:.0%}): {threshold:.6f}")
    print(f"      Val  — AUC={val_metrics['roc_auc']:.4f}  "
          f"recall={val_metrics['attack_recall']:.4f}  "
          f"FPR={val_metrics['false_positive_rate']:.4f}")

    # 3. Load test split
    print("\n[3/5] Loading test split …")
    X_test, y_test, meta_test = load_split_with_meta(collection_dir, "test", scaler)
    print(f"      {X_test.shape[0]} sequences — ATTACK {int(y_test.sum())}  BENIGN {int((y_test == 0).sum())}")

    scores_test = predict_in_batches(model, X_test)

    # 4. Compute aggregate test metrics
    print("\n[4/5] Computing test metrics …")
    agg = compute_metrics(y_test, scores_test, threshold)

    # Per-group breakdown
    groups = sorted({m["group_id"] for m in meta_test})
    per_group: dict[str, dict] = {}
    for gid in groups:
        idx = [i for i, m in enumerate(meta_test) if m["group_id"] == gid]
        per_group[gid] = compute_metrics(y_test[idx], scores_test[idx], threshold)

    # Per-session breakdown
    sessions = sorted({m["session"] for m in meta_test})
    per_session: dict[str, dict] = {}
    for sess in sessions:
        idx = [i for i, m in enumerate(meta_test) if m["session"] == sess]
        per_session[sess] = compute_metrics(y_test[idx], scores_test[idx], threshold)

    # Per-session per-group
    per_sess_group: dict[str, dict] = {}
    for sess in sessions:
        per_sess_group[sess] = {}
        for gid in groups:
            idx = [i for i, m in enumerate(meta_test)
                   if m["session"] == sess and m["group_id"] == gid]
            if idx:
                per_sess_group[sess][gid] = compute_metrics(
                    y_test[idx], scores_test[idx], threshold)

    # 5. Build and save report
    print("\n[5/5] Writing report …")
    output_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "evaluation_type": "lstm_lab_held_out",
        "collection": COLLECTION_ID,
        "model_dir": str(model_dir),
        "weights_sha256": WEIGHTS_SHA256,
        "threshold": threshold,
        "threshold_policy": f"Maximum attack recall subject to FPR ≤ {MAX_FPR_FOR_THRESHOLD:.0%}, "
                             "selected on validation split",
        "validation": val_metrics,
        "test": {
            "aggregate": agg,
            "per_group": per_group,
            "per_session": per_session,
            "per_session_per_group": per_sess_group,
        },
    }

    report_path = output_dir / "lstm_eval_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"      Report → {report_path}")

    # Human-readable summary
    print("\n" + "=" * 60)
    print("TEST RESULTS (held-out, threshold from validation)")
    print("=" * 60)
    _banner(agg, "AGGREGATE")
    for gid in groups:
        _banner(per_group[gid], f"GROUP: {gid}")
    for sess in sessions:
        _banner(per_session[sess], f"SESSION: {sess}")

    print("\nPer-session × per-group detail:")
    for sess in sessions:
        for gid in groups:
            m = per_sess_group.get(sess, {}).get(gid)
            if m:
                n_a = m["support"]["attack"]
                n_b = m["support"]["benign"]
                tp = m["confusion_matrix"]["tp"]
                fp = m["confusion_matrix"]["fp"]
                fn = m["confusion_matrix"]["fn"]
                tn = m["confusion_matrix"]["tn"]
                recall = m["attack_recall"]
                fpr = m["false_positive_rate"]
                print(f"  {sess} / {gid:<36}  "
                      f"ATTACK {n_a:3d}  BENIGN {n_b:3d}  "
                      f"TP {tp:3d} FN {fn:3d} FP {fp:2d} TN {tn:4d}  "
                      f"recall={recall:.3f}  FPR={fpr:.3f}")

    return report


def _banner(m: dict, label: str):
    r = m["attack_recall"]
    fpr = m["false_positive_rate"]
    auc = m["roc_auc"]
    pr = m["pr_auc"]
    f1 = m["f1"]
    n_a = m["support"]["attack"]
    n_b = m["support"]["benign"]
    ci_r = m.get("attack_recall_ci95")
    ci_f = m.get("fpr_ci95")
    print(f"\n  {label}")
    print(f"    Support      : ATTACK={n_a}  BENIGN={n_b}")
    print(f"    ROC-AUC      : {auc:.4f}" if auc else "    ROC-AUC      : N/A")
    print(f"    PR-AUC       : {pr:.4f}" if pr else "    PR-AUC       : N/A")
    print(f"    Attack recall: {r:.4f}  95%CI {ci_r[0]:.4f}–{ci_r[1]:.4f}"
          if r is not None and ci_r else f"    Attack recall: {r}")
    print(f"    FPR          : {fpr:.4f}  95%CI {ci_f[0]:.4f}–{ci_f[1]:.4f}"
          if fpr is not None and ci_f else f"    FPR          : {fpr}")
    print(f"    F1           : {f1:.4f}" if f1 else "    F1           : N/A")
    cm = m["confusion_matrix"]
    print(f"    Confusion    : [[TN={cm['tn']} FP={cm['fp']}] [FN={cm['fn']} TP={cm['tp']}]]")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--collection", type=Path, required=True,
                   help="Root of lstm-lab-collection-v1")
    p.add_argument("--model-dir", type=Path, required=True,
                   help="Directory containing lstm_weights.npz and scaler.pkl")
    p.add_argument("--repo-root", type=Path, required=True,
                   help="Repo root (contains ml/models/lstm.py)")
    p.add_argument("--output", type=Path, required=True,
                   help="Directory for lstm_eval_report.json")
    return p


if __name__ == "__main__":
    args = _build_parser().parse_args()
    evaluate(
        collection_dir=args.collection,
        model_dir=args.model_dir,
        repo_root=args.repo_root,
        output_dir=args.output,
    )
