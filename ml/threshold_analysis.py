"""Audit the frozen baseline and select a validation-only decision threshold."""

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from data.split import chronological_split
from evaluate import binary_metrics
from train import normalized_target, read_training_features, sample_training_rows

ROOT = Path(__file__).resolve().parents[1]


def attack_probability(model, values):
    classes = np.asarray(model.classes_)
    if set(classes.tolist()) != {0, 1} or len(classes) != 2:
        raise ValueError("Expected binary classes BENIGN=0 and ATTACK=1")
    scores = model.predict_proba(values)[:, np.flatnonzero(classes == 1)[0]]
    if not np.isfinite(scores).all() or np.any((scores < 0) | (scores > 1)):
        raise ValueError("Invalid attack probability")
    return scores


def select_threshold(target, scores, max_fpr=0.01):
    target, scores = np.asarray(target), np.asarray(scores)
    if set(np.unique(target)) != {0, 1}:
        raise ValueError("Validation must contain both classes")
    if not 0 <= max_fpr <= 1 or not np.isfinite(scores).all():
        raise ValueError("Invalid FPR constraint or scores")
    order = np.argsort(-scores, kind="stable")
    sorted_scores, labels = scores[order], target[order]
    ends = np.r_[np.flatnonzero(np.diff(sorted_scores) != 0), len(scores) - 1]
    tp = np.r_[0, np.cumsum(labels == 1)[ends]]
    fp = np.r_[0, np.cumsum(labels == 0)[ends]]
    thresholds = np.r_[np.nextafter(sorted_scores[0], np.inf), sorted_scores[ends]]
    feasible = np.flatnonzero(fp / (target == 0).sum() <= max_fpr)
    best = max(feasible, key=lambda i: (tp[i], -fp[i], thresholds[i]))
    return float(thresholds[best])


def metrics(y, scores, threshold, legacy=False):
    predictions = (scores > threshold) if legacy else (scores >= threshold)
    result = binary_metrics(y, predictions, scores)
    _tn, fp = result["confusion_matrix"][0]
    _fn, tp = result["confusion_matrix"][1]
    result.update(
        precision=float(tp / (tp + fp)) if tp + fp else None,
        balanced_accuracy=(result["attack_recall"] + result["benign_recall"]) / 2,
        false_positive_count=fp,
        acceptance={
            name: bool(result[name] >= 0.90)
            for name in ("accuracy", "attack_recall", "benign_recall")
        },
    )
    return result


def quantiles(scores):
    levels = [0, 0.001, 0.01, 0.05, 0.25, 0.5, 0.75, 0.95, 0.99, 0.999, 1]
    return {str(q): float(v) for q, v in zip(levels, np.quantile(scores, levels))}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=ROOT / "data/processed/cic-ddos-2019/cleaned.csv.gz",
    )
    parser.add_argument(
        "--baseline-dir", type=Path, default=ROOT / "artifacts/models/cic-ddos-binary"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts/models/cic-ddos-binary/threshold-analysis-all",
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    baseline = json.loads((args.baseline_dir / "metrics-all.json").read_text())
    model_path = args.baseline_dir / "random-forest-all.joblib"
    model = joblib.load(model_path)
    pipeline, features = model["pipeline"], model["features"]
    assert features == baseline["features"] and len(features) == 80
    assert digest(args.input) == baseline["input_sha256"]
    print("Reconstructing exact metadata and sampled training membership", flush=True)
    frame = pd.read_csv(
        args.input,
        usecols=["Timestamp", "Label"],
        dtype={"Timestamp": "string", "Label": "string"},
        low_memory=False,
        keep_default_na=False,
    )
    frame["Timestamp"] = pd.to_datetime(
        frame["Timestamp"], format="ISO8601", errors="coerce", utc=True
    )
    assert not frame["Timestamp"].isna().any()
    frame["Label"] = frame["Label"].str.strip()
    frame["target"] = normalized_target(frame["Label"])
    frame["Label"] = frame["Label"].astype("category")
    split = chronological_split(frame["Timestamp"])
    assert list(split.boundaries) == baseline["time_split"]["boundary_timestamps_utc"]
    for name in ("train", "validation", "test"):
        rows = frame.iloc[getattr(split, name)]
        expected = baseline["time_split"]["partitions"][name]
        assert len(rows) == expected["rows"]
        assert {
            str(k): int(v) for k, v in rows.Label.value_counts().items()
        } == expected["original_label_counts"]
    sample = sample_training_rows(
        frame.iloc[split.train],
        "Label",
        baseline["training_sample"]["max_rows_per_original_label"],
        baseline["seed"],
    )
    sample_hash = hashlib.sha256(
        sample.index.to_numpy(dtype="int64").tobytes()
    ).hexdigest()
    assert sample_hash == baseline["training_sample_index_sha256"]
    training = read_training_features(args.input, features, sample.index)
    medians = training.median().to_numpy()
    np.testing.assert_allclose(
        medians, pipeline.named_steps["preprocess"].statistics_, rtol=0, atol=0
    )
    shift = {
        name: {
            "training_sample": quantiles(training[name].dropna().to_numpy()),
            "training_missing_fraction": float(training[name].isna().mean()),
        }
        for name in features
        if training[name].notna().any()
    }
    audit = {
        "classes": pipeline.classes_.tolist(),
        "attack_class": 1,
        "input_sha256": baseline["input_sha256"],
        "model_sha256": digest(model_path),
        "sample_index_sha256": sample_hash,
        "training_medians_exact_match": True,
        "sample_original_counts": {
            str(k): int(v) for k, v in sample.Label.value_counts().items()
        },
        "sample_binary_counts": {
            str(k): int(v) for k, v in sample.target.value_counts().items()
        },
        "class_weight": pipeline.named_steps["classifier"].class_weight,
        "split_boundaries": list(split.boundaries),
        "notes": [
            "Original metrics use float32 scores and >0.5; new decisions use float64 scores and >= threshold.",
            "Reconstructed sample membership matches saved hash; saved imputer medians match training sample exactly.",
            "AUC and all metrics use the same rows, targets and continuous attack scores.",
        ],
    }
    del training

    def predict(indexes, collect_shift=False):
        scores = np.empty(len(indexes), dtype="float64")
        mask = np.zeros(len(frame), dtype=bool)
        mask[indexes] = True
        offset = 0
        values_parts = []
        for chunk in pd.read_csv(
            args.input, usecols=features, dtype="float32", chunksize=50_000
        ):
            values = chunk.loc[mask[chunk.index]].replace([np.inf, -np.inf], np.nan)
            if len(values):
                scores[offset : offset + len(values)] = attack_probability(
                    pipeline, values
                )
                offset += len(values)
                if collect_shift:
                    values_parts.append(values)
        assert offset == len(indexes)
        if collect_shift:
            # Validation features are bounded by holdout size, never the full CSV.
            values = pd.concat(values_parts)
            for name, entry in shift.items():
                finite = values[name].dropna().to_numpy()
                entry["validation"] = quantiles(finite) if len(finite) else None
                entry["validation_missing_fraction"] = float(values[name].isna().mean())
            save(args.output_dir / "feature-shifts.json", shift)
        return scores

    print("Scoring validation only", flush=True)
    vs = predict(split.validation, True)
    vy = frame.target.iloc[split.validation].to_numpy()
    labels = frame.Label.iloc[split.validation].astype(str).to_numpy()
    threshold = select_threshold(vy, vs)
    validation = metrics(vy, vs, threshold)
    legacy = metrics(vy, vs.astype("float32"), 0.5, True)
    for key, value in baseline["validation_metrics_at_threshold_0_5"].items():
        assert legacy[key] == value, (key, legacy[key], value)
    groups = {"BENIGN": vs[vy == 0], "ATTACK": vs[vy == 1]}
    groups.update(
        {label: vs[labels == label] for label in np.unique(labels) if label != "BENIGN"}
    )
    distributions = {
        label: {"rows": len(values), "quantiles": quantiles(values)}
        for label, values in groups.items()
    }
    # Portable SVG ECDF plot avoids an additional plotting dependency.
    colors = [
        "#2563eb",
        "#dc2626",
        "#059669",
        "#9333ea",
        "#d97706",
        "#0891b2",
        "#475569",
    ]
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="960" height="600" viewBox="0 0 960 600">',
        '<rect width="960" height="600" fill="white"/>',
        '<text x="60" y="25">Validation attack-score ECDF (x: probability 0–1; y: fraction 0–1)</text>',
        '<path d="M60 50 V500 H700" fill="none" stroke="black"/>',
    ]
    for i, (label, values) in enumerate(groups.items()):
        qs = np.linspace(0, 1, 1001)
        points = " ".join(
            f"{60 + 640 * x:.3f},{500 - 450 * y:.3f}"
            for x, y in zip(np.quantile(values, qs), qs)
        )
        color = colors[i % len(colors)]
        svg.append(f'<polyline points="{points}" fill="none" stroke="{color}"/>')
        svg.append(f'<text x="715" y="{70 + 25 * i}" fill="{color}">{label}</text>')
    svg.append(
        f'<path d="M{60 + 640 * threshold} 50 V500" stroke="black" stroke-dasharray="5 5"/>'
    )
    svg.append('<text x="60" y="535">0</text><text x="690" y="535">1</text></svg>')
    (args.output_dir / "validation-score-distribution.svg").write_text(
        "".join(svg), encoding="utf-8"
    )
    selection = {
        "threshold": threshold,
        "decision": "ATTACK iff score >= threshold",
        "max_validation_fpr": 0.01,
        "policy": "Maximize attack recall, then minimize FPR, then maximize threshold; all distinct score groups and above-maximum endpoint.",
        "validation": validation,
        "legacy_validation": legacy,
        "distributions": distributions,
        "audit": audit,
    }
    save(args.output_dir / "selection-frozen-before-test.json", selection)
    print(
        f"Frozen threshold: {threshold!r}; now scoring unchanged test once", flush=True
    )
    ts = predict(split.test)
    ty = frame.target.iloc[split.test].to_numpy()
    test_legacy = metrics(ty, ts.astype("float32"), 0.5, True)
    for key, value in baseline["test_metrics_at_threshold_0_5"].items():
        assert test_legacy[key] == value, (key, test_legacy[key], value)
    test = metrics(ty, ts, threshold)
    per_label = {}
    tl = frame.Label.iloc[split.test].astype(str).to_numpy()
    for label in np.unique(tl):
        mask = tl == label
        per_label[label] = {
            "rows": int(mask.sum()),
            "selected_attack_prediction_rate": float((ts[mask] >= threshold).mean()),
            "legacy_attack_prediction_rate": float(
                (ts[mask].astype("float32") > 0.5).mean()
            ),
        }
    report = {
        **selection,
        "test": test,
        "legacy_test": test_legacy,
        "test_at_0_5_inclusive_float64": metrics(ty, ts, 0.5),
        "always_attack_test": metrics(ty, np.ones(len(ty)), 0),
        "test_original_labels": per_label,
        "legacy_metrics_exact_match": True,
        "test_precision_note": "Only 947 benign rows: each false positive changes FPR by 1/947.",
        "evaluation_status": "Existing test is a diagnostic benchmark; changes informed by it require a fresh held-out evaluation.",
    }
    save(args.output_dir / "report.json", report)
    print(
        json.dumps(
            {"threshold": threshold, "validation": validation, "test": test}, indent=2
        )
    )


if __name__ == "__main__":
    main()
