"""One validation-selected XGBoost diagnostic on the frozen RF memberships."""

import argparse
import copy
import ctypes
import inspect
import json
import platform
import time
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from data.split import chronological_split
from evaluate import binary_metrics
from evaluate_frozen import MODEL_SHA256, THRESHOLD
from sklearn.metrics import average_precision_score
from sklearn.pipeline import Pipeline
from threshold_analysis import attack_probability, digest, save, select_threshold
from train import normalized_target, read_training_features, sample_training_rows

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "artifacts/models/cic-ddos-binary"
CONFIG = {
    "n_estimators": 300,
    "max_depth": 6,
    "learning_rate": 0.1,
    "min_child_weight": 5,
    "subsample": 0.8,
    "colsample_bytree": 0.8,
    "reg_lambda": 1,
    "tree_method": "hist",
    "max_bin": 128,
    "n_jobs": 2,
    "random_state": 42,
    "objective": "binary:logistic",
    "eval_metric": "logloss",
    "early_stopping_rounds": 20,
    "scale_pos_weight": 1,
}


def index_hash(indexes):
    import hashlib

    return hashlib.sha256(np.asarray(indexes, dtype="int64").tobytes()).hexdigest()


def verify_sample(indexes, expected):
    actual = index_hash(indexes)
    if actual != expected:
        raise ValueError(
            "Training membership hash mismatch; no replacement sample allowed"
        )
    return actual


def require_equal(actual, expected, description):
    if actual != expected:
        raise ValueError(f"Mismatch: {description}")


def memory():
    """Windows physical and process working-set measurements, in bytes."""

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (name, ctypes.c_ulonglong)
            for name in (
                "total",
                "available",
                "page_total",
                "page_free",
                "virtual",
                "virtual_free",
                "extended",
            )
        ]

    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_ulong), ("faults", ctypes.c_ulong)] + [
            (name, ctypes.c_size_t)
            for name in (
                "peak",
                "working",
                "quota_peak_paged",
                "quota_paged",
                "quota_peak_nonpaged",
                "quota_nonpaged",
                "pagefile",
                "peak_pagefile",
            )
        ]

    status, counters = Status(), Counters()
    status.length, counters.cb = ctypes.sizeof(status), ctypes.sizeof(counters)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
    ]
    if not kernel.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise OSError("GlobalMemoryStatusEx failed")
    if not psapi.GetProcessMemoryInfo(
        kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    ):
        raise OSError("GetProcessMemoryInfo failed")
    return {
        "total_physical": status.total,
        "available_physical": status.available,
        "process_working_set": counters.working,
        "process_peak_working_set": counters.peak,
    }


def metric_report(y, scores, threshold, labels):
    predictions = np.asarray(scores) >= threshold
    result = binary_metrics(y, predictions, scores)
    tn, fp = result["confusion_matrix"][0]
    fn, tp = result["confusion_matrix"][1]
    recalls = [result["attack_recall"], result["benign_recall"]]
    result.update(
        class_order=["BENIGN", "ATTACK"],
        confusion_matrix_axes="actual rows, predicted columns",
        false_positive_count=fp,
        attack_precision=float(tp / (tp + fp)) if tp + fp else None,
        balanced_accuracy=float(np.mean(recalls)) if None not in recalls else None,
        average_precision=float(average_precision_score(y, scores))
        if tn + fp and tp + fn
        else None,
        acceptance={
            key: result[key] is not None and result[key] >= 0.90
            for key in ("accuracy", "attack_recall", "benign_recall")
        },
        per_original_attack={
            str(label): {
                "support": int(np.sum(labels == label)),
                "recall": float(np.mean(predictions[labels == label])),
            }
            for label in np.unique(labels)
            if str(label).casefold() != "benign"
        },
    )
    result["acceptance"]["fpr_le_1_percent"] = (
        result["false_positive_rate"] is not None
        and result["false_positive_rate"] <= 0.01
    )
    return result


def read_metadata(path, baseline):
    categories = sorted(baseline["labels_original"])
    dtype = pd.CategoricalDtype(categories)
    parts = []
    for chunk in pd.read_csv(
        path,
        usecols=["Timestamp", "Label"],
        dtype="string",
        keep_default_na=False,
        chunksize=50_000,
    ):
        labels = chunk.Label.str.strip()
        if not set(labels) <= set(categories):
            raise ValueError("Unexpected labels in pinned input")
        parts.append(
            pd.DataFrame(
                {
                    "Timestamp": pd.to_datetime(
                        chunk.Timestamp, format="ISO8601", utc=True, errors="raise"
                    ),
                    "Label": labels.astype(dtype),
                }
            )
        )
    frame = pd.concat(parts)
    frame["target"] = normalized_target(frame.Label)
    return frame


def load_partition(path, features, indexes, out, preprocess, row_count):
    values = np.memmap(
        out, dtype="float32", mode="w+", shape=(len(indexes), len(features))
    )
    offset = 0
    mask = np.zeros(row_count, dtype=bool)
    mask[indexes] = True
    for chunk in pd.read_csv(path, usecols=features, dtype="float32", chunksize=50_000):
        selected = chunk.loc[mask[chunk.index], features].replace(
            [np.inf, -np.inf], np.nan
        )
        if len(selected):
            values[offset : offset + len(selected)] = preprocess.transform(selected)
            offset += len(selected)
    require_equal(offset, len(indexes), "partition feature rows")
    values.flush()
    return values


def score_partition(path, features, indexes, pipelines, row_count, benchmark=False):
    scores = {name: np.empty(len(indexes), dtype="float64") for name in pipelines}
    mask = np.zeros(row_count, dtype=bool)
    mask[indexes] = True
    benchmark_positions = (
        np.linspace(0, len(indexes) - 1, 4096, dtype=int)
        if benchmark
        else np.array([], dtype=int)
    )
    bench_parts = []
    offset = 0
    for chunk in pd.read_csv(path, usecols=features, dtype="float32", chunksize=50_000):
        selected = chunk.loc[mask[chunk.index], features].replace(
            [np.inf, -np.inf], np.nan
        )
        if len(selected):
            for name, pipeline in pipelines.items():
                scores[name][offset : offset + len(selected)] = attack_probability(
                    pipeline, selected
                )
            local = (
                benchmark_positions[
                    (benchmark_positions >= offset)
                    & (benchmark_positions < offset + len(selected))
                ]
                - offset
            )
            if len(local):
                bench_parts.append(selected.iloc[local])
            offset += len(selected)
    require_equal(offset, len(indexes), "scored partition rows")
    return scores, pd.concat(bench_parts) if bench_parts else None


def benchmark(pipelines, rows):
    results = {}
    for name, pipeline in pipelines.items():
        results[name] = {}
        for size, repeats in ((1, 50), (256, 20), (4096, 10)):
            for _ in range(3):
                attack_probability(pipeline, rows.iloc[:size])
            timings = []
            for iteration in range(repeats):
                start = (iteration % len(rows)) if size == 1 else 0
                batch = rows.iloc[start : start + size]
                begin = time.perf_counter_ns()
                attack_probability(pipeline, batch)
                timings.append((time.perf_counter_ns() - begin) / 1e6)
            results[name][str(size)] = {
                "repeats": repeats,
                "warmup_calls": 3,
                "median_ms": float(np.median(timings)),
                "p95_ms": float(np.quantile(timings, 0.95)),
                "min_ms": float(min(timings)),
                "median_ms_per_row": float(np.median(timings) / size),
                "samples_ms": timings,
            }
    return results


def main():
    from xgboost import XGBClassifier

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify-replay-of", type=Path)
    args = parser.parse_args()
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=False)
    path = ROOT / "data/processed/cic-ddos-2019/cleaned.csv.gz"
    rf_path = BASE / "random-forest-all.joblib"
    baseline = json.loads((BASE / "metrics-all.json").read_text())
    require_equal(digest(path), baseline["input_sha256"], "cleaned input SHA256")
    require_equal(digest(rf_path), MODEL_SHA256, "RF model SHA256")
    rf_artifact = joblib.load(rf_path)
    rf, features = rf_artifact["pipeline"], rf_artifact["features"]
    require_equal(features, baseline["features"], "saved feature order")
    require_equal(len(features), 80, "feature count")
    fit_signature = str(inspect.signature(XGBClassifier.fit))
    require_equal(
        XGBClassifier(**CONFIG).get_params()["early_stopping_rounds"],
        20,
        "early stopping constructor API",
    )
    before = memory()
    save(
        out / "experiment-plan.json",
        {
            "configuration": CONFIG,
            "early_stopping_api": fit_signature,
            "configuration_rationale": "One CPU histogram baseline, depth 6, 128 bins, two workers; no search. Unweighted sampled binary training; threshold adjusts operating point. Validation logloss selects iteration.",
            "memory_before": before,
            "rf_threshold": THRESHOLD,
            "test_use": "diagnostic same-dataset; already extensively inspected",
        },
    )
    print("Verifying exact chronological and training membership", flush=True)
    frame = read_metadata(path, baseline)
    require_equal(len(frame), baseline["rows_total"], "total rows")
    split = chronological_split(frame.Timestamp)
    require_equal(
        list(split.boundaries),
        baseline["time_split"]["boundary_timestamps_utc"],
        "chronological boundaries",
    )
    memberships = {}
    for name in ("train", "validation", "test"):
        indexes = getattr(split, name)
        rows = frame.iloc[indexes]
        expected = baseline["time_split"]["partitions"][name]
        require_equal(len(rows), expected["rows"], name + " row count")
        require_equal(
            {str(k): int(v) for k, v in rows.Label.value_counts().items()},
            expected["original_label_counts"],
            name + " labels",
        )
        require_equal(
            {
                "benign": int((rows.target == 0).sum()),
                "attack": int((rows.target == 1).sum()),
            },
            expected["target_counts"],
            name + " targets",
        )
        memberships[name] = {
            "index_sha256": index_hash(indexes),
            "rows": len(rows),
            "reference": expected,
        }
        np.save(out / f"{name}-indexes.npy", indexes)
    sample = sample_training_rows(
        frame.iloc[split.train],
        "Label",
        baseline["training_sample"]["max_rows_per_original_label"],
        baseline["seed"],
    )
    sample_hash = verify_sample(sample.index, baseline["training_sample_index_sha256"])
    require_equal(len(sample), baseline["training_sample"]["rows_used"], "sample rows")
    np.save(out / "fitted-training-indexes.npy", sample.index.to_numpy(dtype="int64"))
    training = read_training_features(path, features, sample.index).loc[:, features]
    np.testing.assert_allclose(
        training.median().to_numpy(),
        rf.named_steps["preprocess"].statistics_,
        rtol=0,
        atol=0,
    )
    preprocess = copy.deepcopy(rf.named_steps["preprocess"])
    save(
        out / "membership.json",
        {
            "input_sha256": baseline["input_sha256"],
            "rf_sha256": MODEL_SHA256,
            "training_sample_index_sha256": sample_hash,
            "partitions": memberships,
            "training_medians_exact_match": True,
            "evidence": "Pinned input; original chronological algorithm/boundaries/counts/labels and sample index hash all matched. New partition hashes record reconstruction; original report has no partition index hashes.",
        },
    )
    print(
        "Loading validation through existing fitted imputer into disk-backed array",
        flush=True,
    )
    validation = load_partition(
        path,
        features,
        split.validation,
        out / "validation-features.f32",
        preprocess,
        len(frame),
    )
    train_values = preprocess.transform(training)
    train_y = sample.target.to_numpy()
    del training, sample
    val_y = frame.target.iloc[split.validation].to_numpy()
    checkpoints = {"before": before, "before_fit": memory()}
    print(
        "Fitting one XGBoost baseline; early stopping uses validation only", flush=True
    )
    classifier = XGBClassifier(**CONFIG)
    begin = time.perf_counter()
    classifier.fit(train_values, train_y, eval_set=[(validation, val_y)], verbose=25)
    duration = time.perf_counter() - begin
    save(
        out / "fit-summary.json",
        {
            "training_duration_seconds": duration,
            "best_iteration": int(classifier.best_iteration),
            "boosted_rounds_stored": classifier.get_booster().num_boosted_rounds(),
        },
    )
    replay = None
    if args.verify_replay_of:
        prior = joblib.load(args.verify_replay_of)
        require_equal(prior["configuration"], CONFIG, "replay configuration")
        require_equal(prior["features"], features, "replay feature order")
        require_equal(
            bytes(prior["pipeline"].named_steps["classifier"].get_booster().save_raw()),
            bytes(classifier.get_booster().save_raw()),
            "exact fitted booster replay",
        )
        replay = {
            "source": str(args.verify_replay_of),
            "sha256": digest(args.verify_replay_of),
            "fitted_booster_bytes_identical": True,
            "prior_threshold": prior["threshold"],
        }
        save(out / "replay-verification.json", replay)
        del prior
    checkpoints["after_fit"] = memory()
    del train_values, validation
    pipeline = Pipeline([("preprocess", preprocess), ("classifier", classifier)])
    require_equal(classifier.classes_.tolist(), [0, 1], "XGBoost class identity")
    print("Scoring validation and freezing threshold before test", flush=True)
    pipelines = {"RF": rf, "XGBoost": pipeline}
    scores, bench_rows = score_partition(
        path, features, split.validation, pipelines, len(frame), True
    )
    threshold = select_threshold(val_y, scores["XGBoost"], 0.01)
    if replay:
        require_equal(
            threshold, replay["prior_threshold"], "replayed validation threshold"
        )
    labels = frame.Label.iloc[split.validation].astype(str).to_numpy()
    thresholds = {"RF": THRESHOLD, "XGBoost": threshold}
    validation_reports = {
        name: {
            "threshold_0_5": metric_report(val_y, values, 0.5, labels),
            "selected_threshold": metric_report(
                val_y, values, thresholds[name], labels
            ),
        }
        for name, values in scores.items()
    }
    artifact_path = out / "xgboost-all.joblib"
    joblib.dump(
        {
            "pipeline": pipeline,
            "features": features,
            "threshold": threshold,
            "target_mapping": baseline["target_mapping"],
            "configuration": CONFIG,
        },
        artifact_path,
    )
    # XGBClassifier.save_model relies on the removed sklearn _estimator_type.
    # Native Booster export avoids that API; joblib retains estimator metadata.
    classifier.get_booster().save_model(out / "xgboost-all.ubj")
    save(
        out / "selection-frozen-before-test.json",
        {
            "threshold": threshold,
            "decision": "ATTACK iff score >= threshold",
            "policy": "Maximize validation attack recall subject to FPR <=1%; ties lower FPR then higher threshold; distinct score boundaries plus above-maximum endpoint.",
            "selection_partition": "validation",
            "best_iteration": int(classifier.best_iteration),
            "model_sha256": digest(artifact_path),
            "validation": validation_reports,
            "classes": classifier.classes_.tolist(),
            "attack_probability_column": 1,
        },
    )
    np.save(out / "validation-xgboost-scores.npy", scores["XGBoost"])
    save(out / "learning-curve.json", classifier.evals_result())
    timings = benchmark(pipelines, bench_rows)
    np.save(out / "benchmark-indexes.npy", bench_rows.index.to_numpy(dtype="int64"))
    save(
        out / "timings.json",
        {
            "results": timings,
            "rows": len(bench_rows),
            "row_index_sha256": index_hash(bench_rows.index),
            "methodology": "Identical evenly spaced validation rows, same process/hardware; predict_proba includes fitted preprocessing and class/score validation, excludes CSV I/O and DataFrame slicing; serial model order RF then XGBoost, no timing-based tuning. Offline inference, not live detection/mitigation.",
            "hardware": platform.uname()._asdict(),
            "memory": memory(),
        },
    )
    del scores
    print("Frozen candidate saved; scoring complete test once", flush=True)
    test_scores, _ = score_partition(path, features, split.test, pipelines, len(frame))
    test_y = frame.target.iloc[split.test].to_numpy()
    test_labels = frame.Label.iloc[split.test].astype(str).to_numpy()
    test_reports = {
        name: {
            "threshold_0_5": metric_report(test_y, values, 0.5, test_labels),
            "selected_threshold": metric_report(
                test_y, values, thresholds[name], test_labels
            ),
        }
        for name, values in test_scores.items()
    }
    np.save(out / "test-xgboost-scores.npy", test_scores["XGBoost"])
    checkpoints["completed"] = memory()
    require_equal(digest(rf_path), MODEL_SHA256, "RF preserved")
    require_equal(digest(path), baseline["input_sha256"], "cleaned data preserved")
    report = {
        "validation": validation_reports,
        "test": test_reports,
        "thresholds": thresholds,
        "configuration": CONFIG,
        "features": features,
        "training_duration_seconds": duration,
        "best_iteration": int(classifier.best_iteration),
        "boosted_rounds_stored": classifier.get_booster().num_boosted_rounds(),
        "best_validation_logloss": float(classifier.best_score),
        "model_bytes": {
            "RF": rf_path.stat().st_size,
            "XGBoost": artifact_path.stat().st_size,
            "XGBoost_native": (out / "xgboost-all.ubj").stat().st_size,
        },
        "timings": timings,
        "memory": checkpoints,
        "dependencies": {
            name: version(name)
            for name in ("numpy", "pandas", "scikit-learn", "joblib", "xgboost")
        },
        "python": platform.python_version(),
        "replay": replay,
        "membership": json.loads((out / "membership.json").read_text()),
        "limitations": [
            "Diagnostic same-dataset comparison, not independent validation; test previously inspected.",
            "One unweighted XGBoost configuration versus existing balanced-subsample RF; not exhaustive architecture superiority evidence.",
            "Validation selects both iteration and threshold; optimistic validation estimates.",
            "Offline timings exclude feature extraction, networking and enforcement; no live deadline demonstrated.",
            "Historical exporter/feature parity and capture independence remain unresolved.",
        ],
    }
    save(out / "report.json", report)
    print(
        json.dumps(
            {
                "threshold": threshold,
                "training_seconds": duration,
                "best_iteration": classifier.best_iteration,
                "validation": validation_reports,
                "test": test_reports,
                "timings": timings,
            },
            indent=2,
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
