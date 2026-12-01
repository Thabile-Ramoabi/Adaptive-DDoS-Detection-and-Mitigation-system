"""Train and evaluate a leakage-aware CIC-DDoS2019 binary baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from data.split import chronological_split
from evaluate import binary_metrics
from features.transform import make_preprocessor, select_numeric_features
from models.random_forest import make_random_forest
from sklearn.pipeline import Pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = PROJECT_ROOT / "data" / "processed" / "cic-ddos-2019" / "cleaned.csv.gz"
DEFAULT_OUTPUT = PROJECT_ROOT / "artifacts" / "models" / "cic-ddos-binary"
CONTEXT_FEATURE_SET = {"Protocol", "Inbound", "Source Port", "Destination Port"}


def normalized_target(labels: pd.Series) -> pd.Series:
    normalized = labels.astype("string").str.strip().str.casefold()
    if normalized.isna().any() or normalized.eq("").any():
        raise ValueError("Label contains blank or missing values")
    target = normalized.ne("benign").astype("uint8")
    if target.nunique() != 2:
        raise ValueError("The data must contain both BENIGN and attack rows")
    return target


def time_range(values: pd.Series) -> dict[str, str]:
    parsed = pd.to_datetime(values, errors="coerce", utc=True)
    return {"start": parsed.min().isoformat(), "end": parsed.max().isoformat()}


def sample_training_rows(
    frame: pd.DataFrame, label_column: str, maximum_per_label: int, seed: int
) -> pd.DataFrame:
    """Bound training memory while retaining examples from each original label."""
    groups = []
    for _, group in frame.groupby(label_column, sort=True, observed=True):
        if len(group) > maximum_per_label:
            group = group.sample(n=maximum_per_label, random_state=seed)
        groups.append(group)
    if not groups:
        raise ValueError("Training partition is empty")
    return pd.concat(groups).sort_index()


def read_training_features(path, features, indexes):
    """Read only the frozen training sample, with bounded CSV parsing memory."""
    parts = []
    for chunk in pd.read_csv(path, usecols=features, dtype="float32", chunksize=50_000):
        selected = chunk.index.intersection(indexes)
        if len(selected):
            parts.append(chunk.loc[selected])
    return pd.concat(parts).sort_index().replace([np.inf, -np.inf], np.nan)


def evaluate_holdouts(path, features, pipeline, split, row_count):
    """Predict frozen holdouts in chunks; never fit on their feature values."""
    scores = np.full(row_count, np.nan, dtype="float32")
    heldout = np.zeros(row_count, dtype=bool)
    heldout[split.validation] = True
    heldout[split.test] = True
    for chunk in pd.read_csv(path, usecols=features, dtype="float32", chunksize=50_000):
        indexes = chunk.index[heldout[chunk.index]]
        if len(indexes):
            values = chunk.loc[indexes].replace([np.inf, -np.inf], np.nan)
            scores[indexes] = pipeline.predict_proba(values)[:, 1]
    return scores


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--feature-set", choices=("all", "without_context"), default="all"
    )
    parser.add_argument("--max-train-rows-per-label", type=int, default=25_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if args.max_train_rows_per_label < 1:
        parser.error("--max-train-rows-per-label must be positive")
    if not args.input.is_file():
        print(f"Cleaned CSV not found: {args.input}", file=sys.stderr)
        print(
            "Run ml/data/clean.py first; keep the source CSV under data/raw/.",
            file=sys.stderr,
        )
        return 2

    try:
        with args.input.open("rb") as source:
            input_sha256 = hashlib.file_digest(source, "sha256").hexdigest()
        header = pd.read_csv(args.input, nrows=0).columns.tolist()
        required = {"Timestamp", "Label"}
        missing = required - set(header)
        if missing:
            raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")
        features = select_numeric_features(header, args.feature_set)
        if args.feature_set == "without_context":
            features = [name for name in features if name not in CONTEXT_FEATURE_SET]
        if not features:
            raise ValueError("No numeric feature columns selected")

        print("Reading timestamp and label metadata...", flush=True)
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
        if frame["Timestamp"].isna().any():
            raise ValueError(
                f"Timestamp has {int(frame['Timestamp'].isna().sum())} invalid rows; "
                "inspect the source rather than silently random-splitting them"
            )
        frame["Label"] = frame["Label"].str.strip()
        frame["target"] = normalized_target(frame["Label"])
        frame["Label"] = frame["Label"].astype("category")

        split = chronological_split(frame["Timestamp"])
        partitions = {
            "train": split.train,
            "validation": split.validation,
            "test": split.test,
        }
        train_all = frame.iloc[split.train]
        train_sample = sample_training_rows(
            train_all, "Label", args.max_train_rows_per_label, args.seed
        )
        validation = frame.iloc[split.validation]
        test = frame.iloc[split.test]
        if train_sample["target"].nunique() != 2:
            raise ValueError(
                "The chronological training sample does not contain both benign and attack rows; "
                "inspect the time ranges and choose documented attack-window boundaries"
            )

        print(f"Reading {len(train_sample):,} sampled training rows...", flush=True)
        training_features = read_training_features(
            args.input, features, train_sample.index
        )
        all_empty = [name for name in features if training_features[name].isna().all()]
        features = [name for name in features if name not in all_empty]
        if not features:
            raise ValueError("Every training feature is empty or invalid")

        pipeline = Pipeline(
            steps=[
                ("preprocess", make_preprocessor()),
                ("classifier", make_random_forest(args.seed)),
            ]
        )
        print(f"Fitting random forest with {len(features)} features...", flush=True)
        pipeline.fit(training_features[features], train_sample["target"])
        print("Evaluating frozen validation and test partitions...", flush=True)
        scores = evaluate_holdouts(args.input, features, pipeline, split, len(frame))
        validation_scores = scores[split.validation]
        test_scores = scores[split.test]
        validation_predictions = (validation_scores > 0.5).astype("uint8")
        test_predictions = (test_scores > 0.5).astype("uint8")
        test_prediction_series = pd.Series(test_predictions, index=test.index)

        source_label_recall: dict[str, float] = {}
        for label, rows in test.groupby("Label", sort=True, observed=True):
            if str(label).casefold() != "benign":
                source_label_recall[str(label)] = float(
                    (test_prediction_series.loc[rows.index] == 1).mean()
                )

        validation_metrics = binary_metrics(
            validation["target"], validation_predictions, validation_scores
        )
        test_metrics = binary_metrics(test["target"], test_predictions, test_scores)
        test_has_both_classes = test["target"].nunique() == 2

        report = {
            "input_sha256": input_sha256,
            "training_sample_index_sha256": hashlib.sha256(
                train_sample.index.to_numpy(dtype="int64").tobytes()
            ).hexdigest(),
            "seed": args.seed,
            "environment": {
                "python": platform.python_version(),
                **{
                    name: version(name)
                    for name in ("numpy", "pandas", "scikit-learn", "joblib")
                },
            },
            "model_parameters": pipeline.named_steps["classifier"].get_params(),
            "project_target_accuracy": 0.98,
            "target_met_on_test": bool(
                test_has_both_classes and test_metrics["accuracy"] >= 0.98
            ),
            "test_contains_benign_and_attack": test_has_both_classes,
            "model": "RandomForestClassifier",
            "feature_set": args.feature_set,
            "feature_count": len(features),
            "features": features,
            "excluded_all_missing_features": all_empty,
            "input_file": str(args.input.resolve()),
            "rows_total": len(frame),
            "labels_original": {
                str(k): int(v) for k, v in frame["Label"].value_counts().items()
            },
            "target_mapping": "BENIGN -> 0; every other supplied label -> 1",
            "time_split": {
                "train_fraction": 0.70,
                "validation_fraction": 0.15,
                "test_fraction": 0.15,
                "boundary_timestamps_utc": list(split.boundaries),
                "partitions": {
                    name: {
                        "rows": len(frame.iloc[indexes]),
                        "time_range_utc": time_range(frame.iloc[indexes]["Timestamp"]),
                        "target_counts": {
                            "benign": int((frame.iloc[indexes]["target"] == 0).sum()),
                            "attack": int((frame.iloc[indexes]["target"] == 1).sum()),
                        },
                        "original_label_counts": {
                            str(k): int(v)
                            for k, v in frame.iloc[indexes]["Label"]
                            .value_counts()
                            .items()
                        },
                    }
                    for name, indexes in partitions.items()
                },
            },
            "training_sample": {
                "max_rows_per_original_label": args.max_train_rows_per_label,
                "rows_used": len(train_sample),
                "rows_by_original_label": {
                    str(k): int(v)
                    for k, v in train_sample["Label"].value_counts().items()
                },
            },
            "validation_metrics_at_threshold_0_5": validation_metrics,
            "test_metrics_at_threshold_0_5": test_metrics,
            "attack_recall_by_original_label_test": source_label_recall,
            "threshold": 0.5,
            "notes": [
                "The 98% accuracy is a project target, not a guarantee.",
                "Test rows retain their natural distribution and were not resampled.",
                "Timestamp, flow IDs, and raw IP addresses were not model inputs.",
                "Validation is reported separately; the initial threshold is fixed at 0.5.",
                "The 98% target is not counted as met unless the test partition contains both classes.",
                "This model uses offline CSV features; live feature parity is not asserted.",
                "Naive source timestamps are assigned UTC for ordering only; source timezone is unverified.",
                "All-missing features are identified on the training sample only.",
            ],
        }

        args.output_dir.mkdir(parents=True, exist_ok=True)
        model_path = args.output_dir / f"random-forest-{args.feature_set}.joblib"
        report_path = args.output_dir / f"metrics-{args.feature_set}.json"
        joblib.dump(
            {
                "pipeline": pipeline,
                "features": features,
                "feature_set": args.feature_set,
                "target_mapping": "BENIGN -> 0; every other supplied label -> 1",
            },
            model_path,
        )
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        print(f"Model: {model_path}")
        print(f"Metrics: {report_path}")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Training failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
