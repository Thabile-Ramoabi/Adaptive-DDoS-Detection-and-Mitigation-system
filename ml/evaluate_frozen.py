"""Evaluate only the frozen candidate on a new, provenance-reviewed labelled CSV."""

import argparse
import csv
import json
import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from evaluate import binary_metrics
from sklearn.metrics import average_precision_score
from threshold_analysis import attack_probability, digest, save

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "artifacts/models/cic-ddos-binary"
THRESHOLD = 0.06613759832355048
MODEL_SHA256 = "816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b"
FEATURE_NA_TOKENS = [
    "",
    "#N/A",
    "#N/A N/A",
    "#NA",
    "-1.#IND",
    "-1.#QNAN",
    "-NaN",
    "-nan",
    "1.#IND",
    "1.#QNAN",
    "<NA>",
    "N/A",
    "NA",
    "NULL",
    "NaN",
    "None",
    "n/a",
    "nan",
    "null",
]
METADATA = [
    "Timestamp",
    "Label",
    "Capture",
    "Window",
    "Flow ID",
    "Source IP",
    "Destination IP",
]


def validate_header(header, features):
    if len(header) != len(set(header)):
        raise ValueError("Duplicate CSV columns")
    missing = set(features + METADATA) - set(header)
    extra = set(header) - set(features + METADATA)
    if missing or extra:
        raise ValueError(
            f"Incompatible schema: missing={sorted(missing)}, extra={sorted(extra)}"
        )


def map_labels(labels, mapping):
    # Explicit manifest vocabulary validates labels before baseline casefold semantics.
    labels = labels.astype("string").str.strip()
    if labels.isna().any() or labels.eq("").any() or not set(labels) <= set(mapping):
        raise ValueError("Blank, missing or unapproved label")
    expected = {label: int(label.casefold() != "benign") for label in mapping}
    if mapping != expected or any(type(v) is not int for v in mapping.values()):
        raise ValueError(
            "Label mapping conflicts with frozen BENIGN=0, other approved labels=1"
        )
    return labels.map(mapping).to_numpy(dtype="uint8")


def feature_values(frame, features):
    # Same dtype, nonfinite handling and saved imputer as the original model.
    values = (
        frame.loc[:, features]
        .replace(FEATURE_NA_TOKENS, "")
        .apply(pd.to_numeric, errors="raise")
        .astype("float32")
    )
    values = values.replace([np.inf, -np.inf], np.nan)
    for name in ("Fwd Header Length", "Bwd Header Length", "min_seg_size_forward"):
        if name in values and (values[name] < 0).any():
            raise ValueError(f"Input is not cleaned: negative {name}")
    return values


def frozen_predictions(scores):
    return np.asarray(scores) >= THRESHOLD


def wilson(fp, n):
    if not n:
        return None
    z = 1.959963984540054
    p, denominator = fp / n, 1 + z * z / n
    center = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return [max(0.0, center - half), min(1.0, center + half)]


def summarize(y, scores, labels):
    predictions = frozen_predictions(scores)
    result = binary_metrics(y, predictions, scores)
    tn, fp = result["confusion_matrix"][0]
    fn, tp = result["confusion_matrix"][1]
    both = bool((tn + fp) and (fn + tp))
    result.update(
        class_order=["BENIGN", "ATTACK"],
        false_positive_count=fp,
        benign_sample_count=tn + fp,
        fpr_wilson_95=wilson(fp, tn + fp),
        attack_precision=float(tp / (tp + fp)) if tp + fp else None,
        balanced_accuracy=(result["benign_recall"] + result["attack_recall"]) / 2
        if both
        else None,
        average_precision=float(average_precision_score(y, scores)) if both else None,
        acceptance={
            key: None if result[key] is None else bool(result[key] >= 0.90)
            for key in ("accuracy", "attack_recall", "benign_recall")
        },
        fpr_le_1_percent=None if not tn + fp else bool(fp / (tn + fp) <= 0.01),
        original_label_counts={
            str(label): int((labels == label).sum()) for label in np.unique(labels)
        },
        per_original_attack={
            str(label): {
                "support": int((labels == label).sum()),
                "recall": float(predictions[labels == label].mean()),
            }
            for label in np.unique(labels)
            if label.casefold() != "benign"
        },
    )
    return result


def fingerprints(frame, features):
    """Exact model-input plus flow identity screen; excludes labels to detect relabels.

    Two seeded 64-bit hashes are a screening fingerprint, not proof of no
    near duplicates. float32 conversion intentionally matches model input.
    """
    canonical = feature_values(frame, features).copy()
    for name in ("Flow ID", "Source IP", "Destination IP"):
        canonical[name] = frame[name].astype("string").str.strip()
    canonical["Timestamp"] = pd.to_datetime(
        frame.Timestamp, format="ISO8601", utc=True, errors="raise"
    ).astype("int64")
    a = pd.util.hash_pandas_object(
        canonical, index=False, hash_key="0123456789abcdef"
    ).to_numpy()
    b = pd.util.hash_pandas_object(
        canonical, index=False, hash_key="fedcba9876543210"
    ).to_numpy()
    return list(zip(a.tolist(), b.tolist()))


def validate_manifest(manifest, input_path, features):
    required = [
        "csv_sha256",
        "source_uri",
        "source_capture_sha256",
        "exporter_version",
        "exporter_config",
        "feature_definitions",
        "timezone_and_date_conversion",
        "label_ground_truth",
        "label_mapping",
        "captures",
        "independence_review",
    ]
    for key in required:
        if key not in manifest or not manifest[key]:
            raise ValueError(f"Missing provenance field: {key}")
    if digest(input_path) != manifest["csv_sha256"]:
        raise ValueError("Input SHA256 differs from reviewed manifest")
    if set(manifest["feature_definitions"]) != set(features):
        raise ValueError(
            "Manifest must document definitions/units for all frozen features"
        )
    for name, definition in manifest["feature_definitions"].items():
        if not isinstance(definition, dict) or any(
            not isinstance(definition.get(key), str) or not definition[key].strip()
            for key in ("definition", "units", "evidence")
        ):
            raise ValueError(f"Unverified feature definition/units/evidence: {name}")
    for key in (
        "reviewer",
        "evidence",
        "unused_in_fitting_preprocessing_validation_test",
        "definition_parity_review",
        "capture_day_window_overlap",
        "near_duplicate_review",
        "complete_windows_review",
    ):
        if not manifest["independence_review"].get(key):
            raise ValueError(f"Missing independence review: {key}")
    if (
        manifest["independence_review"][
            "unused_in_fitting_preprocessing_validation_test"
        ]
        is not True
    ):
        raise ValueError(
            "Data must be unused in all previous fitting and evaluation stages"
        )
    if not isinstance(manifest["label_mapping"], dict):
        raise TypeError("label_mapping must be an explicit dictionary")
    map_labels(pd.Series(list(manifest["label_mapping"])), manifest["label_mapping"])
    for capture, record in manifest["captures"].items():
        if not capture or not record.get("source_sha256") or not record.get("windows"):
            raise ValueError(
                "Each capture needs source hash and explicit complete windows"
            )
        for window, bounds in record["windows"].items():
            start, end = pd.to_datetime(
                [bounds["start"], bounds["end"]], format="ISO8601", utc=True
            )
            if not window or start >= end:
                raise ValueError("Invalid capture/window bounds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        raise ValueError(
            "Output directory already exists; preserve earlier evaluations"
        )
    model_path = BASE / "random-forest-all.joblib"
    if digest(model_path) != MODEL_SHA256:
        raise ValueError("Frozen model SHA256 mismatch")
    artifact = joblib.load(model_path)
    pipeline, features = artifact["pipeline"], artifact["features"]
    baseline = json.loads((BASE / "metrics-all.json").read_text())
    if features != baseline["features"] or len(features) != 80:
        raise ValueError("Frozen feature order mismatch")
    if list(pipeline.feature_names_in_) != features:
        raise ValueError("Fitted pipeline feature order mismatch")
    manifest = json.loads(args.manifest.read_text())
    validate_manifest(manifest, args.input, features)
    from data.clean import open_text

    with open_text(args.input, "r") as stream:
        validate_header(next(csv.reader(stream)), features)
    previous = ROOT / "data/processed/cic-ddos-2019/cleaned.csv.gz"
    if digest(previous) != baseline["input_sha256"]:
        raise ValueError(
            "Prior-data reference hash mismatch; overlap screen unavailable"
        )
    parts, keys = [], set()
    for frame in pd.read_csv(
        args.input, keep_default_na=False, dtype="string", chunksize=50_000
    ):
        for name in METADATA:
            if frame[name].str.strip().eq("").any():
                raise ValueError(f"Blank required metadata: {name}")
        y = map_labels(frame.Label, manifest["label_mapping"])
        times = pd.to_datetime(
            frame.Timestamp, format="ISO8601", utc=True, errors="raise"
        )
        for (capture, window), rows in frame.groupby(["Capture", "Window"], sort=False):
            try:
                bounds = manifest["captures"][capture]["windows"][window]
            except KeyError as exc:
                raise ValueError("Undeclared capture/window") from exc
            start, end = pd.to_datetime(
                [bounds["start"], bounds["end"]], format="ISO8601", utc=True
            )
            if not (
                (times.loc[rows.index] >= start) & (times.loc[rows.index] < end)
            ).all():
                raise ValueError("Row outside declared half-open window")
        keys.update(fingerprints(frame, features))
        scores = attack_probability(pipeline, feature_values(frame, features))
        parts.append(
            pd.DataFrame(
                {
                    "target": y,
                    "score": scores,
                    "Label": frame.Label.str.strip(),
                    "Capture": frame.Capture,
                    "Window": frame.Window,
                    "Timestamp": times,
                }
            )
        )
    if not parts:
        raise ValueError("Empty evaluation CSV")
    overlaps = 0
    for frame in pd.read_csv(
        previous, dtype="string", keep_default_na=False, chunksize=50_000
    ):
        overlaps += sum(key in keys for key in fingerprints(frame, features))
    if overlaps:
        raise ValueError(
            f"Rejected: {overlaps} prior rows match candidate fingerprints; not independent"
        )
    result = pd.concat(parts, ignore_index=True)

    def group_report(rows):
        return {
            **summarize(
                rows.target.to_numpy(), rows.score.to_numpy(), rows.Label.to_numpy()
            ),
            "rows": len(rows),
            "timestamp_start": rows.Timestamp.min().isoformat(),
            "timestamp_end": rows.Timestamp.max().isoformat(),
        }

    report = {
        "threshold": THRESHOLD,
        "decision": "score >= threshold",
        "model_sha256": MODEL_SHA256,
        "features": features,
        "manifest": manifest,
        "manifest_sha256": digest(args.manifest),
        "exact_fingerprint_overlap_prior_rows": overlaps,
        "independence_status": "Manifest-reviewed; exact model-input/flow fingerprints screened. Near-duplicate and campaign independence depend on source evidence.",
        "interval_limitations": "95% Wilson intervals assume independent Bernoulli rows. Correlated flows/captures limit generalization; they are not deployment guarantees.",
        "overall": group_report(result),
        "per_capture": {str(k): group_report(v) for k, v in result.groupby("Capture")},
        "per_window": [
            {"capture": str(c), "window": str(w), **group_report(v)}
            for (c, w), v in result.groupby(["Capture", "Window"])
        ],
    }
    # Refuse success if inputs changed while reading.
    if (
        digest(args.input) != manifest["csv_sha256"]
        or digest(model_path) != MODEL_SHA256
    ):
        raise ValueError("Input/model changed during evaluation")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    save(args.output_dir / "report.json", report)
    print(json.dumps(report["overall"], indent=2))


if __name__ == "__main__":
    main()
