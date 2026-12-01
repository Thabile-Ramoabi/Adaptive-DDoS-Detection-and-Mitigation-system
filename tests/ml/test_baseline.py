import csv
import json
import subprocess
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from data.clean import clean_csv
from data.split import chronological_split
from evaluate import binary_metrics
from features.transform import make_preprocessor, select_numeric_features

ROOT = Path(__file__).resolve().parents[2]


def test_chronological_ties_and_complete_partition():
    times = pd.Series(
        pd.to_datetime(["2020-01-01"] * 14 + ["2020-01-02"] * 3 + ["2020-01-03"] * 3)
    )
    split = chronological_split(times)
    assert times.iloc[split.train].max() < times.iloc[split.validation].min()
    assert times.iloc[split.validation].max() < times.iloc[split.test].min()
    assert sorted(np.concatenate([split.train, split.validation, split.test])) == list(
        range(20)
    )
    with pytest.raises(ValueError, match="empty"):
        chronological_split(pd.Series(["2020-01-01"] * 10))


def test_train_only_imputation_and_feature_exclusions():
    imputer = make_preprocessor().fit([[1], [3], [np.nan]])
    assert imputer.transform([[1000], [np.nan]])[1, 0] == 2
    header = [
        "Flow ID",
        "Timestamp",
        "Label",
        "Source IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "Inbound",
        "Flow Duration",
    ]
    assert select_numeric_features(header, "without_context") == ["Flow Duration"]
    assert len(select_numeric_features(header)) == 5


def test_metrics_with_missing_class():
    metrics = binary_metrics([0, 0, 1, 1], [0, 1, 1, 1])
    assert metrics["accuracy"] == 0.75
    assert metrics["attack_recall"] == 1
    assert metrics["false_positive_rate"] == 0.5
    assert binary_metrics([1, 1], [1, 1])["false_positive_rate"] is None


def test_cleaner_preserves_source_and_rejects_duplicate_mismatch(tmp_path):
    source = tmp_path / "raw.csv"
    output = tmp_path / "cleaned.csv.gz"
    header = [
        "Fwd Header Length",
        "Fwd Header Length.1",
        "Bwd Header Length",
        "min_seg_size_forward",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
        "Label",
        "Protocol",
    ]
    with source.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerow([-2, -2, 0, -1, "Infinity", 3, -1, -1, "BENIGN", 6])
    before = source.read_bytes()
    audit = clean_csv(source, output)
    assert source.read_bytes() == before
    assert audit["rows_written"] == 1
    result = pd.read_csv(output)
    assert "Fwd Header Length.1" not in result
    assert pd.isna(result.loc[0, "Fwd Header Length"])
    assert result.loc[0, "Init_Win_bytes_forward"] == -1
    source.write_bytes(before.replace(b"-2,-2", b"-2,-3"))
    with pytest.raises(ValueError, match="mismatch"):
        clean_csv(source, tmp_path / "rejected.csv.gz")
    assert not (tmp_path / "rejected.csv.gz").exists()


@pytest.mark.parametrize("feature_set", ["all", "without_context"])
def test_training_cli_freezes_split_and_fits_only_training(tmp_path, feature_set):
    source = tmp_path / "cleaned.csv.gz"
    rows = 100
    pd.DataFrame(
        {
            "Timestamp": pd.date_range("2020-01-01", periods=rows, freq="s"),
            "Label": ["BENIGN", "ATTACK"] * 50,
            "Flow Duration": [2.0] * 70 + [10000.0] * 30,
            "Protocol": [6, 17] * 50,
            "only_test": [np.nan] * 85 + [1.0] * 15,
            "Source IP": ["1.2.3.4"] * rows,
        }
    ).to_csv(source, index=False)
    original_bytes = source.read_bytes()
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "ml/train.py"),
            "--input",
            str(source),
            "--output-dir",
            str(tmp_path / "models"),
            "--feature-set",
            feature_set,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(
        (tmp_path / "models" / f"metrics-{feature_set}.json").read_text()
    )
    assert report["excluded_all_missing_features"] == ["only_test"]
    assert [p["rows"] for p in report["time_split"]["partitions"].values()] == [
        70,
        15,
        15,
    ]
    artifact = joblib.load(tmp_path / "models" / f"random-forest-{feature_set}.joblib")
    statistic = artifact["pipeline"].named_steps["preprocess"].statistics_[0]
    assert statistic == 2.0
    assert source.read_bytes() == original_bytes
