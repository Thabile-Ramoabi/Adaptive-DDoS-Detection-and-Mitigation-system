"""Decision and report checks on fixtures, not project performance evidence."""

import json
import sys

import evaluate_frozen as frozen
import numpy as np
import pandas as pd
import pytest


def test_strict_schema_and_feature_order():
    features = ["Protocol", "Flow Duration"]
    header = features + frozen.METADATA
    frozen.validate_header(list(reversed(header)), features)
    for bad in [header[:-1], header + ["unexpected"], header + ["Protocol"]]:
        with pytest.raises(ValueError):
            frozen.validate_header(bad, features)
    frame = pd.DataFrame({"Flow Duration": [2], "Protocol": [6]})
    assert list(frozen.feature_values(frame, features)) == features
    assert (
        frozen.feature_values(frame, features).dtypes.tolist()
        == [np.dtype("float32")] * 2
    )
    with pytest.raises(ValueError):
        frozen.feature_values(
            pd.DataFrame({"Protocol": ["bad"], "Flow Duration": [2]}), features
        )


def test_label_mapping_is_explicit_and_frozen():
    mapping = {"BENIGN": 0, "Syn": 1, "UDPLag": 1, "UDP-lag": 1}
    assert frozen.map_labels(
        pd.Series([" BENIGN ", "Syn", "UDPLag", "UDP-lag"]), mapping
    ).tolist() == [0, 1, 1, 1]
    for labels in [["UNKNOWN"], [""], [None]]:
        with pytest.raises(ValueError):
            frozen.map_labels(pd.Series(labels), mapping)
    with pytest.raises(ValueError):
        frozen.map_labels(pd.Series(["BENIGN"]), {"BENIGN": 1})


def test_frozen_threshold_ties_and_missing_class_metrics():
    threshold = frozen.THRESHOLD
    assert frozen.frozen_predictions(
        [np.nextafter(threshold, 0), threshold, np.nextafter(threshold, 1)]
    ).tolist() == [False, True, True]
    report = frozen.summarize(
        np.array([0, 0, 1]),
        np.array([0, threshold, 1]),
        np.array(["BENIGN", "BENIGN", "Syn"]),
    )
    assert report["confusion_matrix"] == [[1, 1], [0, 1]]
    assert report["false_positive_count"] == 1
    assert report["average_precision"] == 1
    assert report["fpr_le_1_percent"] is False
    single = frozen.summarize(np.array([1]), np.array([1]), np.array(["Syn"]))
    assert single["benign_recall"] is None
    assert single["balanced_accuracy"] is None
    assert single["average_precision"] is None
    assert single["acceptance"]["benign_recall"] is None
    assert frozen.wilson(0, 0) is None
    np.testing.assert_allclose(frozen.wilson(0, 100), [0, 0.0369934982], atol=1e-9)


def test_missing_and_nonfinite_handling_preserves_sentinels():
    frame = pd.DataFrame(
        {"Flow Bytes/s": ["", "inf"], "Init_Win_bytes_forward": [-1, -1]}
    )
    values = frozen.feature_values(frame, list(frame))
    assert values["Flow Bytes/s"].isna().all()
    assert values["Init_Win_bytes_forward"].tolist() == [-1, -1]
    with pytest.raises(ValueError, match="not cleaned"):
        frozen.feature_values(
            pd.DataFrame({"Fwd Header Length": [-1]}), ["Fwd Header Length"]
        )


def test_overlap_screen_ignores_relabel_and_column_order():
    frame = pd.DataFrame(
        {
            "Protocol": [6],
            "Timestamp": ["2020-01-01T00:00:00Z"],
            "Flow ID": ["f"],
            "Source IP": ["1.2.3.4"],
            "Destination IP": ["5.6.7.8"],
            "Label": ["BENIGN"],
        }
    )
    original = frozen.fingerprints(frame, ["Protocol"])
    frame["Label"] = "Syn"
    assert (
        frozen.fingerprints(frame[list(reversed(frame.columns))], ["Protocol"])
        == original
    )
    frame["Timestamp"] = "2020-01-02T00:00:00Z"
    assert frozen.fingerprints(frame, ["Protocol"]) != original


def test_cli_reports_groups_and_rejects_prior_rows(tmp_path, monkeypatch):
    features = [f"f{i}" for i in range(80)]
    base = tmp_path / "artifacts"
    base.mkdir()
    previous = tmp_path / "data/processed/cic-ddos-2019/cleaned.csv.gz"
    previous.parent.mkdir(parents=True)
    frame = pd.DataFrame({name: [0, 1] for name in features})
    frame = frame.assign(
        Timestamp=["2020-01-01T00:00:00Z", "2020-01-01T00:00:01Z"],
        Label=["BENIGN", "Syn"],
        Capture="capture1",
        Window="window1",
        **{"Flow ID": ["a", "b"], "Source IP": "1.2.3.4", "Destination IP": "5.6.7.8"},
    )
    old = frame.copy()
    old["Timestamp"] = ["2019-01-01T00:00:00Z", "2019-01-01T00:00:01Z"]
    old.to_csv(previous, index=False)
    source = tmp_path / "new.csv"
    frame.to_csv(source, index=False)
    model = base / "random-forest-all.joblib"
    model.write_bytes(b"fixture only")
    (base / "metrics-all.json").write_text(
        json.dumps({"features": features, "input_sha256": frozen.digest(previous)})
    )
    manifest = {
        "csv_sha256": frozen.digest(source),
        "source_uri": "fixture",
        "source_capture_sha256": "fixture",
        "exporter_version": "fixture",
        "exporter_config": "fixture",
        "feature_definitions": {
            name: {"definition": "fixture", "units": "fixture", "evidence": "fixture"}
            for name in features
        },
        "timezone_and_date_conversion": "UTC",
        "label_ground_truth": "fixture",
        "label_mapping": {"BENIGN": 0, "Syn": 1},
        "captures": {
            "capture1": {
                "source_sha256": "fixture",
                "windows": {
                    "window1": {
                        "start": "2020-01-01T00:00:00Z",
                        "end": "2020-01-02T00:00:00Z",
                    }
                },
            }
        },
        "independence_review": {
            key: True
            for key in [
                "reviewer",
                "evidence",
                "unused_in_fitting_preprocessing_validation_test",
                "definition_parity_review",
                "capture_day_window_overlap",
                "near_duplicate_review",
                "complete_windows_review",
            ]
        },
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))

    class Pipeline:
        feature_names_in_ = features
        classes_ = np.array([0, 1])

        def predict_proba(self, values):
            return np.column_stack([1 - values.f0, values.f0])

    monkeypatch.setattr(frozen, "ROOT", tmp_path)
    monkeypatch.setattr(frozen, "BASE", base)
    monkeypatch.setattr(frozen, "MODEL_SHA256", frozen.digest(model))
    monkeypatch.setattr(
        frozen.joblib,
        "load",
        lambda path: {"pipeline": Pipeline(), "features": features},
    )
    output = tmp_path / "result"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "evaluate_frozen.py",
            "--input",
            str(source),
            "--manifest",
            str(manifest_path),
            "--output-dir",
            str(output),
        ],
    )
    frozen.main()
    report = json.loads((output / "report.json").read_text())
    assert report["overall"]["confusion_matrix"] == [[1, 0], [0, 1]]
    assert report["per_capture"]["capture1"]["rows"] == 2
    assert report["per_window"][0]["rows"] == 2
    with pytest.raises(ValueError, match="already exists"):
        frozen.main()
    frame.to_csv(previous, index=False)
    (base / "metrics-all.json").write_text(
        json.dumps({"features": features, "input_sha256": frozen.digest(previous)})
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "evaluate_frozen.py",
            "--input",
            str(source),
            "--manifest",
            str(manifest_path),
            "--output-dir",
            str(tmp_path / "rejected"),
        ],
    )
    with pytest.raises(ValueError, match="not independent"):
        frozen.main()
    assert not (tmp_path / "rejected").exists()


def test_numeric_missing_tokens_match_original_csv_parser():
    import io

    tokens = frozen.FEATURE_NA_TOKENS
    source = "value,other\n" + "".join(f"{token},1\n" for token in tokens)
    original = pd.read_csv(io.StringIO(source), dtype="float32")
    candidate = pd.read_csv(io.StringIO(source), dtype="string", keep_default_na=False)
    values = frozen.feature_values(candidate, ["value", "other"])
    np.testing.assert_array_equal(values.to_numpy(), original.to_numpy())
