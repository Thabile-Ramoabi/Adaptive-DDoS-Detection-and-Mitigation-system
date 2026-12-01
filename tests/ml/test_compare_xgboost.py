"""Focused membership and operating-policy checks; no performance assertions."""

import numpy as np
import pytest
from compare_xgboost import index_hash, metric_report, verify_sample
from threshold_analysis import attack_probability, select_threshold


def test_exact_membership_required():
    indexes = np.array([1, 3, 7], dtype="int64")
    expected = index_hash(indexes)
    assert verify_sample(indexes, expected) == expected
    for different in ([1, 3, 8], [7, 3, 1], [1, 3]):
        with pytest.raises(ValueError, match="membership hash mismatch"):
            verify_sample(different, expected)


def test_probability_column_and_threshold_equality():
    class Model:
        classes_ = np.array([1, 0])

        def predict_proba(self, values):
            return np.array([[0.6, 0.4], [0.6, 0.4], [0.1, 0.9]])

    scores = attack_probability(Model(), None)
    threshold = select_threshold([1, 1, 0], scores)
    assert threshold == 0.6
    result = metric_report(
        np.array([1, 1, 0]),
        scores,
        threshold,
        np.array(["attack-a", "attack-b", "BENIGN"]),
    )
    assert result["confusion_matrix"] == [[1, 0], [0, 2]]
    assert result["class_order"] == ["BENIGN", "ATTACK"]
    assert all(result["acceptance"].values())


def test_absent_classes_cannot_pass():
    result = metric_report(
        np.array([1, 1]), np.array([0.8, 0.9]), 0.5, np.array(["attack", "attack"])
    )
    assert result["benign_recall"] is None
    assert result["balanced_accuracy"] is None
    assert result["average_precision"] is None
    assert not result["acceptance"]["benign_recall"]
    assert not result["acceptance"]["fpr_le_1_percent"]


def test_native_booster_export_and_best_iteration(tmp_path):
    xgb = pytest.importorskip("xgboost")
    values = np.arange(16, dtype="float32").reshape(8, 2)
    target = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    model = xgb.XGBClassifier(
        n_estimators=3,
        max_depth=1,
        min_child_weight=0,
        n_jobs=2,
        random_state=42,
        eval_metric="logloss",
        early_stopping_rounds=1,
    )
    model.fit(values, target, eval_set=[(values, target)], verbose=False)
    path = tmp_path / "native.ubj"
    model.get_booster().save_model(path)
    restored = xgb.Booster()
    restored.load_model(path)
    np.testing.assert_array_equal(
        attack_probability(model, values),
        restored.predict(
            xgb.DMatrix(values), iteration_range=(0, model.best_iteration + 1)
        ),
    )
