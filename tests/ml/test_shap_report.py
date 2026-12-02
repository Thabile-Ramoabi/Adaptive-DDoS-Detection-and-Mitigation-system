"""DEF-002: Tests for ml/explain/shap_report.py — pure functions only.

Artifact-dependent paths (explain_rf, explain_xgboost, explain_lstm) are
skipped; they require real model files that are not present in CI.
"""
import hashlib
import json
import tempfile
from pathlib import Path

import numpy as np
import pytest

# ---------------------------------------------------------------------------
# Import guard
# ---------------------------------------------------------------------------
shap_report = pytest.importorskip(
    "ml.explain.shap_report",
    reason="ml.explain.shap_report not importable",
)

balanced_accuracy   = shap_report.balanced_accuracy
permutation_importance = shap_report.permutation_importance
sha256_file         = shap_report.sha256_file
save                = shap_report.save
_bar_chart_svg      = shap_report._bar_chart_svg
_cross_classifier_svg = shap_report._cross_classifier_svg
N_REPEATS           = shap_report.N_REPEATS
PERMUTATION_SEED    = shap_report.PERMUTATION_SEED
TOP_N               = shap_report.TOP_N
CROSS_TOP_N         = shap_report.CROSS_TOP_N


# ===========================================================================
# balanced_accuracy
# ===========================================================================

class TestBalancedAccuracy:
    def test_perfect_all_ones(self):
        y = np.array([1, 1, 1, 0, 0, 0])
        p = np.array([1, 1, 1, 0, 0, 0])
        assert balanced_accuracy(y, p) == pytest.approx(1.0)

    def test_perfect_all_zeros(self):
        y = np.array([0, 0, 0, 0])
        p = np.array([0, 0, 0, 0])
        # Only negatives — TNR = 1.0, TPR defaults to 0.0 → 0.5
        assert balanced_accuracy(y, p) == pytest.approx(0.5)

    def test_all_positives_only(self):
        y = np.array([1, 1, 1])
        p = np.array([1, 1, 1])
        # Only positives — TPR = 1.0, TNR defaults to 0.0 → 0.5
        assert balanced_accuracy(y, p) == pytest.approx(0.5)

    def test_half_half_even(self):
        y = np.array([1, 1, 0, 0])
        p = np.array([1, 0, 0, 1])  # 1 TP, 1 FN, 1 TN, 1 FP
        # TPR = 0.5, TNR = 0.5 → 0.5
        assert balanced_accuracy(y, p) == pytest.approx(0.5)

    def test_all_wrong(self):
        y = np.array([1, 1, 0, 0])
        p = np.array([0, 0, 1, 1])  # 0 TP, 0 TN
        assert balanced_accuracy(y, p) == pytest.approx(0.0)

    def test_returns_float(self):
        y = np.array([1, 0])
        p = np.array([1, 0])
        result = balanced_accuracy(y, p)
        assert isinstance(result, float)

    def test_large_imbalanced(self):
        rng = np.random.default_rng(0)
        y = np.array([1] * 10 + [0] * 1000)
        p = rng.integers(0, 2, size=len(y))
        result = balanced_accuracy(y, p)
        assert 0.0 <= result <= 1.0


# ===========================================================================
# permutation_importance
# ===========================================================================

class TestPermutationImportance:
    def _make_data(self, n=200, n_features=5, seed=42):
        rng = np.random.default_rng(seed)
        X = rng.normal(0, 1, (n, n_features)).astype(np.float32)
        # Deterministic binary labels so predict_fn gives real signal
        y = (X[:, 0] > 0).astype(int)
        return X, y

    def test_output_keys(self):
        X, y = self._make_data()
        names = [f"f{i}" for i in range(X.shape[1])]

        def predict_fn(Xp):
            return (Xp[:, 0] > 0).astype(float)

        result = permutation_importance(predict_fn, X, y, names, n_repeats=2, seed=0)
        for key in ("importances_mean", "importances_std", "feature_names",
                    "baseline_balanced_accuracy", "n_repeats", "seed", "method"):
            assert key in result, f"missing key: {key}"

    def test_output_lengths(self):
        X, y = self._make_data(n_features=4)
        names = [f"f{i}" for i in range(4)]
        result = permutation_importance(
            lambda Xp: (Xp[:, 0] > 0).astype(float), X, y, names, n_repeats=2, seed=0
        )
        assert len(result["importances_mean"]) == 4
        assert len(result["importances_std"]) == 4
        assert result["feature_names"] == names

    def test_informative_feature_ranks_first(self):
        """Feature 0 drives labels — should have highest importance."""
        X, y = self._make_data(n_features=5, n=300)
        names = [f"f{i}" for i in range(5)]

        def predict_fn(Xp):
            return (Xp[:, 0] > 0).astype(float)

        result = permutation_importance(predict_fn, X, y, names, n_repeats=5, seed=1)
        means = result["importances_mean"]
        assert means[0] == max(means), "informative feature must have highest importance"

    def test_zero_importance_for_noise(self):
        """A constant-output predictor → all importances ~0."""
        X, y = self._make_data(n_features=4)
        names = [f"f{i}" for i in range(4)]
        # Predict always 0.9 — permuting any feature changes nothing
        result = permutation_importance(
            lambda Xp: np.full(len(Xp), 0.9), X, y, names, n_repeats=3, seed=0
        )
        for m in result["importances_mean"]:
            assert abs(m) < 1e-9

    def test_baseline_bounded(self):
        X, y = self._make_data()
        names = [f"f{i}" for i in range(X.shape[1])]
        result = permutation_importance(
            lambda Xp: (Xp[:, 0] > 0).astype(float), X, y, names, n_repeats=2, seed=0
        )
        assert 0.0 <= result["baseline_balanced_accuracy"] <= 1.0

    def test_metadata_passthrough(self):
        X, y = self._make_data(n_features=3)
        names = ["a", "b", "c"]
        result = permutation_importance(
            lambda Xp: np.zeros(len(Xp)), X, y, names, n_repeats=4, seed=99
        )
        assert result["n_repeats"] == 4
        assert result["seed"] == 99
        assert result["method"] == "mean_decrease_balanced_accuracy"


# ===========================================================================
# sha256_file
# ===========================================================================

class TestSha256File:
    def test_known_digest(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test.bin"
            content = b"hello world\n"
            p.write_bytes(content)
            expected = hashlib.sha256(content).hexdigest()
            assert sha256_file(p) == expected

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "empty.bin"
            p.write_bytes(b"")
            expected = hashlib.sha256(b"").hexdigest()
            assert sha256_file(p) == expected

    def test_returns_string_of_64_chars(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "data.bin"
            p.write_bytes(b"abc")
            digest = sha256_file(p)
            assert isinstance(digest, str)
            assert len(digest) == 64

    def test_different_files_different_digests(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "a.bin"
            p2 = Path(td) / "b.bin"
            p1.write_bytes(b"aaa")
            p2.write_bytes(b"bbb")
            assert sha256_file(p1) != sha256_file(p2)


# ===========================================================================
# save
# ===========================================================================

class TestSave:
    def test_round_trip_dict(self, monkeypatch):
        with tempfile.TemporaryDirectory() as td:
            monkeypatch.setattr(shap_report, "ROOT", Path(td))
            obj = {"key": [1, 2, 3], "nested": {"a": 0.5}}
            p = Path(td) / "out.json"
            save(p, obj)
            assert p.exists()
            loaded = json.loads(p.read_text())
            assert loaded == obj

    def test_creates_parent_dirs(self, monkeypatch):
        with tempfile.TemporaryDirectory() as td:
            monkeypatch.setattr(shap_report, "ROOT", Path(td))
            p = Path(td) / "deep" / "nested" / "out.json"
            save(p, {"x": 1})
            assert p.exists()

    def test_overwrites_existing(self, monkeypatch):
        with tempfile.TemporaryDirectory() as td:
            monkeypatch.setattr(shap_report, "ROOT", Path(td))
            p = Path(td) / "out.json"
            save(p, {"v": 1})
            save(p, {"v": 2})
            loaded = json.loads(p.read_text())
            assert loaded["v"] == 2


# ===========================================================================
# _bar_chart_svg
# ===========================================================================

class TestBarChartSvg:
    def _default_args(self):
        names = [f"feature_{i}" for i in range(10)]
        importances = list(np.linspace(1.0, 0.1, 10))
        stds = [0.05] * 10
        return names, importances, stds

    def test_returns_string(self):
        names, imp, stds = self._default_args()
        result = _bar_chart_svg(names, imp, stds, "Test Title", "#dc2626", top_n=5)
        assert isinstance(result, str)

    def test_contains_svg_tag(self):
        names, imp, stds = self._default_args()
        result = _bar_chart_svg(names, imp, stds, "Test Title", "#dc2626", top_n=5)
        assert "<svg" in result and "</svg>" in result

    def test_title_in_output(self):
        names, imp, stds = self._default_args()
        result = _bar_chart_svg(names, imp, stds, "MyChartTitle", "#dc2626", top_n=5)
        assert "MyChartTitle" in result

    def test_top_n_limits_bars(self):
        names = [f"f{i}" for i in range(20)]
        imp   = list(range(20, 0, -1))
        stds  = [0.0] * 20
        result = _bar_chart_svg(names, imp, stds, "T", "#000", top_n=3)
        # Only top-3 feature names should appear
        assert "f0" in result  # highest
        assert "f19" not in result  # lowest, should be cut

    def test_empty_importances_safe(self):
        """Zero features should not raise."""
        result = _bar_chart_svg([], [], [], "empty", "#000", top_n=5)
        assert isinstance(result, str)

    def test_color_in_output(self):
        names, imp, stds = self._default_args()
        color = "#abcdef"
        result = _bar_chart_svg(names, imp, stds, "T", color, top_n=5)
        assert color in result


# ===========================================================================
# _cross_classifier_svg
# ===========================================================================

class TestCrossClassifierSvg:
    def _make_result(self, prefix, n=15):
        return {
            "importances_mean": list(np.linspace(1.0, 0.0, n)),
            "importances_std":  [0.05] * n,
            "feature_names":    [f"{prefix}_feat_{i}" for i in range(n)],
            "baseline_balanced_accuracy": 0.9,
            "n_repeats": 10,
            "seed": 42,
            "method": "mean_decrease_balanced_accuracy",
        }

    def test_returns_svg_string(self):
        rf  = self._make_result("rf")
        xgb = self._make_result("xgb")
        lstm = {
            "importances_mean": list(np.linspace(0.8, 0.0, 30)),
            "importances_std":  [0.02] * 30,
            "feature_names":    [f"win_in_feat_{i}" for i in range(30)],
            "baseline_balanced_accuracy": 0.88,
            "n_repeats": 10,
            "seed": 42,
            "method": "input_x_gradient_saliency",
        }
        result = _cross_classifier_svg(rf, xgb, lstm, top_n=5)
        assert isinstance(result, str)
        assert "<svg" in result

    def test_contains_classifier_labels(self):
        rf  = self._make_result("rf", n=10)
        xgb = self._make_result("xgb", n=10)
        lstm_result = {
            "importances_mean": list(np.linspace(0.5, 0.0, 10)),
            "importances_std":  [0.01] * 10,
            "feature_names":    [f"f{i}" for i in range(10)],
            "baseline_balanced_accuracy": 0.85,
            "n_repeats": 10,
            "seed": 42,
            "method": "input_x_gradient_saliency",
        }
        result = _cross_classifier_svg(rf, xgb, lstm_result, top_n=5)
        # At least one of the classifier names should appear
        assert any(label in result for label in ("RF", "XGB", "LSTM", "Random", "Forest"))


# ===========================================================================
# Module-level constants (regression guard)
# ===========================================================================

class TestConstants:
    def test_n_repeats(self):
        assert N_REPEATS == 10

    def test_permutation_seed(self):
        assert PERMUTATION_SEED == 42

    def test_top_n(self):
        assert TOP_N == 20

    def test_cross_top_n(self):
        assert CROSS_TOP_N == 10
