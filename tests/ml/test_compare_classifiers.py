"""DEF-002: Tests for ml/compare_classifiers.py — pure functions only.

Artifact-dependent runners (run_lstm, run_rf, run_xgboost, load_lstm_sequences)
require real model/collection files and are skipped.
"""
import numpy as np
import pytest

cc = pytest.importorskip(
    "ml.compare_classifiers",
    reason="ml.compare_classifiers not importable",
)

_wilson_ci             = cc._wilson_ci
compute_metrics        = cc.compute_metrics
select_threshold       = cc.select_threshold
build_cic_feature_matrix = cc.build_cic_feature_matrix
benchmark_latency      = cc.benchmark_latency
build_comparison_table = cc.build_comparison_table
_comparison_svg        = cc._comparison_svg

RF_THRESHOLD  = cc.RF_THRESHOLD
XGB_THRESHOLD = cc.XGB_THRESHOLD
LSTM_MAX_FPR  = cc.LSTM_MAX_FPR
SEQUENCE_LENGTH = cc.SEQUENCE_LENGTH
N_FEATURES      = cc.N_FEATURES
LSTM_FEATURES   = cc.LSTM_FEATURES
LSTM_TO_CIC     = cc.LSTM_TO_CIC


# ===========================================================================
# _wilson_ci
# ===========================================================================

class TestWilsonCI:
    def test_zero_denominator_returns_none(self):
        assert _wilson_ci(0, 0) is None

    def test_zero_successes(self):
        lo, hi = _wilson_ci(0, 100)
        assert lo >= 0.0
        assert hi <= 1.0
        assert lo <= hi

    def test_all_successes(self):
        lo, hi = _wilson_ci(100, 100)
        assert lo >= 0.0
        assert hi <= 1.0
        assert lo <= hi

    def test_half_half(self):
        lo, hi = _wilson_ci(50, 100)
        # Interval should be symmetric around 0.5
        assert lo < 0.5 < hi

    def test_returns_tuple_of_two_floats(self):
        result = _wilson_ci(10, 50)
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert all(isinstance(v, float) for v in result)

    def test_bounds_always_valid(self):
        for k, n in [(0, 1), (1, 1), (5, 20), (99, 100)]:
            lo, hi = _wilson_ci(k, n)
            assert 0.0 <= lo <= hi <= 1.0

    def test_custom_z(self):
        lo_95, hi_95 = _wilson_ci(50, 100, z=1.96)
        lo_99, hi_99 = _wilson_ci(50, 100, z=2.576)
        assert lo_99 < lo_95
        assert hi_99 > hi_95


# ===========================================================================
# compute_metrics
# ===========================================================================

class TestComputeMetrics:
    def _balanced_data(self):
        y = np.array([1, 1, 1, 1, 0, 0, 0, 0])
        scores = np.array([0.9, 0.8, 0.7, 0.6, 0.4, 0.3, 0.2, 0.1])
        return y, scores

    def test_required_keys_present(self):
        y, scores = self._balanced_data()
        m = compute_metrics(y, scores, threshold=0.5)
        for key in ("threshold", "support", "confusion_matrix",
                    "attack_recall", "false_positive_rate",
                    "benign_recall", "precision", "f1",
                    "roc_auc", "pr_auc", "accuracy"):
            assert key in m, f"missing key: {key}"

    def test_perfect_classifier(self):
        y = np.array([1, 1, 0, 0])
        scores = np.array([0.9, 0.8, 0.2, 0.1])
        m = compute_metrics(y, scores, threshold=0.5)
        assert m["attack_recall"] == pytest.approx(1.0)
        assert m["false_positive_rate"] == pytest.approx(0.0)
        assert m["accuracy"] == pytest.approx(1.0)

    def test_all_wrong_classifier(self):
        y = np.array([1, 1, 0, 0])
        scores = np.array([0.1, 0.2, 0.9, 0.8])
        m = compute_metrics(y, scores, threshold=0.5)
        assert m["attack_recall"] == pytest.approx(0.0)
        assert m["false_positive_rate"] == pytest.approx(1.0)

    def test_confusion_matrix_sums(self):
        y = np.array([1, 1, 1, 0, 0, 0])
        scores = np.array([0.9, 0.8, 0.3, 0.7, 0.2, 0.1])
        m = compute_metrics(y, scores, threshold=0.5)
        cm = m["confusion_matrix"]
        total = cm["tp"] + cm["fn"] + cm["fp"] + cm["tn"]
        assert total == len(y)

    def test_support_counts(self):
        y = np.array([1, 1, 0, 0, 0])
        scores = np.array([0.8, 0.7, 0.3, 0.2, 0.1])
        m = compute_metrics(y, scores, threshold=0.5)
        assert m["support"]["attack"] == 2
        assert m["support"]["benign"] == 3
        assert m["support"]["total"] == 5

    def test_wilson_ci_present_for_nonzero_counts(self):
        y, scores = self._balanced_data()
        m = compute_metrics(y, scores, threshold=0.5)
        assert m["attack_recall_ci95"] is not None
        assert m["fpr_ci95"] is not None

    def test_all_attack_no_benign(self):
        y = np.array([1, 1, 1])
        scores = np.array([0.9, 0.5, 0.1])
        m = compute_metrics(y, scores, threshold=0.5)
        assert m["false_positive_rate"] is None
        assert m["benign_recall"] is None

    def test_threshold_field_matches(self):
        y, scores = self._balanced_data()
        m = compute_metrics(y, scores, threshold=0.65)
        assert m["threshold"] == pytest.approx(0.65)

    def test_roc_auc_range(self):
        y, scores = self._balanced_data()
        m = compute_metrics(y, scores, threshold=0.5)
        assert 0.0 <= m["roc_auc"] <= 1.0


# ===========================================================================
# select_threshold
# ===========================================================================

class TestSelectThreshold:
    def test_returns_float(self):
        y = np.array([1, 1, 0, 0])
        s = np.array([0.9, 0.8, 0.3, 0.1])
        t = select_threshold(y, s)
        assert isinstance(t, float)

    def test_respects_max_fpr(self):
        rng = np.random.default_rng(42)
        n = 500
        y = np.array([1] * 50 + [0] * 450)
        scores = rng.uniform(0, 1, n)
        max_fpr = 0.01
        t = select_threshold(y, scores, max_fpr=max_fpr)
        preds = (scores >= t).astype(int)
        fp = int(((preds == 1) & (y == 0)).sum())
        n_neg = int((y == 0).sum())
        assert fp / n_neg <= max_fpr + 1e-6

    def test_perfect_scores_full_recall(self):
        """When scores perfectly rank all attacks first, recall = 1.0."""
        y = np.array([1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
        scores = np.array([0.9, 0.8, 0.7, 0.3, 0.3, 0.3, 0.3, 0.3, 0.3, 0.3])
        t = select_threshold(y, scores, max_fpr=0.1)
        preds = (scores >= t).astype(int)
        tp = int(((preds == 1) & (y == 1)).sum())
        assert tp == 3

    def test_always_returns_a_threshold(self):
        """Even if no feasible threshold, must still return something."""
        y = np.array([1, 1, 0, 0])
        # scores so spread that FPR > max_fpr at any threshold that catches attacks
        scores = np.array([0.6, 0.6, 0.6, 0.6])
        t = select_threshold(y, scores, max_fpr=0.001)
        assert isinstance(t, float)


# ===========================================================================
# build_cic_feature_matrix
# ===========================================================================

class TestBuildCicFeatureMatrix:
    def _make_lstm_raw(self, n=10):
        rng = np.random.default_rng(7)
        return rng.uniform(0, 100, (n, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)

    def test_output_shape(self):
        X = self._make_lstm_raw(n=20)
        # Minimal CIC feature list from LSTM_TO_CIC values
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))[:10]
        medians = {f: 0.0 for f in cic_features}
        out = build_cic_feature_matrix(X, cic_features, medians)
        assert out.shape == (20, len(cic_features))

    def test_output_dtype(self):
        X = self._make_lstm_raw(n=5)
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))[:5]
        medians = {f: 1.0 for f in cic_features}
        out = build_cic_feature_matrix(X, cic_features, medians)
        assert out.dtype == np.float32

    def test_unmapped_features_use_median(self):
        X = self._make_lstm_raw(n=4)
        fake_feat = "__unmapped_feature__"
        cic_features = [fake_feat]
        medians = {fake_feat: 99.0}
        out = build_cic_feature_matrix(X, cic_features, medians)
        assert np.allclose(out[:, 0], 99.0)

    def test_missing_median_defaults_zero(self):
        X = self._make_lstm_raw(n=4)
        cic_features = ["__no_median_feat__"]
        out = build_cic_feature_matrix(X, cic_features, {})
        assert np.allclose(out[:, 0], 0.0)

    def test_uses_last_time_step(self):
        """Output should reflect the last time step of raw input, not any other."""
        n = 5
        X = np.zeros((n, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
        # Set last time step to distinctive value at feature 0
        X[:, -1, 0] = 42.0
        X[:, 0, 0]  = 1.0   # first step — should NOT appear in output

        # Find a CIC feature that maps to LSTM feature index 0
        lstm_feat_0 = LSTM_FEATURES[0]
        mapped_cic = LSTM_TO_CIC.get(lstm_feat_0)
        if mapped_cic is None:
            pytest.skip("Feature 0 has no CIC mapping")
        cic_features = [mapped_cic]
        medians = {mapped_cic: 0.0}
        out = build_cic_feature_matrix(X, cic_features, medians)
        assert np.allclose(out[:, 0], 42.0), "must use last time step"


# ===========================================================================
# benchmark_latency
# ===========================================================================

class TestBenchmarkLatency:
    def _make_X(self, n=200):
        return np.random.default_rng(1).normal(0, 1, (n, 10)).astype(np.float32)

    def test_required_keys(self):
        X = self._make_X()
        result = benchmark_latency(lambda x: np.zeros(len(x)), X, n_repeats=3, batch_size=50)
        for k in ("batch_size", "median_ms", "min_ms", "max_ms",
                  "n_repeats", "ms_per_sequence",
                  "cpu_model", "python_version", "numpy_version"):
            assert k in result

    def test_environment_fields_are_strings(self):
        X = self._make_X()
        result = benchmark_latency(lambda x: np.zeros(len(x)), X, n_repeats=2, batch_size=20)
        assert isinstance(result["cpu_model"], str) and result["cpu_model"]
        assert isinstance(result["python_version"], str) and result["python_version"]
        assert isinstance(result["numpy_version"], str) and result["numpy_version"]

    def test_batch_size_passthrough(self):
        X = self._make_X(n=200)
        result = benchmark_latency(lambda x: np.zeros(len(x)), X, n_repeats=2, batch_size=75)
        assert result["batch_size"] == 75

    def test_timing_positive(self):
        X = self._make_X(n=200)
        result = benchmark_latency(lambda x: np.zeros(len(x)), X, n_repeats=3, batch_size=50)
        assert result["median_ms"] >= 0.0
        assert result["min_ms"] >= 0.0
        assert result["max_ms"] >= result["min_ms"]

    def test_ms_per_sequence_consistent(self):
        X = self._make_X(n=200)
        result = benchmark_latency(lambda x: np.zeros(len(x)), X, n_repeats=3, batch_size=50)
        expected = round(result["median_ms"] / result["batch_size"], 4)
        assert result["ms_per_sequence"] == pytest.approx(expected, abs=1e-3)

    def test_n_repeats_passthrough(self):
        X = self._make_X(n=200)
        result = benchmark_latency(lambda x: np.zeros(len(x)), X, n_repeats=7, batch_size=20)
        assert result["n_repeats"] == 7

    def test_slow_function_measurable(self):
        import time
        X = self._make_X(n=200)

        def slow_fn(x):
            time.sleep(0.01)
            return np.zeros(len(x))

        result = benchmark_latency(slow_fn, X, n_repeats=2, batch_size=10)
        assert result["median_ms"] > 5.0  # at least 10ms


# ===========================================================================
# build_comparison_table
# ===========================================================================

class TestBuildComparisonTable:
    def _make_result(self, name, recall=0.9, fpr=0.005, f1=0.85):
        return {
            "model": name,
            "metrics": {
                "attack_recall": recall,
                "false_positive_rate": fpr,
                "f1": f1,
                "roc_auc": 0.98,
                "pr_auc": 0.95,
                "accuracy": 0.99,
                "precision": 0.9,
            },
            "latency": {"median_ms": 5.0, "ms_per_sequence": 0.005},
        }

    def test_returns_dict(self):
        results = [
            self._make_result("LSTM"),
            self._make_result("RandomForest", recall=0.85, fpr=0.008),
            self._make_result("XGBoost", recall=0.88, fpr=0.006),
        ]
        table = build_comparison_table(results)
        assert isinstance(table, dict)

    def test_contains_classifiers_key(self):
        results = [self._make_result("LSTM")]
        table = build_comparison_table(results)
        assert "classifiers" in table or len(table) > 0

    def test_all_classifiers_present(self):
        names = ["LSTM", "RandomForest", "XGBoost"]
        results = [self._make_result(n) for n in names]
        table = build_comparison_table(results)
        # Verify the table contains data for each classifier somewhere
        table_str = str(table)
        for n in names:
            assert n in table_str


# ===========================================================================
# _comparison_svg
# ===========================================================================

class TestComparisonSvg:
    def _make_comparison(self):
        def _make_result(name, recall, fpr):
            return {
                "model": name,
                "metrics": {
                    "attack_recall": recall,
                    "false_positive_rate": fpr,
                    "f1": 0.9,
                    "roc_auc": 0.98,
                    "pr_auc": 0.95,
                    "accuracy": 0.99,
                    "precision": 0.9,
                },
                "latency": {"median_ms": 5.0, "ms_per_sequence": 0.005},
            }
        results = [
            _make_result("LSTM", 0.92, 0.004),
            _make_result("RandomForest", 0.85, 0.009),
            _make_result("XGBoost", 0.88, 0.006),
        ]
        return build_comparison_table(results)

    def test_returns_string(self):
        comparison = self._make_comparison()
        result = _comparison_svg(comparison)
        assert isinstance(result, str)

    def test_contains_svg_tag(self):
        comparison = self._make_comparison()
        result = _comparison_svg(comparison)
        assert "<svg" in result


# ===========================================================================
# Module constants (regression guard)
# ===========================================================================

class TestModuleConstants:
    def test_rf_threshold_value(self):
        assert RF_THRESHOLD == pytest.approx(0.06613759832355048)

    def test_xgb_threshold_value(self):
        assert XGB_THRESHOLD == pytest.approx(0.005002391524612904)

    def test_lstm_max_fpr_value(self):
        assert LSTM_MAX_FPR == pytest.approx(0.01)

    def test_sequence_length(self):
        assert SEQUENCE_LENGTH == 40

    def test_n_features(self):
        assert N_FEATURES == 30

    def test_lstm_features_length(self):
        assert len(LSTM_FEATURES) == 30

    def test_lstm_to_cic_is_dict(self):
        assert isinstance(LSTM_TO_CIC, dict)
        assert len(LSTM_TO_CIC) > 0
