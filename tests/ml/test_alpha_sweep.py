"""DEF-002: Tests for ml/robustness/alpha_sweep.py — pure functions only.

Artifact-dependent runners (sweep_lstm, sweep_rf, sweep_xgboost, load_sequences)
require real model/collection files and are skipped.
"""
import numpy as np
import pytest

alpha_sweep = pytest.importorskip(
    "ml.robustness.alpha_sweep",
    reason="ml.robustness.alpha_sweep not importable",
)

attack_recall      = alpha_sweep.attack_recall
select_threshold   = alpha_sweep.select_threshold
inject_noise_lstm  = alpha_sweep.inject_noise_lstm
inject_noise_cic   = alpha_sweep.inject_noise_cic
build_cic_matrix   = alpha_sweep.build_cic_matrix
_sweep_svg         = alpha_sweep._sweep_svg

ALPHA_LEVELS       = alpha_sweep.ALPHA_LEVELS
N_REPEATS          = alpha_sweep.N_REPEATS
SEED               = alpha_sweep.SEED
SEQUENCE_LENGTH    = alpha_sweep.SEQUENCE_LENGTH
N_FEATURES         = alpha_sweep.N_FEATURES
LSTM_FEATURES      = alpha_sweep.LSTM_FEATURES

# LSTM_MAX_FPR may live at module level or via a constant
LSTM_MAX_FPR = getattr(alpha_sweep, "LSTM_MAX_FPR", 0.01)


# ===========================================================================
# attack_recall
# ===========================================================================

class TestAttackRecall:
    def test_perfect_recall(self):
        y     = np.array([1, 1, 0, 0])
        preds = np.array([1, 1, 0, 0])
        assert attack_recall(y, preds) == pytest.approx(1.0)

    def test_zero_recall(self):
        y     = np.array([1, 1, 0, 0])
        preds = np.array([0, 0, 0, 0])
        assert attack_recall(y, preds) == pytest.approx(0.0)

    def test_partial_recall(self):
        y     = np.array([1, 1, 1, 1, 0, 0])
        preds = np.array([1, 1, 0, 0, 0, 0])
        assert attack_recall(y, preds) == pytest.approx(0.5)

    def test_no_attack_samples_returns_none(self):
        y     = np.array([0, 0, 0])
        preds = np.array([0, 0, 0])
        result = attack_recall(y, preds)
        assert result is None

    def test_returns_float_or_none(self):
        y     = np.array([1, 0])
        preds = np.array([1, 0])
        result = attack_recall(y, preds)
        assert isinstance(result, float) or result is None


# ===========================================================================
# select_threshold (alpha_sweep version — same logic as compare_classifiers)
# ===========================================================================

class TestSelectThreshold:
    def test_returns_float(self):
        y = np.array([1, 1, 0, 0])
        s = np.array([0.9, 0.8, 0.3, 0.1])
        assert isinstance(select_threshold(y, s), float)

    def test_respects_max_fpr(self):
        rng = np.random.default_rng(10)
        y = np.array([1] * 50 + [0] * 450)
        scores = rng.uniform(0, 1, 500)
        t = select_threshold(y, scores, max_fpr=0.01)
        preds = (scores >= t).astype(int)
        fp = int(((preds == 1) & (y == 0)).sum())
        n_neg = int((y == 0).sum())
        assert fp / n_neg <= 0.01 + 1e-6

    def test_fallback_when_infeasible(self):
        """Must return a threshold even when no FPR constraint can be met."""
        y = np.array([1, 1, 0, 0])
        scores = np.array([0.6, 0.6, 0.6, 0.6])
        t = select_threshold(y, scores, max_fpr=0.0001)
        assert isinstance(t, float)


# ===========================================================================
# inject_noise_lstm
# ===========================================================================

class TestInjectNoiseLstm:
    def _make_X(self, n=20):
        rng = np.random.default_rng(1)
        return rng.uniform(0.5, 10.0, (n, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)

    def _make_sigma(self):
        return np.ones(N_FEATURES, dtype=np.float32)

    def test_alpha_zero_returns_copy(self):
        X = self._make_X()
        sigma = self._make_sigma()
        rng = np.random.default_rng(0)
        X2 = inject_noise_lstm(X, 0.0, sigma, rng)
        np.testing.assert_array_equal(X, X2)
        assert X2 is not X  # must be a copy

    def test_shape_preserved(self):
        X = self._make_X(n=15)
        sigma = self._make_sigma()
        rng = np.random.default_rng(0)
        X2 = inject_noise_lstm(X, 0.5, sigma, rng)
        assert X2.shape == X.shape

    def test_dtype_preserved(self):
        X = self._make_X()
        sigma = self._make_sigma()
        rng = np.random.default_rng(0)
        X2 = inject_noise_lstm(X, 0.3, sigma, rng)
        assert X2.dtype == np.float32

    def test_clipped_non_negative(self):
        # Start with very small values so noise can push them negative
        X = np.full((5, SEQUENCE_LENGTH, N_FEATURES), 0.001, dtype=np.float32)
        sigma = np.ones(N_FEATURES, dtype=np.float32) * 10.0  # large sigma
        rng = np.random.default_rng(99)
        X2 = inject_noise_lstm(X, 1.0, sigma, rng)
        assert X2.min() >= 0.0

    def test_larger_alpha_more_perturbation(self):
        X = self._make_X(n=50)
        sigma = self._make_sigma()
        rng1 = np.random.default_rng(0)
        rng2 = np.random.default_rng(0)
        X_low  = inject_noise_lstm(X, 0.1, sigma, rng1)
        X_high = inject_noise_lstm(X, 1.0, sigma, rng2)
        diff_low  = np.abs(X_low  - X).mean()
        diff_high = np.abs(X_high - X).mean()
        assert diff_high > diff_low

    def test_different_seeds_different_noise(self):
        X = self._make_X(n=10)
        sigma = self._make_sigma()
        X1 = inject_noise_lstm(X, 0.5, sigma, np.random.default_rng(1))
        X2 = inject_noise_lstm(X, 0.5, sigma, np.random.default_rng(2))
        assert not np.allclose(X1, X2)

    def test_sigma_zero_no_noise(self):
        """Zero sigma → noise term is 0 → output equals input (after clip)."""
        X = self._make_X()
        sigma = np.zeros(N_FEATURES, dtype=np.float32)
        rng = np.random.default_rng(0)
        X2 = inject_noise_lstm(X, 1.0, sigma, rng)
        np.testing.assert_allclose(X2, X, atol=1e-6)


# ===========================================================================
# inject_noise_cic
# ===========================================================================

class TestInjectNoiseCic:
    def _make_X_cic(self, n=20, n_cic=80):
        rng = np.random.default_rng(2)
        return rng.uniform(0.5, 100.0, (n, n_cic)).astype(np.float32)

    def test_alpha_zero_returns_copy(self):
        X = self._make_X_cic()
        sigma = np.ones(80, dtype=np.float32)
        rng = np.random.default_rng(0)
        X2 = inject_noise_cic(X, 0.0, sigma, rng)
        np.testing.assert_array_equal(X, X2)
        assert X2 is not X

    def test_shape_preserved(self):
        X = self._make_X_cic(n=12, n_cic=80)
        sigma = np.ones(80, dtype=np.float32)
        rng = np.random.default_rng(0)
        X2 = inject_noise_cic(X, 0.3, sigma, rng)
        assert X2.shape == (12, 80)

    def test_non_negative_output(self):
        X = np.full((5, 80), 0.001, dtype=np.float32)
        sigma = np.ones(80, dtype=np.float32) * 50.0
        rng = np.random.default_rng(42)
        X2 = inject_noise_cic(X, 1.0, sigma, rng)
        assert X2.min() >= 0.0

    def test_dtype_preserved(self):
        X = self._make_X_cic()
        sigma = np.ones(80, dtype=np.float32)
        rng = np.random.default_rng(0)
        X2 = inject_noise_cic(X, 0.5, sigma, rng)
        assert X2.dtype == np.float32


# ===========================================================================
# build_cic_matrix (alpha_sweep version)
# ===========================================================================

class TestBuildCicMatrix:
    def test_output_shape(self):
        from ml.robustness.alpha_sweep import LSTM_TO_CIC
        rng = np.random.default_rng(3)
        X_raw = rng.uniform(0, 100, (10, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))[:8]
        medians = {f: 0.0 for f in cic_features}
        out = build_cic_matrix(X_raw, cic_features, medians)
        assert out.shape == (10, len(cic_features))

    def test_unmapped_uses_median(self):
        rng = np.random.default_rng(3)
        X_raw = rng.uniform(0, 100, (5, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)
        cic_features = ["__unmapped__"]
        medians = {"__unmapped__": 7.5}
        out = build_cic_matrix(X_raw, cic_features, medians)
        assert np.allclose(out[:, 0], 7.5)

    def test_missing_median_defaults_zero(self):
        rng = np.random.default_rng(3)
        X_raw = rng.uniform(0, 100, (5, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)
        cic_features = ["__no_median__"]
        out = build_cic_matrix(X_raw, cic_features, {})
        assert np.allclose(out[:, 0], 0.0)


# ===========================================================================
# _sweep_svg
# ===========================================================================

class TestSweepSvg:
    def _make_sweep_results(self):
        return {
            "LSTM": [{"alpha": a, "attack_recall": 0.9 - 0.05 * i}
                     for i, a in enumerate(ALPHA_LEVELS)],
            "RandomForest": [{"alpha": a, "attack_recall": 0.85 - 0.04 * i}
                             for i, a in enumerate(ALPHA_LEVELS)],
            "XGBoost": [{"alpha": a, "attack_recall": 0.88 - 0.045 * i}
                        for i, a in enumerate(ALPHA_LEVELS)],
        }

    def test_returns_string(self):
        result = _sweep_svg(self._make_sweep_results())
        assert isinstance(result, str)

    def test_contains_svg_tag(self):
        result = _sweep_svg(self._make_sweep_results())
        assert "<svg" in result and "</svg>" in result

    def test_alpha_levels_referenced(self):
        result = _sweep_svg(self._make_sweep_results())
        # At least one alpha value should appear in the SVG text/data
        assert any(str(a) in result for a in ALPHA_LEVELS)


# ===========================================================================
# Module constants (regression guard)
# ===========================================================================

class TestConstants:
    def test_alpha_levels(self):
        expected = [0.0, 0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0]
        assert ALPHA_LEVELS == expected

    def test_n_repeats(self):
        assert N_REPEATS == 5

    def test_seed(self):
        assert SEED == 42

    def test_sequence_length(self):
        assert SEQUENCE_LENGTH == 40

    def test_n_features(self):
        assert N_FEATURES == 30

    def test_lstm_features_length(self):
        assert len(LSTM_FEATURES) == 30
