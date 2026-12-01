"""DEF-002: Tests for ml/robustness/mimicry.py — pure functions only.

Artifact-dependent runners that require real model files are tested with
lightweight mock predictors so they exercise the control-flow logic.
"""
import numpy as np
import pytest

mimicry = pytest.importorskip(
    "ml.robustness.mimicry",
    reason="ml.robustness.mimicry not importable",
)

attack_recall      = mimicry.attack_recall
select_threshold   = mimicry.select_threshold
throttle_lstm      = mimicry.throttle_lstm
throttle_cic       = mimicry.throttle_cic
pad_lstm           = mimicry.pad_lstm
pad_cic            = mimicry.pad_cic
build_cic_matrix   = mimicry.build_cic_matrix
run_throttle_strategy = mimicry.run_throttle_strategy
run_padding_strategy  = mimicry.run_padding_strategy
run_blend_strategy    = mimicry.run_blend_strategy
_mimicry_svg       = mimicry._mimicry_svg

THROTTLE_LEVELS    = mimicry.THROTTLE_LEVELS
PADDING_LEVELS     = mimicry.PADDING_LEVELS
BLEND_LEVELS       = mimicry.BLEND_LEVELS
RECORD_FEATS       = mimicry.RECORD_FEATS
BYTE_SUM_FEATS     = mimicry.BYTE_SUM_FEATS
IAT_FEATS          = mimicry.IAT_FEATS
SIZE_FEATS         = mimicry.SIZE_FEATS
LSTM_FEATURES      = mimicry.LSTM_FEATURES
SEQUENCE_LENGTH    = mimicry.SEQUENCE_LENGTH
N_FEATURES         = mimicry.N_FEATURES
RF_THRESHOLD       = mimicry.RF_THRESHOLD
XGB_THRESHOLD      = mimicry.XGB_THRESHOLD
_FEAT              = mimicry._FEAT
LSTM_TO_CIC        = mimicry.LSTM_TO_CIC


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _make_lstm_X(n=30, seed=5):
    rng = np.random.default_rng(seed)
    return rng.uniform(0.5, 50.0, (n, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)


def _make_cic_X(n=30, n_cic=80, seed=6):
    rng = np.random.default_rng(seed)
    return rng.uniform(0.5, 100.0, (n, n_cic)).astype(np.float32)


def _make_labels(n=30, attack_ratio=0.4, seed=7):
    rng = np.random.default_rng(seed)
    n_attack = int(n * attack_ratio)
    return np.array([1] * n_attack + [0] * (n - n_attack))


def _mock_predict(x):
    """Constant-score predictor — always returns 0.5."""
    n = x.shape[0]
    return np.full(n, 0.5, dtype=np.float32)


# ===========================================================================
# attack_recall
# ===========================================================================

class TestAttackRecall:
    def test_perfect(self):
        y = np.array([1, 1, 0, 0])
        p = np.array([1, 1, 0, 0])
        assert attack_recall(y, p) == pytest.approx(1.0)

    def test_zero(self):
        y = np.array([1, 1, 0, 0])
        p = np.array([0, 0, 0, 0])
        assert attack_recall(y, p) == pytest.approx(0.0)

    def test_half(self):
        y = np.array([1, 1, 1, 1, 0, 0])
        p = np.array([1, 0, 1, 0, 0, 0])
        assert attack_recall(y, p) == pytest.approx(0.5)

    def test_no_attacks_returns_none(self):
        y = np.array([0, 0, 0])
        p = np.array([0, 0, 0])
        assert attack_recall(y, p) is None


# ===========================================================================
# select_threshold
# ===========================================================================

class TestSelectThreshold:
    def test_respects_max_fpr(self):
        rng = np.random.default_rng(99)
        y = np.array([1] * 40 + [0] * 460)
        s = rng.uniform(0, 1, 500)
        t = select_threshold(y, s, max_fpr=0.01)
        preds = (s >= t).astype(int)
        fp = int(((preds == 1) & (y == 0)).sum())
        n_neg = int((y == 0).sum())
        assert fp / n_neg <= 0.01 + 1e-6


# ===========================================================================
# throttle_lstm
# ===========================================================================

class TestThrottleLstm:
    def test_tau_one_unchanged(self):
        X = _make_lstm_X()
        X2 = throttle_lstm(X, tau=1.0)
        np.testing.assert_allclose(X2, X, rtol=1e-5)

    def test_shape_preserved(self):
        X = _make_lstm_X()
        assert throttle_lstm(X, 0.5).shape == X.shape

    def test_dtype_preserved(self):
        X = _make_lstm_X()
        assert throttle_lstm(X, 0.5).dtype == np.float32

    def test_does_not_modify_input(self):
        X = _make_lstm_X()
        X_orig = X.copy()
        throttle_lstm(X, 0.5)
        np.testing.assert_array_equal(X, X_orig)

    def test_non_negative_output(self):
        X = np.full((5, SEQUENCE_LENGTH, N_FEATURES), 1.0, dtype=np.float32)
        X2 = throttle_lstm(X, tau=0.01)
        assert X2.min() >= 0.0

    def test_record_feats_scaled_down(self):
        """RECORD_FEATS should decrease with τ < 1."""
        X = np.ones((4, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
        X2 = throttle_lstm(X, tau=0.5)
        for feat in RECORD_FEATS:
            fi = _FEAT.get(feat)
            if fi is not None:
                assert np.allclose(X2[:, :, fi], 0.5), f"{feat} not scaled by tau"

    def test_iat_feats_scaled_up(self):
        """IAT_FEATS should increase with τ < 1 (1/τ scaling)."""
        X = np.ones((4, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
        X2 = throttle_lstm(X, tau=0.5)
        for feat in IAT_FEATS:
            fi = _FEAT.get(feat)
            if fi is not None:
                assert np.allclose(X2[:, :, fi], 2.0), f"{feat} not scaled by 1/tau"

    def test_tau_half_reduces_byte_sums(self):
        X = np.ones((3, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
        X2 = throttle_lstm(X, tau=0.5)
        for feat in BYTE_SUM_FEATS:
            fi = _FEAT.get(feat)
            if fi is not None:
                assert np.allclose(X2[:, :, fi], 0.5)


# ===========================================================================
# throttle_cic
# ===========================================================================

class TestThrottleCic:
    def _cic_features(self):
        return list(dict.fromkeys(LSTM_TO_CIC.values()))

    def test_tau_one_unchanged(self):
        X = _make_cic_X()
        cic_features = self._cic_features()
        X2 = throttle_cic(X[:, :len(cic_features)], cic_features, tau=1.0)
        np.testing.assert_allclose(X2, X[:, :len(cic_features)], rtol=1e-5)

    def test_shape_preserved(self):
        cic_features = self._cic_features()
        X = _make_cic_X(n_cic=len(cic_features))
        assert throttle_cic(X, cic_features, 0.5).shape == X.shape

    def test_non_negative(self):
        cic_features = self._cic_features()
        X = np.full((4, len(cic_features)), 1.0, dtype=np.float32)
        X2 = throttle_cic(X, cic_features, tau=0.01)
        assert X2.min() >= 0.0


# ===========================================================================
# pad_lstm
# ===========================================================================

class TestPadLstm:
    def test_pi_one_unchanged(self):
        X = _make_lstm_X()
        X2 = pad_lstm(X, pi=1.0)
        np.testing.assert_allclose(X2, X, rtol=1e-5)

    def test_shape_preserved(self):
        X = _make_lstm_X()
        assert pad_lstm(X, pi=2.0).shape == X.shape

    def test_dtype_preserved(self):
        X = _make_lstm_X()
        assert pad_lstm(X, pi=3.0).dtype == np.float32

    def test_does_not_modify_input(self):
        X = _make_lstm_X()
        X_orig = X.copy()
        pad_lstm(X, pi=2.0)
        np.testing.assert_array_equal(X, X_orig)

    def test_non_negative_output(self):
        X = _make_lstm_X()
        assert pad_lstm(X, pi=0.5).min() >= 0.0

    def test_size_feats_scaled(self):
        X = np.ones((4, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
        pi = 3.0
        X2 = pad_lstm(X, pi=pi)
        for feat in SIZE_FEATS:
            fi = _FEAT.get(feat)
            if fi is not None:
                assert np.allclose(X2[:, :, fi], pi), f"{feat} not scaled by pi"

    def test_byte_sum_feats_scaled(self):
        X = np.ones((3, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32)
        pi = 2.0
        X2 = pad_lstm(X, pi=pi)
        for feat in BYTE_SUM_FEATS:
            fi = _FEAT.get(feat)
            if fi is not None:
                assert np.allclose(X2[:, :, fi], pi)

    def test_record_feats_unchanged(self):
        """RECORD_FEATS must not be touched by padding."""
        X = np.ones((4, SEQUENCE_LENGTH, N_FEATURES), dtype=np.float32) * 5.0
        X2 = pad_lstm(X, pi=10.0)
        for feat in RECORD_FEATS:
            fi = _FEAT.get(feat)
            if fi is not None:
                # Unless feat is also in BYTE_SUM_FEATS, should be unchanged
                if feat not in BYTE_SUM_FEATS:
                    assert np.allclose(X2[:, :, fi], 5.0), f"{feat} unexpectedly changed"


# ===========================================================================
# pad_cic
# ===========================================================================

class TestPadCic:
    def _cic_features(self):
        return list(dict.fromkeys(LSTM_TO_CIC.values()))

    def test_pi_one_unchanged(self):
        cic_features = self._cic_features()
        X = _make_cic_X(n_cic=len(cic_features))
        X2 = pad_cic(X, cic_features, pi=1.0)
        np.testing.assert_allclose(X2, X, rtol=1e-5)

    def test_shape_preserved(self):
        cic_features = self._cic_features()
        X = _make_cic_X(n_cic=len(cic_features))
        assert pad_cic(X, cic_features, pi=2.0).shape == X.shape

    def test_non_negative(self):
        cic_features = self._cic_features()
        X = np.full((3, len(cic_features)), 0.1, dtype=np.float32)
        assert pad_cic(X, cic_features, pi=0.1).min() >= 0.0


# ===========================================================================
# build_cic_matrix (mimicry version)
# ===========================================================================

class TestBuildCicMatrix:
    def test_output_shape(self):
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))[:10]
        X_raw = np.random.default_rng(8).uniform(0, 100, (8, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)
        medians = {f: 0.0 for f in cic_features}
        out = build_cic_matrix(X_raw, cic_features, medians)
        assert out.shape == (8, len(cic_features))

    def test_unmapped_uses_median(self):
        X_raw = np.random.default_rng(9).uniform(0, 100, (5, SEQUENCE_LENGTH, N_FEATURES)).astype(np.float32)
        cic_features = ["__unmapped__"]
        out = build_cic_matrix(X_raw, cic_features, {"__unmapped__": 3.14})
        assert np.allclose(out[:, 0], 3.14)


# ===========================================================================
# run_throttle_strategy (with mock predictors)
# ===========================================================================

class TestRunThrottleStrategy:
    def _inputs(self, n=40):
        X_raw = _make_lstm_X(n=n)
        y     = _make_labels(n=n)
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))
        X_cic = _make_cic_X(n=n, n_cic=len(cic_features))
        lstm_th = 0.5
        return X_raw, y, X_cic, cic_features, lstm_th

    def test_returns_dict_with_model_keys(self):
        X_raw, y, X_cic, cic_features, lstm_th = self._inputs()
        result = run_throttle_strategy(
            X_raw, y, X_cic, cic_features,
            lstm_predict=_mock_predict,
            rf_predict=_mock_predict,
            xgb_predict=_mock_predict,
            lstm_threshold=lstm_th,
        )
        assert isinstance(result, dict)
        for key in ("LSTM", "RandomForest", "XGBoost"):
            assert key in result

    def test_curve_length_matches_throttle_levels(self):
        X_raw, y, X_cic, cic_features, lstm_th = self._inputs()
        result = run_throttle_strategy(
            X_raw, y, X_cic, cic_features,
            lstm_predict=_mock_predict,
            rf_predict=_mock_predict,
            xgb_predict=_mock_predict,
            lstm_threshold=lstm_th,
        )
        for key in ("LSTM", "RandomForest", "XGBoost"):
            assert len(result[key]) == len(THROTTLE_LEVELS), f"bad length for {key}"

    def test_tau_in_each_entry(self):
        X_raw, y, X_cic, cic_features, lstm_th = self._inputs()
        result = run_throttle_strategy(
            X_raw, y, X_cic, cic_features,
            _mock_predict, _mock_predict, _mock_predict, lstm_th,
        )
        for entry in result["LSTM"]:
            assert "tau" in entry
            assert "recall" in entry


# ===========================================================================
# run_padding_strategy (with mock predictors)
# ===========================================================================

class TestRunPaddingStrategy:
    def _inputs(self, n=40):
        X_raw = _make_lstm_X(n=n)
        y     = _make_labels(n=n)
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))
        X_cic = _make_cic_X(n=n, n_cic=len(cic_features))
        return X_raw, y, X_cic, cic_features

    def test_returns_dict_with_model_keys(self):
        X_raw, y, X_cic, cic_features = self._inputs()
        result = run_padding_strategy(
            X_raw, y, X_cic, cic_features,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        for key in ("LSTM", "RandomForest", "XGBoost"):
            assert key in result

    def test_curve_length_matches_padding_levels(self):
        X_raw, y, X_cic, cic_features = self._inputs()
        result = run_padding_strategy(
            X_raw, y, X_cic, cic_features,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        for key in ("LSTM", "RandomForest", "XGBoost"):
            assert len(result[key]) == len(PADDING_LEVELS)

    def test_pi_in_each_entry(self):
        X_raw, y, X_cic, cic_features = self._inputs()
        result = run_padding_strategy(
            X_raw, y, X_cic, cic_features,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        for entry in result["LSTM"]:
            assert "pi" in entry
            assert "recall" in entry


# ===========================================================================
# run_blend_strategy (with mock predictors)
# ===========================================================================

class TestRunBlendStrategy:
    def _inputs(self, n=40):
        X_raw = _make_lstm_X(n=n)
        y     = _make_labels(n=n)
        cic_features = list(dict.fromkeys(LSTM_TO_CIC.values()))
        X_cic = _make_cic_X(n=n, n_cic=len(cic_features))
        return X_raw, y, X_cic

    def test_returns_dict_with_model_keys(self):
        X_raw, y, X_cic = self._inputs()
        result = run_blend_strategy(
            X_raw, y, X_cic,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        for key in ("LSTM", "RandomForest", "XGBoost"):
            assert key in result

    def test_curve_length_matches_blend_levels(self):
        X_raw, y, X_cic = self._inputs()
        result = run_blend_strategy(
            X_raw, y, X_cic,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        for key in ("LSTM", "RandomForest", "XGBoost"):
            assert len(result[key]) == len(BLEND_LEVELS)

    def test_beta_in_each_entry(self):
        X_raw, y, X_cic = self._inputs()
        result = run_blend_strategy(
            X_raw, y, X_cic,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        for entry in result["LSTM"]:
            assert "beta" in entry
            assert "recall" in entry

    def test_beta_zero_equal_to_no_blend(self):
        """β=0 → attack sequences unchanged → recall matches base recall."""
        X_raw, y, X_cic = self._inputs(n=30)
        result = run_blend_strategy(
            X_raw, y, X_cic,
            _mock_predict, _mock_predict, _mock_predict, lstm_threshold=0.5,
        )
        # With constant-score predictor, recall at β=0 and β=1 must be equal
        recalls = [e["recall"] for e in result["LSTM"]]
        # All recalls should be the same (predictor is constant)
        for r in recalls:
            assert r == pytest.approx(recalls[0])


# ===========================================================================
# _mimicry_svg
# ===========================================================================

class TestMimicrysvg:
    def _make_curves(self, levels, key):
        return {
            "LSTM":         [{key: l, "recall": max(0.0, 0.9 - 0.1 * i)} for i, l in enumerate(levels)],
            "RandomForest": [{key: l, "recall": max(0.0, 0.85 - 0.08 * i)} for i, l in enumerate(levels)],
            "XGBoost":      [{key: l, "recall": max(0.0, 0.88 - 0.09 * i)} for i, l in enumerate(levels)],
        }

    def test_returns_svg_string(self):
        throttle = self._make_curves(THROTTLE_LEVELS, "tau")
        padding  = self._make_curves(PADDING_LEVELS,  "pi")
        blending = self._make_curves(BLEND_LEVELS,    "beta")
        result   = _mimicry_svg(throttle, padding, blending)
        assert isinstance(result, str)
        assert "<svg" in result

    def test_svg_well_formed(self):
        throttle = self._make_curves(THROTTLE_LEVELS, "tau")
        padding  = self._make_curves(PADDING_LEVELS,  "pi")
        blending = self._make_curves(BLEND_LEVELS,    "beta")
        result   = _mimicry_svg(throttle, padding, blending)
        assert result.count("<svg") == result.count("</svg>")


# ===========================================================================
# Module constants (regression guard)
# ===========================================================================

class TestConstants:
    def test_throttle_levels(self):
        assert THROTTLE_LEVELS == [1.0, 0.75, 0.5, 0.3, 0.2, 0.1, 0.05]

    def test_padding_levels(self):
        assert PADDING_LEVELS == [1.0, 1.5, 2.0, 3.0, 5.0, 10.0]

    def test_blend_levels(self):
        assert BLEND_LEVELS == [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.75, 1.0]

    def test_sequence_length(self):
        assert SEQUENCE_LENGTH == 40

    def test_n_features(self):
        assert N_FEATURES == 30

    def test_lstm_features_length(self):
        assert len(LSTM_FEATURES) == 30

    def test_rf_threshold(self):
        assert RF_THRESHOLD == pytest.approx(0.06613759832355048)

    def test_xgb_threshold(self):
        assert XGB_THRESHOLD == pytest.approx(0.005002391524612904)

    def test_feat_lookup_covers_all_features(self):
        assert len(_FEAT) == len(LSTM_FEATURES)

    def test_record_feats_non_empty(self):
        assert len(RECORD_FEATS) > 0

    def test_iat_feats_non_empty(self):
        assert len(IAT_FEATS) > 0

    def test_size_feats_non_empty(self):
        assert len(SIZE_FEATS) > 0
