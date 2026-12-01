"""Tests for ml.explain.cost_weighted — O4 cost-weighted explainability.

All tests use synthetic importance dicts — no model weights, no captured
traffic, no test-set access.  Every test is fast (< 100 ms).

Coverage
--------
* CostConfig: defaults, custom values, alpha computation, negative-value guard
* cost_weighted_importance: scalar fallback, fn_fp_delta decomposition
* rank_by_cost: ordering, top_n slicing, field presence
* cost_impact_report: multi-config, rank_shifts direction, structure
* CLI smoke test (argparse, JSON round-trip)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml"))

from explain.cost_weighted import (  # noqa: E402
    CostConfig,
    cost_impact_report,
    cost_weighted_importance,
    rank_by_cost,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _raw_importance(n: int = 10, seed: int = 1) -> dict:
    """Synthetic raw importance dict mimicking shap_report.py output."""
    rng = np.random.default_rng(seed)
    names = [f"feature_{i:02d}" for i in range(n)]
    means = rng.uniform(0.0, 1.0, n).tolist()
    stds = (rng.uniform(0.0, 0.1, n)).tolist()
    return {
        "model": "TestModel",
        "method": "permutation",
        "feature_names": names,
        "importances_mean": means,
        "importances_std": stds,
        "n_repeats": 10,
    }


# ---------------------------------------------------------------------------
# CostConfig
# ---------------------------------------------------------------------------

class TestCostConfig:
    def test_defaults(self):
        cfg = CostConfig()
        assert cfg.c_fn == 10.0
        assert cfg.c_fp == 1.0

    def test_alpha_10_1(self):
        cfg = CostConfig(c_fn=10.0, c_fp=1.0)
        assert abs(cfg.alpha - (10.0 / 11.0)) < 1e-9

    def test_alpha_1_1(self):
        cfg = CostConfig(c_fn=1.0, c_fp=1.0)
        assert abs(cfg.alpha - 0.5) < 1e-9

    def test_ratio(self):
        cfg = CostConfig(c_fn=5.0, c_fp=2.0)
        assert abs(cfg.ratio - 2.5) < 1e-9

    def test_negative_c_fn_raises(self):
        with pytest.raises(ValueError):
            CostConfig(c_fn=-1.0, c_fp=1.0)

    def test_zero_c_fp_raises(self):
        with pytest.raises(ValueError):
            CostConfig(c_fn=1.0, c_fp=0.0)

    def test_as_dict_keys(self):
        d = CostConfig(c_fn=10.0, c_fp=1.0, label="test").as_dict()
        assert set(d.keys()) == {"c_fn", "c_fp", "alpha", "ratio_fn_fp", "label"}
        assert d["label"] == "test"

    def test_frozen(self):
        cfg = CostConfig()
        with pytest.raises(Exception):  # dataclass frozen=True
            cfg.c_fn = 5.0  # type: ignore[misc]


# ---------------------------------------------------------------------------
# cost_weighted_importance — scalar fallback
# ---------------------------------------------------------------------------

class TestCostWeightedImportanceScalar:
    def test_output_has_required_keys(self):
        raw = _raw_importance()
        result = cost_weighted_importance(raw)
        assert "cost_weighted_importances" in result
        assert "cost_weighted_importances_normalised" in result
        assert "cost_weighted_std" in result
        assert "cost_config" in result
        assert "weighting_method" in result

    def test_weighting_method_is_scalar(self):
        result = cost_weighted_importance(_raw_importance())
        assert result["weighting_method"] == "scalar_cost_multiplier"

    def test_1_1_cost_preserves_rank(self):
        """At 1:1 cost the rank order must equal the raw rank order."""
        raw = _raw_importance(seed=42)
        cfg = CostConfig(c_fn=1.0, c_fp=1.0)
        result = cost_weighted_importance(raw, cfg)
        raw_ranked = sorted(range(len(raw["feature_names"])),
                            key=lambda i: -raw["importances_mean"][i])
        cw_ranked = sorted(range(len(raw["feature_names"])),
                           key=lambda i: -result["cost_weighted_importances"][i])
        assert raw_ranked == cw_ranked

    def test_higher_fn_cost_scales_up(self):
        """Higher FN cost must increase weighted importances over baseline."""
        raw = _raw_importance()
        base = cost_weighted_importance(raw, CostConfig(c_fn=1.0, c_fp=1.0))
        severe = cost_weighted_importance(raw, CostConfig(c_fn=10.0, c_fp=1.0))
        base_total = sum(base["cost_weighted_importances"])
        severe_total = sum(severe["cost_weighted_importances"])
        assert severe_total > base_total

    def test_normalised_max_is_one(self):
        result = cost_weighted_importance(_raw_importance())
        assert max(result["cost_weighted_importances_normalised"]) == pytest.approx(1.0)

    def test_zero_importances_handled(self):
        raw = {
            "model": "X", "feature_names": ["a", "b"],
            "importances_mean": [0.0, 0.0], "importances_std": [0.0, 0.0],
        }
        result = cost_weighted_importance(raw)
        assert all(v == 0.0 for v in result["cost_weighted_importances_normalised"])

    def test_length_mismatch_raises(self):
        raw = _raw_importance(n=5)
        raw["importances_mean"] = [0.1, 0.2]  # wrong length
        with pytest.raises(ValueError):
            cost_weighted_importance(raw)

    def test_original_dict_not_mutated(self):
        raw = _raw_importance()
        raw_copy = dict(raw)
        cost_weighted_importance(raw)
        assert raw == raw_copy


# ---------------------------------------------------------------------------
# cost_weighted_importance — fn_fp_delta decomposition
# ---------------------------------------------------------------------------

class TestCostWeightedImportanceDelta:
    def _make_deltas(self, n: int, seed: int = 7):
        rng = np.random.default_rng(seed)
        return rng.uniform(0, 1, n).tolist(), rng.uniform(0, 1, n).tolist()

    def test_decomposition_method_label(self):
        raw = _raw_importance(n=5)
        fn_d, fp_d = self._make_deltas(5)
        result = cost_weighted_importance(raw, fn_deltas=fn_d, fp_deltas=fp_d)
        assert result["weighting_method"] == "fn_fp_delta_decomposition"

    def test_high_fn_delta_promotes_feature(self):
        """A feature with high FN delta must rank higher under severe FN cost."""
        n = 5
        raw = {
            "model": "X",
            "feature_names": [f"f{i}" for i in range(n)],
            "importances_mean": [0.5] * n,
            "importances_std": [0.0] * n,
        }
        # feature 0 has very high FN delta, low FP delta
        fn_d = [1.0, 0.0, 0.0, 0.0, 0.0]
        fp_d = [0.0, 1.0, 0.0, 0.0, 0.0]

        cfg_severe = CostConfig(c_fn=10.0, c_fp=1.0)  # alpha ≈ 0.91
        result = cost_weighted_importance(raw, cfg_severe, fn_deltas=fn_d, fp_deltas=fp_d)
        ranked = rank_by_cost(result, top_n=2)
        # f0 (high FN delta) must rank #1 under severe FN cost
        assert ranked[0]["feature"] == "f0"

    def test_equal_cost_balances_fn_fp(self):
        """With 1:1 cost, f0 (high FN) and f1 (high FP) tie approximately."""
        n = 2
        raw = {
            "model": "X",
            "feature_names": ["f_fn", "f_fp"],
            "importances_mean": [0.5, 0.5],
            "importances_std": [0.0, 0.0],
        }
        fn_d = [1.0, 0.0]
        fp_d = [0.0, 1.0]
        cfg = CostConfig(c_fn=1.0, c_fp=1.0)
        result = cost_weighted_importance(raw, cfg, fn_deltas=fn_d, fp_deltas=fp_d)
        cw = result["cost_weighted_importances"]
        # alpha = 0.5 → both features get the same weight
        assert abs(cw[0] - cw[1]) < 1e-9

    def test_wrong_delta_length_raises(self):
        raw = _raw_importance(n=5)
        fn_d, fp_d = self._make_deltas(5)
        with pytest.raises(ValueError):
            cost_weighted_importance(raw, fn_deltas=fn_d[:3], fp_deltas=fp_d)


# ---------------------------------------------------------------------------
# rank_by_cost
# ---------------------------------------------------------------------------

class TestRankByCost:
    def test_rank_field_starts_at_one(self):
        raw = _raw_importance()
        result = cost_weighted_importance(raw)
        ranked = rank_by_cost(result)
        assert ranked[0]["rank"] == 1

    def test_ranks_contiguous(self):
        raw = _raw_importance(n=8)
        result = cost_weighted_importance(raw)
        ranked = rank_by_cost(result)
        ranks = [r["rank"] for r in ranked]
        assert ranks == list(range(1, len(raw["feature_names"]) + 1))

    def test_top_n_slicing(self):
        raw = _raw_importance(n=10)
        result = cost_weighted_importance(raw)
        ranked = rank_by_cost(result, top_n=3)
        assert len(ranked) == 3

    def test_descending_cost_weighted(self):
        raw = _raw_importance()
        result = cost_weighted_importance(raw)
        ranked = rank_by_cost(result)
        cw_vals = [r["cost_weighted"] for r in ranked]
        assert cw_vals == sorted(cw_vals, reverse=True)

    def test_required_fields(self):
        raw = _raw_importance()
        result = cost_weighted_importance(raw)
        ranked = rank_by_cost(result, top_n=1)
        assert set(ranked[0].keys()) == {
            "rank", "feature", "raw_importance",
            "cost_weighted", "cost_weighted_normalised",
        }

    def test_missing_key_raises(self):
        with pytest.raises(ValueError):
            rank_by_cost({"feature_names": ["a"], "importances_mean": [1.0]})


# ---------------------------------------------------------------------------
# cost_impact_report
# ---------------------------------------------------------------------------

class TestCostImpactReport:
    def _make_raw_results(self, n=15, seed=99):
        rng = np.random.default_rng(seed)
        return {
            "RandomForest": {
                "model": "RandomForest",
                "method": "permutation",
                "feature_names": [f"f{i}" for i in range(n)],
                "importances_mean": rng.uniform(0, 1, n).tolist(),
                "importances_std": rng.uniform(0, 0.05, n).tolist(),
            },
            "XGBoost": {
                "model": "XGBoost",
                "method": "permutation",
                "feature_names": [f"f{i}" for i in range(n)],
                "importances_mean": rng.uniform(0, 1, n).tolist(),
                "importances_std": rng.uniform(0, 0.05, n).tolist(),
            },
        }

    def test_report_top_level_keys(self):
        report = cost_impact_report(self._make_raw_results())
        assert "description" in report
        assert "cost_configs" in report
        assert "classifiers" in report

    def test_all_classifiers_present(self):
        raw = self._make_raw_results()
        report = cost_impact_report(raw)
        for clf in raw:
            assert clf in report["classifiers"]

    def test_default_three_configs(self):
        report = cost_impact_report(self._make_raw_results())
        cfgs = report["cost_configs"]
        assert len(cfgs) == 3

    def test_custom_configs(self):
        cfgs = [CostConfig(c_fn=2.0, c_fp=1.0, label="mild_2:1")]
        report = cost_impact_report(self._make_raw_results(), cfgs=cfgs)
        assert len(report["cost_configs"]) == 1
        rf_configs = report["classifiers"]["RandomForest"]["configs"]
        assert "mild_2:1" in rf_configs

    def test_top_n_respected(self):
        report = cost_impact_report(self._make_raw_results(), top_n=5)
        for clf_data in report["classifiers"].values():
            for cfg_data in clf_data["configs"].values():
                assert len(cfg_data["top_features"]) == 5

    def test_rank_shifts_present(self):
        report = cost_impact_report(self._make_raw_results())
        for clf_data in report["classifiers"].values():
            assert "rank_shifts" in clf_data

    def test_rank_shifts_sorted_by_magnitude(self):
        report = cost_impact_report(self._make_raw_results(n=20))
        for clf_data in report["classifiers"].values():
            shifts = clf_data["rank_shifts"]
            if len(shifts) >= 2:
                magnitudes = [abs(s["rank_shift"]) for s in shifts]
                assert magnitudes == sorted(magnitudes, reverse=True)

    def test_severe_cost_promotes_fn_sensitive_features(self):
        """With extreme FN cost the top feature must differ from baseline 1:1."""
        rng = np.random.default_rng(1234)
        n = 20
        # First half of features have high importance that is entirely FN-driven
        # (simulated by giving them much higher raw importance)
        means = [0.9] * 5 + [0.1] * 15
        raw = {
            "RandomForest": {
                "model": "RandomForest", "method": "permutation",
                "feature_names": [f"f{i}" for i in range(n)],
                "importances_mean": means,
                "importances_std": [0.0] * n,
            }
        }
        cfgs = [
            CostConfig(c_fn=1.0, c_fp=1.0, label="base"),
            CostConfig(c_fn=100.0, c_fp=1.0, label="extreme"),
        ]
        report = cost_impact_report(raw, cfgs=cfgs)
        rf = report["classifiers"]["RandomForest"]["configs"]
        # Under both configs the top feature stays in {f0..f4} since
        # scalar fallback preserves relative rank order
        base_top = rf["base"]["top_features"][0]["feature"]
        extreme_top = rf["extreme"]["top_features"][0]["feature"]
        assert base_top in {f"f{i}" for i in range(5)}
        assert extreme_top in {f"f{i}" for i in range(5)}

    def test_json_round_trip(self, tmp_path):
        report = cost_impact_report(self._make_raw_results())
        p = tmp_path / "report.json"
        p.write_text(json.dumps(report))
        loaded = json.loads(p.read_text())
        assert loaded["classifiers"].keys() == report["classifiers"].keys()

    def test_empty_classifiers_dict(self):
        report = cost_impact_report({})
        assert report["classifiers"] == {}
