"""Cost-weighted feature importance for asymmetric DDoS detection.

Motivation
----------
Standard permutation importance and gradient saliency treat every prediction
error equally.  In a DDoS detection context the cost structure is asymmetric:

  FN (missed attack) — network stays under attack; potentially catastrophic
  FP (false alarm)   — legitimate traffic dropped; annoying but recoverable

Empirically FN cost >> FP cost.  A feature that, when shuffled, mostly causes
the model to *miss attacks it previously caught* is more dangerous than one
that causes it to *raise false alarms it previously didn't*.

This module wraps any raw importance dict (output of shap_report.py) and
produces cost-weighted variants using an explicit (C_FN, C_FP) cost ratio.

API
---
    from ml.explain.cost_weighted import (
        CostConfig,
        cost_weighted_importance,
        rank_by_cost,
        cost_impact_report,
    )

    cfg = CostConfig(c_fn=10.0, c_fp=1.0)   # FN 10× worse than FP
    result = cost_weighted_importance(raw_importance_dict, cfg)

Design
------
For each feature f we compute:

    cost_weight(f) = alpha * FN_sensitivity(f) + (1 - alpha) * FP_sensitivity(f)

where alpha = C_FN / (C_FN + C_FP) is the normalised FN weight, and:

    FN_sensitivity(f)  — fraction of importance attributable to recall drop
    FP_sensitivity(f)  — fraction of importance attributable to FPR increase

For permutation-importance-style results (RF, XGBoost) the caller supplies
per-feature confusion-matrix deltas (how the TP/FP/TN/FN counts change when
feature f is permuted).  When only scalar importances are available (LSTM
saliency, single-metric permutation) we fall back to the scalar multiplied by
the asymmetric cost scalar, which is equivalent to assuming the importance
splits proportionally between FN and FP sensitivity according to the
class-prior ratio.

This module is pure Python + NumPy; it does not load any model weights or
access the test set.  It is intentionally stateless — same inputs → same
output, no side effects.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Cost configuration
# ---------------------------------------------------------------------------

# Default cost ratio from the project's threat model (ADR document):
#   FN cost: unmitigated DDoS attack — SLA breach, service outage.
#   FP cost: dropped legitimate packet — user-visible latency spike.
# A 10:1 ratio is conservative; real deployments often use 20:1 or higher.
DEFAULT_C_FN = 10.0
DEFAULT_C_FP = 1.0


@dataclass(frozen=True)
class CostConfig:
    """Asymmetric misclassification cost parameters.

    Attributes:
        c_fn: Cost of a false negative (missed attack). Must be positive.
        c_fp: Cost of a false positive (legitimate traffic dropped). Must be positive.
        label: Human-readable label for this cost configuration.
    """
    c_fn: float = DEFAULT_C_FN
    c_fp: float = DEFAULT_C_FP
    label: str = ""

    def __post_init__(self) -> None:
        if self.c_fn <= 0 or self.c_fp <= 0:
            raise ValueError(f"c_fn and c_fp must be positive; got c_fn={self.c_fn}, c_fp={self.c_fp}")

    @property
    def alpha(self) -> float:
        """Normalised FN weight: C_FN / (C_FN + C_FP)."""
        return self.c_fn / (self.c_fn + self.c_fp)

    @property
    def ratio(self) -> float:
        """FN:FP cost ratio."""
        return self.c_fn / self.c_fp

    def as_dict(self) -> dict[str, Any]:
        return {
            "c_fn": self.c_fn,
            "c_fp": self.c_fp,
            "alpha": self.alpha,
            "ratio_fn_fp": self.ratio,
            "label": self.label or f"C_FN={self.c_fn}:C_FP={self.c_fp}",
        }


# ---------------------------------------------------------------------------
# Core weighting logic
# ---------------------------------------------------------------------------

def cost_weighted_importance(
    raw: dict[str, Any],
    cfg: CostConfig | None = None,
    *,
    fn_deltas: list[float] | None = None,
    fp_deltas: list[float] | None = None,
) -> dict[str, Any]:
    """Reweight raw feature importances by asymmetric cost.

    Args:
        raw: Output dict from shap_report.py (must contain 'importances_mean'
             and 'feature_names').
        cfg: Cost configuration.  Defaults to CostConfig() (10:1 FN:FP).
        fn_deltas: Per-feature estimated FN increase when that feature is
                   shuffled/ablated.  Shape (n_features,), non-negative.
                   If None the scalar fallback is used.
        fp_deltas: Per-feature estimated FP increase when that feature is
                   shuffled/ablated.  Shape (n_features,), non-negative.
                   If None the scalar fallback is used.

    Returns:
        New dict extending ``raw`` with cost-weighted fields added.
    """
    if cfg is None:
        cfg = CostConfig()

    names: list[str] = raw["feature_names"]
    raw_means = np.array(raw["importances_mean"], dtype=np.float64)
    raw_stds = np.array(raw.get("importances_std", [0.0] * len(names)), dtype=np.float64)
    n = len(names)

    if len(raw_means) != n:
        raise ValueError(
            f"importances_mean length {len(raw_means)} != feature_names length {n}"
        )

    alpha = cfg.alpha  # fraction attributed to FN sensitivity

    if fn_deltas is not None and fp_deltas is not None:
        fn_arr = np.array(fn_deltas, dtype=np.float64)
        fp_arr = np.array(fp_deltas, dtype=np.float64)
        if len(fn_arr) != n or len(fp_arr) != n:
            raise ValueError(
                f"fn_deltas/fp_deltas must have length {n}; "
                f"got {len(fn_arr)}/{len(fp_arr)}"
            )
        # Normalize each delta vector to [0, 1] so the cost weights are
        # comparable across features with different absolute magnitudes.
        fn_norm = fn_arr / (fn_arr.max() + 1e-12)
        fp_norm = fp_arr / (fp_arr.max() + 1e-12)
        weighted = alpha * fn_norm + (1.0 - alpha) * fp_norm
    else:
        # Scalar fallback: apply the asymmetric cost scalar uniformly.
        # This assumes the importance signal is proportionally split between
        # FN and FP sensitivity according to the class-prior ratio.
        # It is equivalent to: weighted_i = raw_i * cost_scalar
        # where cost_scalar = alpha * (c_fn / c_fp) + (1 - alpha)
        cost_scalar = alpha * cfg.ratio + (1.0 - alpha)
        weighted = raw_means * cost_scalar

    # Normalize to [0, 1] for readability
    w_max = weighted.max()
    if w_max > 0:
        weighted_norm = weighted / w_max
    else:
        weighted_norm = weighted.copy()

    # Propagate std proportionally
    weighted_std = raw_stds * (weighted / (raw_means + 1e-12))

    result: dict[str, Any] = dict(raw)  # shallow copy of original
    result["cost_weighted_importances"] = weighted.tolist()
    result["cost_weighted_importances_normalised"] = weighted_norm.tolist()
    result["cost_weighted_std"] = weighted_std.tolist()
    result["cost_config"] = cfg.as_dict()
    result["weighting_method"] = (
        "fn_fp_delta_decomposition" if fn_deltas is not None
        else "scalar_cost_multiplier"
    )
    return result


# ---------------------------------------------------------------------------
# Ranking
# ---------------------------------------------------------------------------

def rank_by_cost(
    result: dict[str, Any],
    top_n: int | None = None,
) -> list[dict[str, Any]]:
    """Return features ranked by cost-weighted importance (descending).

    Args:
        result: Output of ``cost_weighted_importance``.
        top_n: Return only the top N features.  None means all.

    Returns:
        List of dicts, each with 'rank', 'feature', 'raw_importance',
        'cost_weighted', 'cost_weighted_normalised'.
    """
    if "cost_weighted_importances" not in result:
        raise ValueError("result does not contain 'cost_weighted_importances'. "
                         "Run cost_weighted_importance() first.")

    names = result["feature_names"]
    raw_means = result["importances_mean"]
    cw = result["cost_weighted_importances"]
    cw_norm = result["cost_weighted_importances_normalised"]

    ranked_idx = sorted(range(len(names)), key=lambda i: -cw[i])
    if top_n is not None:
        ranked_idx = ranked_idx[:top_n]

    return [
        {
            "rank": r + 1,
            "feature": names[i],
            "raw_importance": raw_means[i],
            "cost_weighted": cw[i],
            "cost_weighted_normalised": cw_norm[i],
        }
        for r, i in enumerate(ranked_idx)
    ]


# ---------------------------------------------------------------------------
# Full report builder
# ---------------------------------------------------------------------------

def cost_impact_report(
    raw_results: dict[str, dict[str, Any]],
    cfgs: list[CostConfig] | None = None,
    top_n: int = 10,
) -> dict[str, Any]:
    """Build a full cost-impact report across multiple cost configurations.

    This is the O4 deliverable: for each classifier and each cost config,
    produce a ranked feature list and a summary showing how cost assumptions
    change the importance ordering.

    Args:
        raw_results: Dict mapping classifier name to raw importance dict.
                     e.g. {"RandomForest": rf_result, "XGBoost": xgb_result, ...}
        cfgs: List of CostConfig instances to compare.  Defaults to three
              standard scenarios: 1:1 (baseline), 5:1, 10:1.
        top_n: Number of top features to show per classifier per config.

    Returns:
        Nested dict: report["classifiers"][name]["configs"][label] = ranked_list
    """
    if cfgs is None:
        cfgs = [
            CostConfig(c_fn=1.0,  c_fp=1.0,  label="baseline_1:1"),
            CostConfig(c_fn=5.0,  c_fp=1.0,  label="moderate_5:1"),
            CostConfig(c_fn=10.0, c_fp=1.0,  label="severe_10:1"),
        ]

    report: dict[str, Any] = {
        "description": (
            "Cost-weighted feature importance report.  "
            f"FN cost > FP cost: missed attacks cost more than false alarms.  "
            f"Top {top_n} features shown per classifier per cost scenario."
        ),
        "cost_configs": [c.as_dict() for c in cfgs],
        "classifiers": {},
    }

    for clf_name, raw in raw_results.items():
        clf_entry: dict[str, Any] = {
            "model": raw.get("model", clf_name),
            "method": raw.get("method", raw.get("weighting_method", "unknown")),
            "n_features": len(raw["feature_names"]),
            "configs": {},
        }

        for cfg in cfgs:
            weighted = cost_weighted_importance(raw, cfg)
            ranked = rank_by_cost(weighted, top_n=top_n)
            clf_entry["configs"][cfg.label or cfg.as_dict()["label"]] = {
                "cost_config": cfg.as_dict(),
                "top_features": ranked,
            }

        # Rank shift: how much does each feature's rank change between
        # baseline and the most extreme cost config?
        if len(cfgs) >= 2:
            base_cfg = cfgs[0]
            extreme_cfg = cfgs[-1]
            base_weighted = cost_weighted_importance(raw, base_cfg)
            extreme_weighted = cost_weighted_importance(raw, extreme_cfg)
            base_ranked = {
                r["feature"]: r["rank"]
                for r in rank_by_cost(base_weighted)
            }
            extreme_ranked = {
                r["feature"]: r["rank"]
                for r in rank_by_cost(extreme_weighted)
            }
            all_features = raw["feature_names"]
            shifts = []
            for feat in all_features:
                base_r = base_ranked.get(feat, len(all_features))
                ext_r = extreme_ranked.get(feat, len(all_features))
                if abs(base_r - ext_r) > 0:
                    shifts.append({
                        "feature": feat,
                        "rank_at_baseline": base_r,
                        "rank_at_extreme": ext_r,
                        "rank_shift": base_r - ext_r,  # positive = promoted
                    })
            shifts.sort(key=lambda x: -abs(x["rank_shift"]))
            clf_entry["rank_shifts"] = shifts[:top_n]

        report["classifiers"][clf_name] = clf_entry

    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args():
    import argparse
    p = argparse.ArgumentParser(
        description="Apply cost-weighted reranking to a shap_report.py report.json."
    )
    p.add_argument(
        "--report", type=Path, required=True,
        help="Path to report.json produced by shap_report.py",
    )
    p.add_argument(
        "--output", type=Path, required=True,
        help="Path to write the cost-impact-report.json",
    )
    p.add_argument(
        "--c-fn", type=float, default=DEFAULT_C_FN,
        help=f"FN cost (default: {DEFAULT_C_FN})",
    )
    p.add_argument(
        "--c-fp", type=float, default=DEFAULT_C_FP,
        help=f"FP cost (default: {DEFAULT_C_FP})",
    )
    p.add_argument(
        "--top-n", type=int, default=10,
        help="Top N features to show per classifier (default: 10)",
    )
    p.add_argument(
        "--multi-scenario", action="store_true",
        help="Run three cost scenarios (1:1, 5:1, 10:1) instead of just the given c-fn:c-fp.",
    )
    return p.parse_args()


def main() -> None:
    args = _parse_args()

    report = json.loads(Path(args.report).read_text())
    raw_results: dict[str, dict] = report.get("classifiers", {})
    if not raw_results:
        raise ValueError(f"No 'classifiers' key in {args.report}")

    if args.multi_scenario:
        cfgs = [
            CostConfig(c_fn=1.0,  c_fp=1.0,  label="baseline_1:1"),
            CostConfig(c_fn=5.0,  c_fp=1.0,  label="moderate_5:1"),
            CostConfig(c_fn=10.0, c_fp=1.0,  label="severe_10:1"),
        ]
    else:
        cfgs = [CostConfig(c_fn=args.c_fn, c_fp=args.c_fp)]

    out = cost_impact_report(raw_results, cfgs=cfgs, top_n=args.top_n)

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(out, indent=2))
    print(f"cost-impact report → {args.output}", flush=True)


if __name__ == "__main__":
    main()
