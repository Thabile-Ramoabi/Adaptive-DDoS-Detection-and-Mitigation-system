"""ml.explain — model explainability package.

Modules
-------
shap_report     — permutation importance (RF/XGBoost) + LSTM gradient saliency
cost_weighted   — cost-weighted reranking for asymmetric FN/FP misclassification cost
"""

from .cost_weighted import (
    CostConfig,
    cost_weighted_importance,
    rank_by_cost,
    cost_impact_report,
)

__all__ = [
    "CostConfig",
    "cost_weighted_importance",
    "rank_by_cost",
    "cost_impact_report",
]
