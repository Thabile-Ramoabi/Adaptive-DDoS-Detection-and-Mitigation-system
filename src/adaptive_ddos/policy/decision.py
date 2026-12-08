"""Cost-aware decision policy.

Takes a VerdictDetail from the inference service and a CostEstimator,
and produces a PolicyDecision that tells the enforcement layer what to do
and why.

Design constraints (ADR-007)
----------------------------
* This module NEVER modifies model weights or thresholds.
* The frozen LSTM threshold (0.769...) is used for the boolean verdict in
  VerdictDetail; this module reads that verdict and the raw score.
* Enforcement tier boundaries are determined by the asymmetric cost ratio,
  not by model validation results.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

from ..inference.service import VerdictDetail
from .cost import CostEstimator, EnforcementTier, DEFAULT_COST, CostConfig


@dataclass
class PolicyDecision:
    tier:                   EnforcementTier
    reason:                 str
    step_index:             int              = 0
    source_cidr:            str | None       = None
    score:                  float | None     = None
    expected_cost_attack:   float | None     = None
    expected_cost_benign:   float | None     = None
    drift_events:           list[dict]       = field(default_factory=list)
    extra:                  dict[str, Any]   = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return {k: v for k, v in d.items() if v is not None and v != {} and v != []}

    @property
    def is_block(self) -> bool:
        return self.tier == "BLOCK"

    @property
    def is_rate_limit(self) -> bool:
        return self.tier == "RATE_LIMIT"

    @property
    def is_pass(self) -> bool:
        return self.tier == "PASS"


class DecisionPolicy:
    """Convert inference verdicts into enforcement decisions."""

    def __init__(
        self,
        estimator: CostEstimator | None = None,
        *,
        prefer_lstm: bool = True,
    ) -> None:
        self._est        = estimator or CostEstimator(DEFAULT_COST)
        self._prefer_lstm = prefer_lstm
        self._decisions:  list[PolicyDecision] = []

    def decide(
        self,
        detail: VerdictDetail,
        source_cidr: str | None = None,
        **extra: Any,
    ) -> PolicyDecision:
        score = self._select_score(detail)

        if score is not None:
            tier      = self._est.enforcement_tier(score)
            ec_attack = self._est.expected_cost(score)
            ec_benign = self._est.expected_cost_benign(score)
        else:
            tier      = "PASS"
            ec_attack = None
            ec_benign = None

        reason = self._reason(detail, score, tier)

        decision = PolicyDecision(
            tier=tier,
            reason=reason,
            step_index=detail.step_index,
            source_cidr=source_cidr,
            score=score,
            expected_cost_attack=ec_attack,
            expected_cost_benign=ec_benign,
            drift_events=list(detail.drift_events),
            extra=extra if extra else {},
        )
        self._decisions.append(decision)
        return decision

    def _select_score(self, detail: VerdictDetail) -> float | None:
        if self._prefer_lstm and detail.lstm_score is not None:
            return detail.lstm_score
        candidates = [
            s for s in (detail.lstm_score, detail.rf_score, detail.xgb_score)
            if s is not None
        ]
        return max(candidates) if candidates else None

    @staticmethod
    def _reason(
        detail: VerdictDetail,
        score: float | None,
        tier: EnforcementTier,
    ) -> str:
        parts: list[str] = []
        if detail.lstm_score is not None:
            parts.append(f"LSTM score {detail.lstm_score:.4f}")
        if detail.rf_score is not None:
            parts.append(f"RF score {detail.rf_score:.4f}")
        if detail.xgb_score is not None:
            parts.append(f"XGB score {detail.xgb_score:.4f}")
        if detail.drift_events:
            names = {e.get("detector", "?") for e in detail.drift_events}
            parts.append(f"drift detected ({\', \'.join(sorted(names))})")

        score_str = f"{score:.4f}" if score is not None else "N/A"
        verdict   = "ATTACK" if detail.verdict else "BENIGN"

        return (
            f"verdict={verdict} driving_score={score_str} tier={tier}"
            + (f" [{\'; \'.join(parts)}]" if parts else "")
        )

    def summary(self) -> dict[str, Any]:
        tier_counts: dict[str, int] = {"PASS": 0, "RATE_LIMIT": 0, "BLOCK": 0}
        for d in self._decisions:
            tier_counts[d.tier] = tier_counts.get(d.tier, 0) + 1
        return {
            "total_decisions": len(self._decisions),
            "tier_counts":     tier_counts,
            "cost_config":     self._est.report(),
        }

    @property
    def decisions(self) -> list[PolicyDecision]:
        return list(self._decisions)
