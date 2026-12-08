"""Expected cost calculations for the adaptive DDoS policy layer."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class CostConfig:
    """Asymmetric cost ratio for DDoS detection (C_FN=10, C_FP=1)."""
    c_fn: float = 10.0
    c_fp: float = 1.0

    @property
    def alpha(self) -> float:
        return self.c_fn / (self.c_fn + self.c_fp)

    @property
    def optimal_threshold(self) -> float:
        return self.c_fp / (self.c_fn + self.c_fp)


DEFAULT_COST = CostConfig(c_fn=10.0, c_fp=1.0)


def expected_cost(score: float, cfg: CostConfig = DEFAULT_COST) -> float:
    return (1.0 - score) * cfg.c_fp


def expected_cost_benign(score: float, cfg: CostConfig = DEFAULT_COST) -> float:
    return score * cfg.c_fn


def cost_optimal_verdict(score: float, cfg: CostConfig = DEFAULT_COST) -> bool:
    return score >= cfg.optimal_threshold


EnforcementTier = Literal["PASS", "RATE_LIMIT", "BLOCK"]


def enforcement_tier(
    score: float,
    cfg: CostConfig = DEFAULT_COST,
    *,
    block_threshold:  float | None = None,
    limit_threshold:  float | None = None,
) -> EnforcementTier:
    bt = block_threshold if block_threshold is not None else cfg.optimal_threshold
    lt = limit_threshold if limit_threshold is not None else bt / 2.0

    if score >= bt:
        return "BLOCK"
    if score >= lt:
        return "RATE_LIMIT"
    return "PASS"


class CostEstimator:
    def __init__(
        self,
        cfg: CostConfig = DEFAULT_COST,
        *,
        block_threshold: float | None = None,
        limit_threshold: float | None = None,
    ) -> None:
        self._cfg  = cfg
        self._bt   = block_threshold if block_threshold is not None else cfg.optimal_threshold
        self._lt   = limit_threshold if limit_threshold is not None else self._bt / 2.0
        self._calls = 0

    def expected_cost(self, score: float) -> float:
        return expected_cost(score, self._cfg)

    def expected_cost_benign(self, score: float) -> float:
        return expected_cost_benign(score, self._cfg)

    def enforcement_tier(self, score: float) -> EnforcementTier:
        self._calls += 1
        return enforcement_tier(
            score, self._cfg,
            block_threshold=self._bt,
            limit_threshold=self._lt,
        )

    @property
    def cfg(self) -> CostConfig:
        return self._cfg

    @property
    def block_threshold(self) -> float:
        return self._bt

    @property
    def limit_threshold(self) -> float:
        return self._lt

    @property
    def calls(self) -> int:
        return self._calls

    def report(self) -> dict:
        return {
            "c_fn":              self._cfg.c_fn,
            "c_fp":              self._cfg.c_fp,
            "alpha":             self._cfg.alpha,
            "optimal_threshold": self._cfg.optimal_threshold,
            "block_threshold":   self._bt,
            "limit_threshold":   self._lt,
            "calls":             self._calls,
        }
