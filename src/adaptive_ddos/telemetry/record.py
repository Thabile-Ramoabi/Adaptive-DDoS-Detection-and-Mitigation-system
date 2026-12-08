"""Typed feature record representation for the telemetry pipeline."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Sequence

N_FEATURES: int = 30

FEATURE_NAMES: tuple[str, ...] = (
    "win_in_records",
    "win_in_captured_length_sum_bytes",
    "win_in_original_length_sum_bytes",
    "win_in_original_length_mean_bytes",
    "win_in_original_length_std_bytes",
    "win_in_original_length_min_bytes",
    "win_in_original_length_max_bytes",
    "win_in_iat_mean_us",
    "win_in_iat_std_us",
    "win_in_iat_min_us",
    "win_in_iat_max_us",
    "win_in_tcp_syn_records",
    "win_in_tcp_ack_records",
    "win_in_tcp_rst_records",
    "win_in_tcp_fin_records",
    "win_out_records",
    "win_out_captured_length_sum_bytes",
    "win_out_original_length_sum_bytes",
    "win_out_original_length_mean_bytes",
    "win_out_original_length_std_bytes",
    "win_out_original_length_min_bytes",
    "win_out_original_length_max_bytes",
    "win_out_iat_mean_us",
    "win_out_iat_std_us",
    "win_out_iat_min_us",
    "win_out_iat_max_us",
    "win_out_tcp_syn_records",
    "win_out_tcp_ack_records",
    "win_out_tcp_rst_records",
    "win_out_tcp_fin_records",
)

assert len(FEATURE_NAMES) == N_FEATURES


@dataclass(frozen=True)
class FeatureRecord:
    ts_bin_start_ns:  int
    features:         tuple[float, ...]
    protected_ip:     str  = ""
    protocol:         str  = ""
    bin_index:        int  = -1
    label:            str  = ""

    def __post_init__(self) -> None:
        if not isinstance(self.features, tuple):
            object.__setattr__(self, "features", tuple(self.features))
        if len(self.features) != N_FEATURES:
            raise ValueError(
                f"FeatureRecord expects {N_FEATURES} features, "
                f"got {len(self.features)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts_bin_start_ns": self.ts_bin_start_ns,
            "protected_ip":    self.protected_ip,
            "protocol":        self.protocol,
            "bin_index":       self.bin_index,
            "label":           self.label,
            "features":        list(self.features),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FeatureRecord":
        return cls(
            ts_bin_start_ns=int(d["ts_bin_start_ns"]),
            features=tuple(float(x) for x in d["features"]),
            protected_ip=d.get("protected_ip", ""),
            protocol=d.get("protocol", ""),
            bin_index=int(d.get("bin_index", -1)),
            label=d.get("label", ""),
        )

    @classmethod
    def from_bin_vector(
        cls,
        bin_vec: Sequence[float],
        ts_bin_start_ns: int,
        protected_ip: str = "",
        protocol: str = "",
        bin_index: int = -1,
        label: str = "",
    ) -> "FeatureRecord":
        return cls(
            ts_bin_start_ns=ts_bin_start_ns,
            features=tuple(float(x) for x in bin_vec),
            protected_ip=protected_ip,
            protocol=protocol,
            bin_index=bin_index,
            label=label,
        )

    def as_list(self) -> list[float]:
        return list(self.features)
