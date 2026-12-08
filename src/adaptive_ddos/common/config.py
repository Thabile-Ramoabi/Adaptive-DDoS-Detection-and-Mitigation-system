"""Runtime configuration loader for the adaptive DDoS service.

Reads settings from environment variables and an optional TOML/JSON
config file.  Every value has a sensible default so the service starts
without any external configuration.

Environment variables take precedence over file values, which take
precedence over defaults.

Usage
-----
    from src.adaptive_ddos.common.config import ServiceConfig, load_config

    cfg = load_config()          # from env / defaults
    cfg = load_config("my.toml") # from file + env overrides
    print(cfg.bin_duration_ms)
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Config dataclass
# ---------------------------------------------------------------------------

@dataclass
class ServiceConfig:
    """Central configuration object for the adaptive DDoS pipeline."""

    # Feature extraction
    bin_duration_ms:        int  = 50
    sequence_length:        int  = 40
    n_features:             int  = 30

    # Network
    protected_address:      str  = "192.168.50.1"
    observation_interface:  str  = "internal-e-eth2"
    runtime_map_path:       str  = "artifacts/lstm-mininet-runtime-map.json"

    # Artifacts
    artifacts_root:         str  = "artifacts"

    # Logging and drift
    log_level:              str  = "INFO"
    drift_enabled:          bool = True
    supervised_drift:       bool = False

    # Telemetry
    telemetry_buffer_size:  int  = 256
    audit_log_path:         str | None = None

    @property
    def bin_duration_ns(self) -> int:
        """Bin duration in nanoseconds (for timestamp arithmetic)."""
        return self.bin_duration_ms * 1_000_000

    def as_dict(self) -> dict[str, Any]:
        return {
            "bin_duration_ms":       self.bin_duration_ms,
            "sequence_length":       self.sequence_length,
            "n_features":            self.n_features,
            "protected_address":     self.protected_address,
            "observation_interface": self.observation_interface,
            "runtime_map_path":      self.runtime_map_path,
            "artifacts_root":        self.artifacts_root,
            "log_level":             self.log_level,
            "drift_enabled":         self.drift_enabled,
            "supervised_drift":      self.supervised_drift,
            "telemetry_buffer_size": self.telemetry_buffer_size,
            "audit_log_path":        self.audit_log_path,
        }


# ---------------------------------------------------------------------------
# Environment-variable mapping
# ---------------------------------------------------------------------------

_ENV_MAP: dict[str, tuple[str, type]] = {
    "DDOS_BIN_DURATION_MS":       ("bin_duration_ms",        int),
    "DDOS_SEQUENCE_LENGTH":       ("sequence_length",         int),
    "DDOS_N_FEATURES":            ("n_features",              int),
    "DDOS_PROTECTED_ADDRESS":     ("protected_address",       str),
    "DDOS_OBSERVATION_INTERFACE": ("observation_interface",   str),
    "DDOS_RUNTIME_MAP_PATH":      ("runtime_map_path",        str),
    "DDOS_ARTIFACTS_ROOT":        ("artifacts_root",          str),
    "DDOS_LOG_LEVEL":             ("log_level",               str),
    "DDOS_DRIFT_ENABLED":         ("drift_enabled",           bool),
    "DDOS_SUPERVISED_DRIFT":      ("supervised_drift",        bool),
    "DDOS_TELEMETRY_BUFFER_SIZE": ("telemetry_buffer_size",   int),
    "DDOS_AUDIT_LOG_PATH":        ("audit_log_path",          str),
}

_BOOL_TRUE  = {"1", "true", "yes", "on"}
_BOOL_FALSE = {"0", "false", "no", "off"}


def _coerce(value: str, typ: type) -> Any:
    if typ is bool:
        low = value.strip().lower()
        if low in _BOOL_TRUE:
            return True
        if low in _BOOL_FALSE:
            return False
        raise ValueError(f"Cannot coerce {value!r} to bool")
    return typ(value)


def load_config(path: str | Path | None = None) -> ServiceConfig:
    """Build a ServiceConfig from an optional file and environment."""
    overrides: dict[str, Any] = {}

    if path is not None:
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Config file not found: {p}")
        text = p.read_text(encoding="utf-8")
        if p.suffix in (".toml",):
            try:
                import tomllib
            except ImportError:
                try:
                    import tomli as tomllib  # type: ignore[no-redef]
                except ImportError as exc:
                    raise ImportError(
                        "TOML config requires Python 3.11+ or `pip install tomli`"
                    ) from exc
            overrides.update(tomllib.loads(text))
        else:
            overrides.update(json.loads(text))

    for env_key, (field_name, typ) in _ENV_MAP.items():
        raw = os.environ.get(env_key)
        if raw is not None:
            overrides[field_name] = _coerce(raw, typ)

    return ServiceConfig(**{k: v for k, v in overrides.items() if hasattr(ServiceConfig, k)})


_global: ServiceConfig | None = None


def get_config() -> ServiceConfig:
    global _global
    if _global is None:
        _global = load_config()
    return _global


def init_config(path: str | Path | None = None) -> ServiceConfig:
    global _global
    _global = load_config(path)
    return _global
