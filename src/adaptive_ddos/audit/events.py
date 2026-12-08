"""Structured enforcement audit events."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

from ..common.time import now_utc_iso


class EventKind:
    BLOCK_RULE_INSTALLED  = "BLOCK_RULE_INSTALLED"
    BLOCK_RULE_REMOVED    = "BLOCK_RULE_REMOVED"
    RATE_LIMIT_APPLIED    = "RATE_LIMIT_APPLIED"
    RATE_LIMIT_REMOVED    = "RATE_LIMIT_REMOVED"
    ATTACK_VERDICT        = "ATTACK_VERDICT"
    BENIGN_VERDICT        = "BENIGN_VERDICT"
    DRIFT_DETECTED        = "DRIFT_DETECTED"
    SERVICE_STARTED       = "SERVICE_STARTED"
    SERVICE_STOPPED       = "SERVICE_STOPPED"
    LAB_READY             = "LAB_READY"
    MODEL_LOAD_ERROR      = "MODEL_LOAD_ERROR"
    RUNTIME_MAP_ERROR     = "RUNTIME_MAP_ERROR"
    ENFORCEMENT_ERROR     = "ENFORCEMENT_ERROR"


@dataclass
class AuditEvent:
    kind:            str
    reason:          str             = ""
    ts_utc:          str             = field(default_factory=now_utc_iso)
    source_cidr:     str | None      = None
    interface:       str | None      = None
    step_index:      int | None      = None
    drift_detector:  str | None      = None
    extra:           dict[str, Any]  = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return {k: v for k, v in d.items() if v is not None and v != {}}

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), default=str)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AuditEvent":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        base = {k: v for k, v in d.items() if k in known}
        extra = {k: v for k, v in d.items() if k not in known}
        if extra:
            base.setdefault("extra", {}).update(extra)
        return cls(**base)


class AuditLogger:
    def __init__(
        self,
        path: str | Path | None = None,
        buffer_size: int = 0,
    ) -> None:
        self._path   = Path(path) if path is not None else None
        self._buf    = buffer_size
        self._lock   = threading.Lock()
        self._pending: list[str] = []
        self._count  = 0

        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: AuditEvent) -> None:
        if self._path is None:
            return
        line = event.to_json()
        with self._lock:
            self._pending.append(line)
            self._count += 1
            if self._buf == 0 or len(self._pending) >= self._buf:
                self._flush_locked()

    def flush(self) -> None:
        if self._path is None:
            return
        with self._lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        if not self._pending:
            return
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(self._pending) + "\n")
        self._pending.clear()

    def close(self) -> None:
        self.flush()

    @property
    def events_recorded(self) -> int:
        return self._count

    def __enter__(self) -> "AuditLogger":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


_global_logger: AuditLogger = AuditLogger(path=None)


def configure_audit_log(path: str | Path | None, buffer_size: int = 0) -> AuditLogger:
    global _global_logger
    _global_logger = AuditLogger(path, buffer_size=buffer_size)
    return _global_logger


def record(event: AuditEvent) -> None:
    _global_logger.record(event)
