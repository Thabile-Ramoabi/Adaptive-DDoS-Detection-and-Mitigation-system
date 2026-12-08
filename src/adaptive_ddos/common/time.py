"""Shared time and expiry utilities for the adaptive DDoS service."""

from __future__ import annotations

import time as _time
from collections import OrderedDict
from typing import Hashable


def now_ns() -> int:
    return _time.time_ns()


def now_s() -> float:
    return _time.time()


def monotonic_ns() -> int:
    return _time.monotonic_ns()


def now_utc_iso() -> str:
    t = _time.gmtime()
    us = int((_time.time() % 1) * 1_000_000)
    return (
        f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d}T"
        f"{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}."
        f"{us:06d}Z"
    )


def bin_start_ns(ts_ns: int, bin_duration_ns: int) -> int:
    return ts_ns - (ts_ns % bin_duration_ns)


def bin_index(ts_ns: int, epoch_ns: int, bin_duration_ns: int) -> int:
    return (ts_ns - epoch_ns) // bin_duration_ns


class ExpiryWindow:
    def __init__(self, ttl_s: float, max_size: int = 0) -> None:
        if ttl_s <= 0:
            raise ValueError(f"ttl_s must be > 0, got {ttl_s}")
        self._ttl  = ttl_s
        self._max  = max_size
        self._data: OrderedDict[Hashable, float] = OrderedDict()

    def touch(self, key: Hashable) -> None:
        if key in self._data:
            del self._data[key]
        elif self._max and len(self._data) >= self._max:
            self._data.popitem(last=False)
        self._data[key] = _time.monotonic()

    def alive(self, key: Hashable) -> bool:
        ts = self._data.get(key)
        if ts is None:
            return False
        return (_time.monotonic() - ts) < self._ttl

    def expired(self, key: Hashable) -> bool:
        return not self.alive(key)

    def prune(self) -> list[Hashable]:
        now = _time.monotonic()
        dead = [k for k, ts in self._data.items() if (now - ts) >= self._ttl]
        for k in dead:
            del self._data[k]
        return dead

    def alive_keys(self) -> list[Hashable]:
        now = _time.monotonic()
        return [k for k, ts in self._data.items() if (now - ts) < self._ttl]

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: Hashable) -> bool:
        return self.alive(key)


class RateLimiter:
    def __init__(self, rate: int, window_s: float = 1.0) -> None:
        if rate <= 0:
            raise ValueError(f"rate must be > 0, got {rate}")
        if window_s <= 0:
            raise ValueError(f"window_s must be > 0, got {window_s}")
        self._rate   = rate
        self._window = window_s
        self._hits:  list[float] = []

    def allow(self) -> bool:
        now = _time.monotonic()
        cutoff = now - self._window
        self._hits = [t for t in self._hits if t > cutoff]
        if len(self._hits) >= self._rate:
            return False
        self._hits.append(now)
        return True

    @property
    def remaining(self) -> int:
        now = _time.monotonic()
        cutoff = now - self._window
        active = sum(1 for t in self._hits if t > cutoff)
        return max(0, self._rate - active)
