"""Feature stream transport adapter."""

from __future__ import annotations

import json
import queue
import threading
from pathlib import Path
from typing import Iterator

from .record import FeatureRecord


class FeatureStream:
    """Bounded, thread-safe queue of FeatureRecord objects with optional JSONL persistence."""

    def __init__(
        self,
        maxsize: int = 0,
        persist_path: str | Path | None = None,
        flush_every: int = 64,
    ) -> None:
        self._q: queue.Queue[FeatureRecord | None] = queue.Queue(maxsize=maxsize)
        self._persist_path = Path(persist_path) if persist_path else None
        self._flush_every  = flush_every
        self._lock         = threading.Lock()
        self._fh           = None
        self._put_count    = 0
        self._get_count    = 0

        if self._persist_path is not None:
            self._persist_path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = self._persist_path.open("a", encoding="utf-8", buffering=1)

    def put(self, record: FeatureRecord, block: bool = True, timeout: float | None = None) -> None:
        self._q.put(record, block=block, timeout=timeout)
        self._put_count += 1
        if self._fh is not None:
            with self._lock:
                self._fh.write(record.to_json() + "\n")
                if self._flush_every == 0 or (self._put_count % self._flush_every) == 0:
                    self._fh.flush()

    def put_nowait(self, record: FeatureRecord) -> None:
        self.put(record, block=False)

    def get(self, timeout: float | None = None) -> FeatureRecord | None:
        try:
            rec = self._q.get(block=(timeout != 0), timeout=timeout if timeout else None)
            if rec is None:
                return None
            self._get_count += 1
            return rec
        except queue.Empty:
            return None

    def close(self) -> None:
        if self._fh is not None:
            with self._lock:
                self._fh.flush()
                self._fh.close()
                self._fh = None

    def __iter__(self) -> Iterator[FeatureRecord]:
        while True:
            rec = self.get(timeout=1.0)
            if rec is None:
                if self.closed:
                    return
                continue
            yield rec

    @property
    def qsize(self) -> int:
        return self._q.qsize()

    @property
    def empty(self) -> bool:
        return self._q.empty()

    @property
    def closed(self) -> bool:
        return self._fh is None and self._persist_path is not None

    @property
    def put_count(self) -> int:
        return self._put_count

    @property
    def get_count(self) -> int:
        return self._get_count

    def stats(self) -> dict:
        return {
            "qsize":     self.qsize,
            "put_count": self._put_count,
            "get_count": self._get_count,
            "persisted": self._persist_path is not None,
        }

    def __enter__(self) -> "FeatureStream":
        return self

    def __exit__(self, *_) -> None:
        self.close()


def replay_jsonl(path: str | Path) -> Iterator[FeatureRecord]:
    """Yield FeatureRecord objects from a JSONL file."""
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            yield FeatureRecord.from_dict(json.loads(line))
