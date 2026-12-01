"""Mininet ML inference harness — O7.

Subscribes to live packet data captured at the observation point
(``internal-e-eth2``) by a co-process running tcpdump, accumulates
per-direction 50 ms bins, and feeds the resulting (40, 30) feature
windows into the frozen LSTM model.

Design constraints
------------------
* ADR-007 (frozen-model gate): model weights and threshold are NEVER
  modified.  ``update_model_weights()`` is not called.
* No mitigation: this module only produces predictions / drift events.
  Mitigation is Thabile's domain (router policy).
* No test-set contamination: no held-out evaluation is performed here.

Public API
----------
* :class:`BinAccumulator` — stateful per-direction packet aggregator.
* :class:`LiveWindowBuffer` — rolls 40 bins into an LSTM input window.
* :class:`InferenceHarness` — high-level orchestrator.
* :func:`load_harness` — factory; reads runtime-map JSON + model weights.
* :func:`run_inference_loop` — blocking loop; call from controlled_lab.py
  or standalone.

Runtime dependency
------------------
Requires ``tcpdump`` on the observation-router network namespace and
``joblib`` (already installed: sklearn dependency).  The LSTM model uses
only NumPy, so no torch/tensorflow needed.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import struct
import subprocess
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

import numpy as np

# ---------------------------------------------------------------------------
# Repo-relative imports (adjust sys.path so this file is importable from any
# working directory, including tests that add the repo root to sys.path).
# ---------------------------------------------------------------------------
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ml.models.lstm import (  # noqa: E402
    LSTMModel,
    N_FEATURES,
    SEQUENCE_LENGTH,
)

# ---------------------------------------------------------------------------
# Frozen model constants (ADR-007)
# ---------------------------------------------------------------------------
LSTM_WEIGHTS_SHA256 = "ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066"
LSTM_MAX_FPR = 0.01          # operational threshold chosen at training time
LSTM_THRESHOLD = 0.3861      # score threshold frozen at validation — DO NOT CHANGE

DEFAULT_WEIGHTS_PATH = (
    _REPO_ROOT / "artifacts" / "models" / "lstm-lab-v1" / "lstm_weights.npz"
)
DEFAULT_SCALER_PATH = (
    _REPO_ROOT / "artifacts" / "models" / "lstm-lab-v1" / "scaler.pkl"
)
DEFAULT_RUNTIME_MAP = (
    _REPO_ROOT / "artifacts" / "lstm-mininet-runtime-map.json"
)

# Feature vector layout (must match ml/explain/shap_report.py:LSTM_FEATURES)
LSTM_FEATURES: tuple[str, ...] = (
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
assert len(LSTM_FEATURES) == N_FEATURES, (
    f"LSTM_FEATURES length mismatch: {len(LSTM_FEATURES)} != {N_FEATURES}"
)

# 50 ms per bin (matches offline collection)
BIN_DURATION_NS: int = 50_000_000
PROTECTED_ADDRESS = "192.168.50.1"

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ADR-007 guard — explicit barrier; never call during inference
# ---------------------------------------------------------------------------
def update_model_weights() -> None:  # noqa: D401
    """Unconditionally raises; model weights are frozen (ADR-007)."""
    raise NotImplementedError(
        "ADR-007: model weights are frozen.  Retraining is prohibited "
        "during the held-out evaluation period."
    )


# ---------------------------------------------------------------------------
# SHA-256 verification
# ---------------------------------------------------------------------------
def _sha256(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def verify_weights(path: Path) -> None:
    """Raise RuntimeError if the weights file hash does not match."""
    actual = _sha256(path)
    if actual != LSTM_WEIGHTS_SHA256:
        raise RuntimeError(
            f"LSTM weights hash mismatch — ADR-007 integrity check failed.\n"
            f"  expected: {LSTM_WEIGHTS_SHA256}\n"
            f"  actual:   {actual}\n"
            f"  path:     {path}"
        )
    logger.debug("weights SHA256 verified: %s", actual)


# ---------------------------------------------------------------------------
# Per-packet record (parsed from pcap-format tcpdump output)
# ---------------------------------------------------------------------------
@dataclass
class PacketRecord:
    """Minimal packet metadata extracted from a live capture."""

    timestamp_ns: int     # epoch nanoseconds
    captured_length: int  # bytes actually captured
    original_length: int  # wire-length bytes
    direction: str        # "in"  → toward protected server
    #                       "out" → away from protected server
    is_tcp: bool
    tcp_syn: bool
    tcp_ack: bool
    tcp_rst: bool
    tcp_fin: bool


# ---------------------------------------------------------------------------
# BinAccumulator — builds per-direction 50 ms feature vectors
# ---------------------------------------------------------------------------
class BinAccumulator:
    """Accumulates packets into consecutive 50 ms bins.

    For each completed bin, :meth:`drain` yields a 30-element feature list
    ordered as ``LSTM_FEATURES``.

    Parameters
    ----------
    bin_duration_ns:
        Bin width in nanoseconds (default 50 ms).
    protected_address:
        IP address of the protected server; used to decide direction.
    """

    def __init__(
        self,
        bin_duration_ns: int = BIN_DURATION_NS,
        protected_address: str = PROTECTED_ADDRESS,
    ) -> None:
        self._bin_ns = bin_duration_ns
        self._protected = protected_address
        self._bin_start: int | None = None
        self._bins_emitted: int = 0

        # Accumulators for current bin, per direction
        self._reset_bin()

    # ------------------------------------------------------------------
    def _reset_bin(self) -> None:
        # Both directions share the same bin window
        self._in: _DirectionStats = _DirectionStats()
        self._out: _DirectionStats = _DirectionStats()

    # ------------------------------------------------------------------
    def add(self, pkt: PacketRecord) -> list[list[float]]:
        """Add a packet; return a (possibly empty) list of completed bins.

        Each completed bin is a list of 30 floats matching ``LSTM_FEATURES``.
        Multiple bins may be returned when packets arrive with a gap larger
        than one bin width (gap bins are zero-filled).
        """
        if self._bin_start is None:
            self._bin_start = pkt.timestamp_ns - (pkt.timestamp_ns % self._bin_ns)

        completed: list[list[float]] = []

        # Advance bins until the packet fits in the current one
        while pkt.timestamp_ns >= self._bin_start + self._bin_ns:
            completed.append(self._flush_current())
            self._bin_start += self._bin_ns
            self._reset_bin()

        # Add to the current bin
        d = self._in if pkt.direction == "in" else self._out
        d.add(pkt)

        return completed

    # ------------------------------------------------------------------
    def drain(self) -> list[float]:
        """Force-flush the current (possibly partial) bin and return it."""
        vec = self._flush_current()
        self._reset_bin()
        self._bin_start = None
        return vec

    # ------------------------------------------------------------------
    def _flush_current(self) -> list[float]:
        self._bins_emitted += 1
        in_v = self._in.to_vector()
        out_v = self._out.to_vector()
        return in_v + out_v   # 15 + 15 = 30 features

    @property
    def bins_emitted(self) -> int:
        return self._bins_emitted


class _DirectionStats:
    """Accumulates packet stats for one direction within one bin."""

    def __init__(self) -> None:
        self.records: int = 0
        self.cap_sum: int = 0
        self.orig_sum: int = 0
        self._orig_lengths: list[int] = []
        self._timestamps_ns: list[int] = []
        self.syn: int = 0
        self.ack: int = 0
        self.rst: int = 0
        self.fin: int = 0

    def add(self, pkt: PacketRecord) -> None:
        self.records += 1
        self.cap_sum += pkt.captured_length
        self.orig_sum += pkt.original_length
        self._orig_lengths.append(pkt.original_length)
        self._timestamps_ns.append(pkt.timestamp_ns)
        if pkt.is_tcp:
            if pkt.tcp_syn:
                self.syn += 1
            if pkt.tcp_ack:
                self.ack += 1
            if pkt.tcp_rst:
                self.rst += 1
            if pkt.tcp_fin:
                self.fin += 1

    def to_vector(self) -> list[float]:
        """Return 15 feature values for this direction."""
        n = self.records
        lengths = self._orig_lengths
        ts = self._timestamps_ns

        if n == 0:
            # All zero when no traffic in this direction this bin
            return [0.0] * 15

        mean_len = self.orig_sum / n
        if n > 1:
            var = sum((x - mean_len) ** 2 for x in lengths) / n
            std_len = var ** 0.5
        else:
            std_len = 0.0

        min_len = float(min(lengths))
        max_len = float(max(lengths))

        # Inter-arrival times in µs
        if n > 1:
            iats_us = [
                (ts[i] - ts[i - 1]) / 1000.0 for i in range(1, len(ts))
            ]
            mean_iat = sum(iats_us) / len(iats_us)
            if len(iats_us) > 1:
                var_iat = sum((x - mean_iat) ** 2 for x in iats_us) / len(iats_us)
                std_iat = var_iat ** 0.5
            else:
                std_iat = 0.0
            min_iat = float(min(iats_us))
            max_iat = float(max(iats_us))
        else:
            mean_iat = std_iat = min_iat = max_iat = 0.0

        return [
            float(n),
            float(self.cap_sum),
            float(self.orig_sum),
            mean_len,
            std_len,
            min_len,
            max_len,
            mean_iat,
            std_iat,
            min_iat,
            max_iat,
            float(self.syn),
            float(self.ack),
            float(self.rst),
            float(self.fin),
        ]


# ---------------------------------------------------------------------------
# LiveWindowBuffer — rolls 40 bins into a (40, 30) LSTM input window
# ---------------------------------------------------------------------------
class LiveWindowBuffer:
    """Maintains a rolling window of the last ``seq_len`` bins.

    Parameters
    ----------
    seq_len:
        Window length (default: ``SEQUENCE_LENGTH`` = 40).
    n_features:
        Feature vector width (default: ``N_FEATURES`` = 30).
    """

    def __init__(
        self,
        seq_len: int = SEQUENCE_LENGTH,
        n_features: int = N_FEATURES,
    ) -> None:
        self._seq = seq_len
        self._nf = n_features
        self._buffer: deque[list[float]] = deque(maxlen=seq_len)

    def push(self, bin_vec: list[float]) -> None:
        """Append one bin vector."""
        if len(bin_vec) != self._nf:
            raise ValueError(
                f"Expected {self._nf} features, got {len(bin_vec)}"
            )
        self._buffer.append(bin_vec)

    @property
    def ready(self) -> bool:
        """True when the buffer holds exactly ``seq_len`` bins."""
        return len(self._buffer) == self._seq

    def to_array(self) -> np.ndarray:
        """Return (seq_len, n_features) float32 array; call only when ready."""
        if not self.ready:
            raise RuntimeError(
                f"Window not ready: {len(self._buffer)}/{self._seq} bins"
            )
        return np.array(list(self._buffer), dtype=np.float32)

    @property
    def fill(self) -> int:
        return len(self._buffer)


# ---------------------------------------------------------------------------
# Frozen model loader (ADR-007)
# ---------------------------------------------------------------------------
def load_model(
    weights_path: Path = DEFAULT_WEIGHTS_PATH,
    *,
    verify: bool = True,
) -> LSTMModel:
    """Load the frozen LSTM weights.

    Parameters
    ----------
    weights_path:
        Path to ``lstm_weights.npz``.
    verify:
        If True (default), SHA-256-verify the weights before loading.
        Only set False in unit tests with synthetic weights.
    """
    if verify:
        verify_weights(weights_path)
    model = LSTMModel.load(weights_path)
    logger.info("LSTM model loaded from %s", weights_path)
    return model


def load_scaler(scaler_path: Path = DEFAULT_SCALER_PATH):
    """Load the frozen StandardScaler that was fitted on the training set."""
    import joblib  # sklearn dependency; already installed

    scaler = joblib.load(scaler_path)
    logger.info("Scaler loaded from %s", scaler_path)
    return scaler


# ---------------------------------------------------------------------------
# Prediction result
# ---------------------------------------------------------------------------
@dataclass
class PredictionRecord:
    """Single LSTM inference result."""

    window_index: int         # 0-based, increments each inference step
    timestamp_utc: float      # wall-clock seconds (time.time())
    score: float              # raw sigmoid output ∈ [0, 1]
    label: str                # "ATTACK" if score >= LSTM_THRESHOLD else "BENIGN"
    threshold: float = LSTM_THRESHOLD

    def as_dict(self) -> dict:
        return {
            "window_index": self.window_index,
            "timestamp_utc": self.timestamp_utc,
            "score": self.score,
            "label": self.label,
            "threshold": self.threshold,
        }


# ---------------------------------------------------------------------------
# InferenceHarness — ties it all together
# ---------------------------------------------------------------------------
class InferenceHarness:
    """High-level orchestrator for live Mininet ML inference.

    Parameters
    ----------
    model:
        Loaded :class:`~ml.models.lstm.LSTMModel`.
    scaler:
        Fitted ``StandardScaler`` from training.
    threshold:
        Score threshold (frozen; do not change — ADR-007).
    enable_drift:
        If True, instantiate and feed a :class:`~ml.drift.DriftManager`.
    drift_kwargs:
        Keyword arguments forwarded to ``DriftManager.__init__``.
    """

    def __init__(
        self,
        model: LSTMModel,
        scaler,
        threshold: float = LSTM_THRESHOLD,
        *,
        enable_drift: bool = True,
        drift_kwargs: dict | None = None,
    ) -> None:
        self._model = model
        self._scaler = scaler
        self._threshold = threshold

        self._accumulator = BinAccumulator()
        self._window = LiveWindowBuffer()
        self._window_index: int = 0
        self._predictions: list[PredictionRecord] = []

        self._drift_manager = None
        if enable_drift:
            try:
                from ml.drift.drift_manager import DriftManager

                self._drift_manager = DriftManager(
                    supervised=False,  # no ground-truth labels in live mode
                    **(drift_kwargs or {}),
                )
                logger.info("DriftManager enabled (unsupervised mode)")
            except ImportError:
                logger.warning(
                    "ml.drift.drift_manager not importable; drift disabled"
                )

    # ------------------------------------------------------------------
    def ingest(self, pkt: PacketRecord) -> list[PredictionRecord]:
        """Process one packet; return any predictions produced.

        A prediction is produced each time a full 40-bin window is complete.
        """
        completed_bins = self._accumulator.add(pkt)
        predictions: list[PredictionRecord] = []
        for bin_vec in completed_bins:
            self._window.push(bin_vec)
            if self._window.ready:
                pred = self._run_inference()
                predictions.append(pred)
        return predictions

    # ------------------------------------------------------------------
    def _run_inference(self) -> PredictionRecord:
        """Run one LSTM forward pass on the current window."""
        raw_window = self._window.to_array()         # (40, 30)
        # Scale: flatten → transform → reshape
        flat = raw_window.reshape(1, -1)             # (1, 40*30)? No: per feature across time
        # StandardScaler was fitted on (N*T, F) — apply same way
        from sklearn.preprocessing import StandardScaler  # already loaded
        N, T, F = 1, SEQUENCE_LENGTH, N_FEATURES
        raw_3d = raw_window[np.newaxis, ...]         # (1, 40, 30)
        flat_2d = raw_3d.reshape(-1, F)              # (40, 30)
        scaled_2d = self._scaler.transform(flat_2d).astype(np.float32)
        scaled_3d = scaled_2d.reshape(1, T, F)      # (1, 40, 30)

        score = float(self._model.predict_proba(scaled_3d)[0])
        label = "ATTACK" if score >= self._threshold else "BENIGN"

        pred = PredictionRecord(
            window_index=self._window_index,
            timestamp_utc=time.time(),
            score=score,
            label=label,
        )
        self._window_index += 1
        self._predictions.append(pred)

        # Feed drift manager
        if self._drift_manager is not None:
            y_pred = int(score >= self._threshold)
            self._drift_manager.step(
                window=raw_window,
                score=score,
                y_pred=y_pred,
                y_true=None,          # unsupervised; no labels in live mode
            )

        logger.debug(
            "window %d: score=%.4f label=%s", pred.window_index, score, label
        )
        return pred

    # ------------------------------------------------------------------
    def report(self) -> dict:
        """Return a JSON-serialisable summary of all predictions and drift."""
        result: dict = {
            "schema_version": "ml-inference-report-v1",
            "threshold": self._threshold,
            "total_windows": self._window_index,
            "total_bins": self._accumulator.bins_emitted,
            "predictions": [p.as_dict() for p in self._predictions],
        }
        if self._drift_manager is not None:
            result["drift_report"] = self._drift_manager.report()
        return result

    @property
    def predictions(self) -> list[PredictionRecord]:
        return list(self._predictions)


# ---------------------------------------------------------------------------
# Runtime-map loader
# ---------------------------------------------------------------------------
def load_runtime_map(path: Path = DEFAULT_RUNTIME_MAP) -> dict:
    """Load and validate the Mininet runtime mapping JSON."""
    if not path.exists():
        raise FileNotFoundError(
            f"Runtime map not found: {path}\n"
            "Start the lab with controlled_lab.py first."
        )
    mapping = json.loads(path.read_text())
    if mapping.get("schema_version") != "lstm-lab-runtime-map-v1":
        raise ValueError(
            f"Unexpected schema_version: {mapping.get('schema_version')}"
        )
    if mapping.get("status") != "VERIFIED":
        raise ValueError(
            f"Runtime map status is not VERIFIED: {mapping.get('status')}"
        )
    obs_iface = mapping.get("observation_interface")
    if obs_iface != "internal-e-eth2":
        raise ValueError(
            f"Unexpected observation_interface: {obs_iface} "
            "(expected internal-e-eth2)"
        )
    logger.info("Runtime map loaded: observation_interface=%s", obs_iface)
    return mapping


# ---------------------------------------------------------------------------
# High-level factory
# ---------------------------------------------------------------------------
def load_harness(
    *,
    weights_path: Path = DEFAULT_WEIGHTS_PATH,
    scaler_path: Path = DEFAULT_SCALER_PATH,
    runtime_map_path: Path = DEFAULT_RUNTIME_MAP,
    verify_weights: bool = True,
    enable_drift: bool = True,
) -> tuple["InferenceHarness", dict]:
    """Load all components and return (harness, runtime_map).

    Raises on SHA-256 mismatch (ADR-007 guard) or missing files.
    """
    runtime_map = load_runtime_map(runtime_map_path)
    model = load_model(weights_path, verify=verify_weights)
    scaler = load_scaler(scaler_path)
    harness = InferenceHarness(
        model, scaler, enable_drift=enable_drift
    )
    return harness, runtime_map


# ---------------------------------------------------------------------------
# pcap packet parser (global capture header + per-record)
# ---------------------------------------------------------------------------
# Global pcap header layout (little-endian):
#   magic(4), major(2), minor(2), reserved1(4), reserved2(4),
#   snaplen(4), link_type(4)
_PCAP_GLOBAL_HEADER_FMT = "<IHHiIII"
_PCAP_GLOBAL_HEADER_SIZE = struct.calcsize(_PCAP_GLOBAL_HEADER_FMT)
_PCAP_RECORD_HEADER_FMT = "<IIII"   # ts_sec, ts_usec, incl_len, orig_len
_PCAP_RECORD_HEADER_SIZE = struct.calcsize(_PCAP_RECORD_HEADER_FMT)
_PCAP_MAGIC_LE = 0xA1B2C3D4
_PCAP_MAGIC_NS = 0xA1B23C4D       # nanosecond timestamps


def _parse_ethernet_ip_tcp(
    payload: bytes,
    protected_ip: str,
) -> PacketRecord | None:
    """Parse a raw Ethernet frame into a PacketRecord.

    Returns None if the frame is not IPv4 or cannot be parsed.
    """
    # Ethernet header: 14 bytes (dst[6] + src[6] + ethertype[2])
    if len(payload) < 14:
        return None
    ethertype = struct.unpack("!H", payload[12:14])[0]
    if ethertype != 0x0800:   # IPv4 only
        return None

    ip = payload[14:]
    if len(ip) < 20:
        return None

    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]
    src_ip = ".".join(str(b) for b in ip[12:16])
    dst_ip = ".".join(str(b) for b in ip[16:20])
    orig_len = struct.unpack("!H", ip[2:4])[0]  # total IP length

    # Direction relative to protected server
    if dst_ip == protected_ip:
        direction = "in"
    elif src_ip == protected_ip:
        direction = "out"
    else:
        return None   # unrelated traffic; skip

    is_tcp = proto == 6
    syn = ack = rst = fin = False

    if is_tcp:
        tcp = ip[ihl:]
        if len(tcp) >= 14:
            flags = tcp[13]
            fin = bool(flags & 0x01)
            syn = bool(flags & 0x02)
            rst = bool(flags & 0x04)
            ack = bool(flags & 0x10)

    return PacketRecord(
        timestamp_ns=0,          # filled in by the caller
        captured_length=0,       # filled in by the caller
        original_length=orig_len,
        direction=direction,
        is_tcp=is_tcp,
        tcp_syn=syn,
        tcp_ack=ack,
        tcp_rst=rst,
        tcp_fin=fin,
    )


def _pcap_records(
    stream: io.RawIOBase,
    protected_ip: str,
) -> Iterator[PacketRecord]:
    """Parse a pcap byte stream and yield :class:`PacketRecord` objects."""
    # Read and validate global header
    hdr_bytes = stream.read(_PCAP_GLOBAL_HEADER_SIZE)
    if not hdr_bytes or len(hdr_bytes) < _PCAP_GLOBAL_HEADER_SIZE:
        return
    magic, major, minor, _, _, snaplen, link_type = struct.unpack(
        _PCAP_GLOBAL_HEADER_FMT, hdr_bytes
    )
    if magic not in (_PCAP_MAGIC_LE, _PCAP_MAGIC_NS):
        raise ValueError(f"Unrecognised pcap magic: {magic:#x}")
    ns_resolution = magic == _PCAP_MAGIC_NS

    while True:
        rec_hdr = stream.read(_PCAP_RECORD_HEADER_SIZE)
        if not rec_hdr:
            break
        if len(rec_hdr) < _PCAP_RECORD_HEADER_SIZE:
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(
            _PCAP_RECORD_HEADER_FMT, rec_hdr
        )
        if ns_resolution:
            ts_ns = ts_sec * 1_000_000_000 + ts_frac
        else:
            ts_ns = ts_sec * 1_000_000_000 + ts_frac * 1_000

        payload = stream.read(incl_len)
        if len(payload) < incl_len:
            break

        pkt = _parse_ethernet_ip_tcp(payload, protected_ip)
        if pkt is None:
            continue
        pkt.timestamp_ns = ts_ns
        pkt.captured_length = incl_len
        yield pkt


# ---------------------------------------------------------------------------
# Live capture via tcpdump in the observation-router network namespace
# ---------------------------------------------------------------------------
def _tcpdump_command(
    interface: str,
    protected_ip: str,
    observation_router_pid: int | None,
) -> list[str]:
    """Build the tcpdump command list."""
    base = [
        "tcpdump",
        "--interface", interface,
        "--snapshot-length=96",    # enough for Ethernet + IP + TCP headers
        "--buffer-size=4096",
        "--immediate-mode",
        "--write=-",               # write pcap to stdout
        f"host {protected_ip}",    # only traffic to/from protected server
    ]
    if observation_router_pid is not None:
        # Run inside the internal-e network namespace via mnexec
        return [
            "mnexec", "-a", str(observation_router_pid),
            *base,
        ]
    return base


# ---------------------------------------------------------------------------
# Main inference loop
# ---------------------------------------------------------------------------
def run_inference_loop(
    harness: InferenceHarness,
    runtime_map: dict,
    *,
    log_path: Path | None = None,
    max_windows: int | None = None,
    on_prediction=None,
) -> dict:
    """Blocking inference loop over live traffic.

    Starts ``tcpdump`` in the ``internal-e`` network namespace (via
    ``mnexec``), parses the pcap stream, and feeds packets into *harness*.

    Parameters
    ----------
    harness:
        Pre-loaded :class:`InferenceHarness`.
    runtime_map:
        Loaded runtime-map dict (from :func:`load_runtime_map`).
    log_path:
        If set, the prediction/drift report is written here on exit.
    max_windows:
        Stop after this many LSTM inference windows (useful for tests /
        bounded collection sessions).  ``None`` = run until interrupted.
    on_prediction:
        Optional callback ``(PredictionRecord) -> None`` called after each
        inference step.

    Returns
    -------
    dict
        The final report from :meth:`InferenceHarness.report`.
    """
    iface = runtime_map["observation_interface"]
    protected_ip = runtime_map["protected_address"]
    pids = runtime_map.get("namespace_process_ids", {})
    obs_node = runtime_map.get("namespace_roles", {}).get("observation_router", "internal-e")
    obs_pid: int | None = pids.get(obs_node)

    cmd = _tcpdump_command(iface, protected_ip, obs_pid)
    logger.info("Starting capture: %s", " ".join(cmd))

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    try:
        stream = io.FileIO(proc.stdout.fileno(), mode="rb", closefd=False)
        for pkt in _pcap_records(stream, protected_ip):
            predictions = harness.ingest(pkt)
            for pred in predictions:
                if on_prediction is not None:
                    on_prediction(pred)
                logger.info(
                    "inference window=%d score=%.4f label=%s",
                    pred.window_index,
                    pred.score,
                    pred.label,
                )
            if max_windows is not None and harness._window_index >= max_windows:
                break
    except KeyboardInterrupt:
        logger.info("Capture interrupted by user")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    report = harness.report()
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = log_path.with_suffix(log_path.suffix + ".part")
        tmp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        tmp.replace(log_path)
        logger.info("Report written to %s", log_path)

    return report


# ---------------------------------------------------------------------------
# CLI entry point (optional — Thabile integrates via controlled_lab.py)
# ---------------------------------------------------------------------------
def _main() -> None:
    import argparse

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    parser = argparse.ArgumentParser(
        description="Mininet ML inference harness — attaches to internal-e-eth2 "
                    "and runs LSTM inference on live traffic."
    )
    parser.add_argument(
        "--runtime-map",
        type=Path,
        default=DEFAULT_RUNTIME_MAP,
        metavar="PATH",
        help="Path to lstm-mininet-runtime-map.json",
    )
    parser.add_argument(
        "--weights",
        type=Path,
        default=DEFAULT_WEIGHTS_PATH,
        metavar="PATH",
        help="Path to lstm_weights.npz",
    )
    parser.add_argument(
        "--scaler",
        type=Path,
        default=DEFAULT_SCALER_PATH,
        metavar="PATH",
        help="Path to scaler.pkl",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write JSON report to this path on exit",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip SHA-256 verification of weights (for testing only)",
    )
    parser.add_argument(
        "--no-drift",
        action="store_true",
        help="Disable drift detection (reduces CPU overhead)",
    )
    parser.add_argument(
        "--max-windows",
        type=int,
        default=None,
        metavar="N",
        help="Stop after N inference windows",
    )
    args = parser.parse_args()

    harness, runtime_map = load_harness(
        weights_path=args.weights,
        scaler_path=args.scaler,
        runtime_map_path=args.runtime_map,
        verify_weights=not args.no_verify,
        enable_drift=not args.no_drift,
    )

    report = run_inference_loop(
        harness,
        runtime_map,
        log_path=args.log,
        max_windows=args.max_windows,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    _main()
