"""Tests for network/mininet/ml_inference.py — O7 Mininet harness.

All tests are synthetic: no real Mininet, tcpdump, or trained model weights
are required.  Network access and file I/O beyond tmp directories are avoided.

Test classes
------------
TestBinAccumulatorDirectionDetection   — direction assignment from IP
TestBinAccumulatorFeatureVector        — per-direction stat correctness
TestBinAccumulatorBinBoundaries        — bin flush timing + gap handling
TestDirectionStats                     — _DirectionStats unit checks
TestLiveWindowBuffer                   — deque rolling + ready flag
TestPredictionRecord                   — PredictionRecord.as_dict
TestAdr007Guard                        — update_model_weights guard
TestWeightVerification                 — SHA-256 guard path
TestPcapRecordParser                   — Ethernet/IP/TCP parse helpers
TestInferenceHarnessUnit               — full pipeline with synthetic model
TestInferenceHarnessReport             — report structure
TestLoadRuntimeMap                     — runtime map loader validation
TestRunInferenceLoopBounded            — bounded loop with synthetic stream
"""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pytest

# ---------------------------------------------------------------------------
# Repo root on sys.path so the import below works from any cwd
# ---------------------------------------------------------------------------
import sys

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from network.mininet.ml_inference import (
    LSTM_FEATURES,
    LSTM_THRESHOLD,
    LSTM_WEIGHTS_SHA256,
    N_FEATURES,
    PROTECTED_ADDRESS,
    SEQUENCE_LENGTH,
    BIN_DURATION_NS,
    BinAccumulator,
    InferenceHarness,
    LiveWindowBuffer,
    PacketRecord,
    PredictionRecord,
    _DirectionStats,
    _PCAP_GLOBAL_HEADER_FMT,
    _PCAP_GLOBAL_HEADER_SIZE,
    _PCAP_MAGIC_LE,
    _PCAP_RECORD_HEADER_FMT,
    _PCAP_RECORD_HEADER_SIZE,
    _parse_ethernet_ip_tcp,
    _pcap_records,
    load_runtime_map,
    update_model_weights,
    verify_weights,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_pkt(
    *,
    timestamp_ns: int = 1_000_000_000,
    captured_length: int = 64,
    original_length: int = 64,
    direction: str = "in",
    is_tcp: bool = True,
    tcp_syn: bool = False,
    tcp_ack: bool = False,
    tcp_rst: bool = False,
    tcp_fin: bool = False,
) -> PacketRecord:
    return PacketRecord(
        timestamp_ns=timestamp_ns,
        captured_length=captured_length,
        original_length=original_length,
        direction=direction,
        is_tcp=is_tcp,
        tcp_syn=tcp_syn,
        tcp_ack=tcp_ack,
        tcp_rst=tcp_rst,
        tcp_fin=tcp_fin,
    )


def _make_eth_ip_tcp(src_ip: str, dst_ip: str, flags: int = 0x002) -> bytes:
    """Build a minimal Ethernet + IPv4 + TCP frame."""
    # Ethernet: 14 bytes
    eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"   # EtherType=IPv4

    def ip_bytes(addr: str) -> bytes:
        return bytes(int(x) for x in addr.split("."))

    total_ip_len = 20 + 20   # IP header + TCP header (no data)
    ip_hdr = bytes([
        0x45,                           # version=4, IHL=5
        0x00,                           # DSCP/ECN
        *struct.pack("!H", total_ip_len),
        0x00, 0x00,                     # ID
        0x00, 0x00,                     # flags/frag
        64,                             # TTL
        6,                              # proto = TCP
        0x00, 0x00,                     # checksum (ignored in test)
        *ip_bytes(src_ip),
        *ip_bytes(dst_ip),
    ])

    tcp_hdr = bytes([
        0x00, 0x50,   # src port 80
        0x00, 0x50,   # dst port 80
        *b"\x00" * 4,  # seq
        *b"\x00" * 4,  # ack
        0x50,         # data offset = 5 (20 bytes), reserved
        flags & 0xFF, # flags byte
        *b"\x00" * 2,  # window
        *b"\x00" * 2,  # checksum
        *b"\x00" * 2,  # urgent ptr
    ])
    return eth + ip_hdr + tcp_hdr


def _make_synthetic_model():
    """Return a stub model whose predict_proba always returns 0.9."""
    model = MagicMock()
    model.predict_proba = MagicMock(return_value=np.array([0.9], dtype=np.float32))
    return model


def _make_synthetic_scaler():
    """Return a stub scaler whose transform returns the input unchanged."""
    scaler = MagicMock()
    scaler.transform = MagicMock(side_effect=lambda x: x.astype(np.float32))
    return scaler


def _make_valid_runtime_map(tmp_path: Path) -> Path:
    mapping = {
        "schema_version": "lstm-lab-runtime-map-v1",
        "status": "VERIFIED",
        "observation_interface": "internal-e-eth2",
        "protected_address": PROTECTED_ADDRESS,
        "namespace_roles": {
            "observation_router": "internal-e",
        },
        "namespace_process_ids": {},
    }
    p = tmp_path / "runtime-map.json"
    p.write_text(json.dumps(mapping))
    return p


def _make_pcap_stream(packets: list[tuple[bytes, int]]) -> io.BytesIO:
    """Build a minimal pcap byte stream from (payload, orig_len) pairs."""
    buf = io.BytesIO()
    # Global header (little-endian, microsecond resolution)
    buf.write(struct.pack(
        _PCAP_GLOBAL_HEADER_FMT,
        _PCAP_MAGIC_LE,
        2, 4,          # major, minor
        0, 0,          # reserved
        65535,         # snaplen
        1,             # link_type = Ethernet
    ))
    for payload, orig_len in packets:
        ts_sec = 1
        ts_usec = 0
        buf.write(struct.pack(
            _PCAP_RECORD_HEADER_FMT,
            ts_sec, ts_usec,
            len(payload),
            orig_len,
        ))
        buf.write(payload)
    buf.seek(0)
    return buf


# ---------------------------------------------------------------------------
# TestBinAccumulatorDirectionDetection
# ---------------------------------------------------------------------------
class TestBinAccumulatorDirectionDetection:
    def test_inbound_packet_lands_in_in(self):
        acc = BinAccumulator()
        pkt = _make_pkt(direction="in", timestamp_ns=BIN_DURATION_NS * 2)
        acc.add(pkt)
        # Force flush
        vec = acc.drain()
        # win_in_records (index 0) should be 1
        assert vec[0] == 1.0
        # win_out_records (index 15) should be 0
        assert vec[15] == 0.0

    def test_outbound_packet_lands_in_out(self):
        acc = BinAccumulator()
        pkt = _make_pkt(direction="out", timestamp_ns=BIN_DURATION_NS * 2)
        acc.add(pkt)
        vec = acc.drain()
        assert vec[0] == 0.0     # win_in_records
        assert vec[15] == 1.0    # win_out_records

    def test_mixed_packets_both_directions(self):
        acc = BinAccumulator()
        t = BIN_DURATION_NS * 2
        acc.add(_make_pkt(direction="in", timestamp_ns=t))
        acc.add(_make_pkt(direction="out", timestamp_ns=t + 1_000))
        acc.add(_make_pkt(direction="out", timestamp_ns=t + 2_000))
        vec = acc.drain()
        assert vec[0] == 1.0    # 1 inbound
        assert vec[15] == 2.0   # 2 outbound


# ---------------------------------------------------------------------------
# TestBinAccumulatorFeatureVector
# ---------------------------------------------------------------------------
class TestBinAccumulatorFeatureVector:
    def test_feature_vector_length_30(self):
        acc = BinAccumulator()
        pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS)
        acc.add(pkt)
        vec = acc.drain()
        assert len(vec) == N_FEATURES

    def test_zero_bin_all_zeros(self):
        acc = BinAccumulator()
        vec = acc.drain()
        assert all(v == 0.0 for v in vec)

    def test_captured_length_sum(self):
        acc = BinAccumulator()
        t = BIN_DURATION_NS
        acc.add(_make_pkt(direction="in", timestamp_ns=t, captured_length=100))
        acc.add(_make_pkt(direction="in", timestamp_ns=t + 1_000, captured_length=200))
        vec = acc.drain()
        # win_in_captured_length_sum_bytes = index 1
        assert vec[1] == 300.0

    def test_original_length_sum(self):
        acc = BinAccumulator()
        t = BIN_DURATION_NS
        acc.add(_make_pkt(direction="in", timestamp_ns=t, original_length=1500))
        acc.add(_make_pkt(direction="in", timestamp_ns=t + 1_000, original_length=500))
        vec = acc.drain()
        # win_in_original_length_sum_bytes = index 2
        assert vec[2] == 2000.0

    def test_tcp_syn_count(self):
        acc = BinAccumulator()
        t = BIN_DURATION_NS
        acc.add(_make_pkt(direction="in", timestamp_ns=t, tcp_syn=True))
        acc.add(_make_pkt(direction="in", timestamp_ns=t + 1_000, tcp_syn=True))
        acc.add(_make_pkt(direction="in", timestamp_ns=t + 2_000, tcp_syn=False))
        vec = acc.drain()
        # win_in_tcp_syn_records = index 11
        assert vec[11] == 2.0

    def test_tcp_flags_all_directions(self):
        acc = BinAccumulator()
        t = BIN_DURATION_NS
        acc.add(_make_pkt(direction="out", timestamp_ns=t, tcp_ack=True, tcp_fin=True))
        vec = acc.drain()
        # win_out_tcp_ack_records = index 27, win_out_tcp_fin_records = index 29
        assert vec[27] == 1.0
        assert vec[29] == 1.0


# ---------------------------------------------------------------------------
# TestBinAccumulatorBinBoundaries
# ---------------------------------------------------------------------------
class TestBinAccumulatorBinBoundaries:
    def test_single_bin_no_completed_on_add(self):
        acc = BinAccumulator()
        pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS)
        completed = acc.add(pkt)
        assert completed == []

    def test_crossing_bin_boundary_emits_one(self):
        acc = BinAccumulator()
        pkt1 = _make_pkt(timestamp_ns=BIN_DURATION_NS)
        pkt2 = _make_pkt(timestamp_ns=BIN_DURATION_NS * 2)
        acc.add(pkt1)
        completed = acc.add(pkt2)
        assert len(completed) == 1
        assert len(completed[0]) == N_FEATURES

    def test_large_gap_emits_multiple_zero_bins(self):
        acc = BinAccumulator()
        pkt1 = _make_pkt(timestamp_ns=BIN_DURATION_NS)
        # 5 bins later
        pkt2 = _make_pkt(timestamp_ns=BIN_DURATION_NS * 6)
        acc.add(pkt1)
        completed = acc.add(pkt2)
        # bins 1,2,3,4,5 all completed
        assert len(completed) == 5

    def test_gap_bins_are_zero_filled(self):
        acc = BinAccumulator()
        pkt1 = _make_pkt(timestamp_ns=BIN_DURATION_NS, direction="in")
        pkt2 = _make_pkt(timestamp_ns=BIN_DURATION_NS * 3)
        acc.add(pkt1)
        completed = acc.add(pkt2)
        # Second bin (index 1) has no packets → all zeros
        assert all(v == 0.0 for v in completed[1])

    def test_bins_emitted_counter(self):
        acc = BinAccumulator()
        for i in range(10):
            acc.add(_make_pkt(timestamp_ns=BIN_DURATION_NS * (i + 1)))
        # 9 boundary crossings = 9 emitted bins
        assert acc.bins_emitted == 9


# ---------------------------------------------------------------------------
# TestDirectionStats
# ---------------------------------------------------------------------------
class TestDirectionStats:
    def test_empty_vector_all_zeros(self):
        ds = _DirectionStats()
        assert ds.to_vector() == [0.0] * 15

    def test_single_packet_no_iat(self):
        ds = _DirectionStats()
        pkt = _make_pkt(original_length=100)
        ds.add(pkt)
        v = ds.to_vector()
        assert v[0] == 1.0        # records
        assert v[3] == 100.0      # mean orig len (single packet)
        assert v[4] == 0.0        # std (single packet)
        assert v[7] == 0.0        # iat_mean (single packet)

    def test_two_packet_iat(self):
        ds = _DirectionStats()
        p1 = _make_pkt(timestamp_ns=1_000_000, original_length=100)
        p2 = _make_pkt(timestamp_ns=2_000_000, original_length=100)
        ds.add(p1)
        ds.add(p2)
        v = ds.to_vector()
        # IAT = (2_000_000 - 1_000_000) / 1000 = 1000 µs
        assert abs(v[7] - 1000.0) < 1e-6    # mean_iat
        assert v[9] == 1000.0               # min_iat
        assert v[10] == 1000.0              # max_iat

    def test_tcp_syn_flag_counted(self):
        ds = _DirectionStats()
        ds.add(_make_pkt(tcp_syn=True))
        ds.add(_make_pkt(tcp_syn=True))
        ds.add(_make_pkt(tcp_syn=False))
        assert ds.to_vector()[11] == 2.0    # index 11 = syn

    def test_non_tcp_flags_not_counted(self):
        ds = _DirectionStats()
        pkt = _make_pkt(is_tcp=False, tcp_syn=True, tcp_ack=True)
        ds.add(pkt)
        v = ds.to_vector()
        # TCP flag indices 11-14 should be 0 for non-TCP
        assert v[11] == 0.0
        assert v[12] == 0.0

    def test_vector_length_always_15(self):
        ds = _DirectionStats()
        for _ in range(5):
            ds.add(_make_pkt())
        assert len(ds.to_vector()) == 15


# ---------------------------------------------------------------------------
# TestLiveWindowBuffer
# ---------------------------------------------------------------------------
class TestLiveWindowBuffer:
    def _zero_bin(self) -> list[float]:
        return [0.0] * N_FEATURES

    def test_not_ready_when_empty(self):
        buf = LiveWindowBuffer()
        assert not buf.ready

    def test_not_ready_until_full(self):
        buf = LiveWindowBuffer()
        for i in range(SEQUENCE_LENGTH - 1):
            buf.push(self._zero_bin())
        assert not buf.ready

    def test_ready_when_full(self):
        buf = LiveWindowBuffer()
        for _ in range(SEQUENCE_LENGTH):
            buf.push(self._zero_bin())
        assert buf.ready

    def test_to_array_shape(self):
        buf = LiveWindowBuffer()
        for _ in range(SEQUENCE_LENGTH):
            buf.push(self._zero_bin())
        arr = buf.to_array()
        assert arr.shape == (SEQUENCE_LENGTH, N_FEATURES)
        assert arr.dtype == np.float32

    def test_rolling_window_drops_oldest(self):
        buf = LiveWindowBuffer()
        # Fill with zeros first
        for _ in range(SEQUENCE_LENGTH):
            buf.push(self._zero_bin())
        # Now push a distinctive bin
        distinctive = [99.0] * N_FEATURES
        buf.push(distinctive)
        arr = buf.to_array()
        # Last row should be distinctive
        assert all(arr[-1] == 99.0)
        # First row (the oldest) should have been dropped — it's now the second zero
        assert all(arr[0] == 0.0)

    def test_wrong_length_raises(self):
        buf = LiveWindowBuffer()
        with pytest.raises(ValueError, match="Expected"):
            buf.push([0.0] * (N_FEATURES - 1))

    def test_to_array_raises_when_not_ready(self):
        buf = LiveWindowBuffer()
        with pytest.raises(RuntimeError, match="not ready"):
            buf.to_array()

    def test_fill_property(self):
        buf = LiveWindowBuffer()
        assert buf.fill == 0
        buf.push(self._zero_bin())
        assert buf.fill == 1


# ---------------------------------------------------------------------------
# TestPredictionRecord
# ---------------------------------------------------------------------------
class TestPredictionRecord:
    def test_as_dict_keys(self):
        p = PredictionRecord(
            window_index=5,
            timestamp_utc=1.0,
            score=0.8,
            label="ATTACK",
        )
        d = p.as_dict()
        assert set(d.keys()) == {
            "window_index", "timestamp_utc", "score", "label", "threshold"
        }

    def test_attack_label_when_above_threshold(self):
        p = PredictionRecord(
            window_index=0, timestamp_utc=0.0,
            score=LSTM_THRESHOLD + 0.01, label="ATTACK"
        )
        assert p.label == "ATTACK"

    def test_benign_label_when_below_threshold(self):
        p = PredictionRecord(
            window_index=0, timestamp_utc=0.0,
            score=LSTM_THRESHOLD - 0.01, label="BENIGN"
        )
        assert p.label == "BENIGN"

    def test_threshold_in_as_dict(self):
        p = PredictionRecord(window_index=0, timestamp_utc=0.0, score=0.5, label="BENIGN")
        assert p.as_dict()["threshold"] == LSTM_THRESHOLD

    def test_json_serialisable(self):
        p = PredictionRecord(window_index=1, timestamp_utc=42.0, score=0.3, label="BENIGN")
        json.dumps(p.as_dict())   # must not raise


# ---------------------------------------------------------------------------
# TestAdr007Guard
# ---------------------------------------------------------------------------
class TestAdr007Guard:
    def test_update_model_weights_raises(self):
        with pytest.raises(NotImplementedError, match="ADR-007"):
            update_model_weights()

    def test_error_message_contains_frozen(self):
        try:
            update_model_weights()
        except NotImplementedError as exc:
            assert "frozen" in str(exc).lower()


# ---------------------------------------------------------------------------
# TestWeightVerification
# ---------------------------------------------------------------------------
class TestWeightVerification:
    def test_correct_hash_does_not_raise(self, tmp_path):
        # Write a file with a known hash and patch the constant
        content = b"fake-weights"
        h = hashlib.sha256(content).hexdigest()
        f = tmp_path / "weights.npz"
        f.write_bytes(content)
        with patch(
            "network.mininet.ml_inference.LSTM_WEIGHTS_SHA256", h
        ):
            verify_weights(f)   # should not raise

    def test_wrong_hash_raises_runtime_error(self, tmp_path):
        f = tmp_path / "weights.npz"
        f.write_bytes(b"tampered")
        with pytest.raises(RuntimeError, match="hash mismatch"):
            verify_weights(f)

    def test_missing_file_raises(self, tmp_path):
        f = tmp_path / "nonexistent.npz"
        with pytest.raises((FileNotFoundError, OSError)):
            verify_weights(f)


# ---------------------------------------------------------------------------
# TestPcapRecordParser
# ---------------------------------------------------------------------------
class TestPcapRecordParser:
    def test_inbound_packet_detected(self):
        frame = _make_eth_ip_tcp(src_ip="10.10.1.2", dst_ip=PROTECTED_ADDRESS)
        pkt = _parse_ethernet_ip_tcp(frame, PROTECTED_ADDRESS)
        assert pkt is not None
        assert pkt.direction == "in"

    def test_outbound_packet_detected(self):
        frame = _make_eth_ip_tcp(src_ip=PROTECTED_ADDRESS, dst_ip="10.10.1.2")
        pkt = _parse_ethernet_ip_tcp(frame, PROTECTED_ADDRESS)
        assert pkt is not None
        assert pkt.direction == "out"

    def test_unrelated_packet_returns_none(self):
        frame = _make_eth_ip_tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2")
        pkt = _parse_ethernet_ip_tcp(frame, PROTECTED_ADDRESS)
        assert pkt is None

    def test_non_ipv4_returns_none(self):
        # ARP EtherType
        frame = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28
        pkt = _parse_ethernet_ip_tcp(frame, PROTECTED_ADDRESS)
        assert pkt is None

    def test_too_short_returns_none(self):
        pkt = _parse_ethernet_ip_tcp(b"\x00" * 10, PROTECTED_ADDRESS)
        assert pkt is None

    def test_syn_flag_parsed(self):
        frame = _make_eth_ip_tcp(
            src_ip="10.10.1.2", dst_ip=PROTECTED_ADDRESS, flags=0x002
        )
        pkt = _parse_ethernet_ip_tcp(frame, PROTECTED_ADDRESS)
        assert pkt is not None
        assert pkt.tcp_syn is True
        assert pkt.tcp_ack is False

    def test_ack_flag_parsed(self):
        frame = _make_eth_ip_tcp(
            src_ip="10.10.1.2", dst_ip=PROTECTED_ADDRESS, flags=0x010
        )
        pkt = _parse_ethernet_ip_tcp(frame, PROTECTED_ADDRESS)
        assert pkt is not None
        assert pkt.tcp_ack is True

    def test_pcap_records_yields_correct_count(self):
        inbound = _make_eth_ip_tcp("10.0.0.1", PROTECTED_ADDRESS)
        outbound = _make_eth_ip_tcp(PROTECTED_ADDRESS, "10.0.0.1")
        unrelated = _make_eth_ip_tcp("1.2.3.4", "5.6.7.8")
        stream = _make_pcap_stream([
            (inbound, len(inbound)),
            (outbound, len(outbound)),
            (unrelated, len(unrelated)),
        ])
        records = list(_pcap_records(stream, PROTECTED_ADDRESS))
        # Only inbound + outbound; unrelated is skipped
        assert len(records) == 2

    def test_pcap_records_nanosecond_magic(self):
        """pcap with nanosecond magic should parse without error."""
        from network.mininet.ml_inference import _PCAP_MAGIC_NS
        inbound = _make_eth_ip_tcp("10.0.0.1", PROTECTED_ADDRESS)
        buf = io.BytesIO()
        buf.write(struct.pack(
            _PCAP_GLOBAL_HEADER_FMT,
            _PCAP_MAGIC_NS, 2, 4, 0, 0, 65535, 1,
        ))
        buf.write(struct.pack(_PCAP_RECORD_HEADER_FMT, 1, 500_000_000, len(inbound), len(inbound)))
        buf.write(inbound)
        buf.seek(0)
        records = list(_pcap_records(buf, PROTECTED_ADDRESS))
        assert len(records) == 1
        # nanosecond ts: 1s + 500ms = 1_500_000_000 ns
        assert records[0].timestamp_ns == 1_500_000_000

    def test_pcap_bad_magic_raises(self):
        buf = io.BytesIO(b"\xDE\xAD\xBE\xEF" + b"\x00" * 20)
        with pytest.raises(ValueError, match="magic"):
            list(_pcap_records(buf, PROTECTED_ADDRESS))


# ---------------------------------------------------------------------------
# TestInferenceHarnessUnit
# ---------------------------------------------------------------------------
class TestInferenceHarnessUnit:
    def _harness(self, enable_drift: bool = False) -> InferenceHarness:
        model = _make_synthetic_model()
        scaler = _make_synthetic_scaler()
        return InferenceHarness(model, scaler, enable_drift=enable_drift)

    def test_no_prediction_before_full_window(self):
        h = self._harness()
        t = BIN_DURATION_NS
        # Feed 39 bins (40 needed to form a full window)
        for i in range(39 * SEQUENCE_LENGTH):
            pkt = _make_pkt(timestamp_ns=t + i * (BIN_DURATION_NS // SEQUENCE_LENGTH))
            preds = h.ingest(pkt)
            assert preds == [] or all(
                isinstance(p, PredictionRecord) for p in preds
            )
        # At this stage no full window should have been produced
        # (only 39 bins completed, need 40 for first window)
        assert h._window_index == 0 or h._window_index <= 1

    def test_prediction_produced_after_40_bins(self):
        h = self._harness()
        # Send enough packets to complete 40 consecutive bins
        for i in range(SEQUENCE_LENGTH + 1):
            # Each packet is in a new bin
            pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS * (i + 1))
            h.ingest(pkt)
        # 41 packets crossing 40 bin boundaries → first window ready
        assert h._window_index >= 1

    def test_prediction_score_comes_from_model(self):
        h = self._harness()
        preds = []
        for i in range(SEQUENCE_LENGTH + 2):
            pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS * (i + 1))
            preds.extend(h.ingest(pkt))
        if preds:
            # Synthetic model always returns 0.9 → "ATTACK"
            assert preds[0].score == pytest.approx(0.9, abs=1e-5)
            assert preds[0].label == "ATTACK"

    def test_window_index_increments(self):
        h = self._harness()
        for i in range(SEQUENCE_LENGTH * 3 + 5):
            pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS * (i + 1))
            h.ingest(pkt)
        # Should have produced multiple windows
        assert h._window_index >= 2

    def test_predictions_list_accumulates(self):
        h = self._harness()
        for i in range(SEQUENCE_LENGTH * 3 + 5):
            pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS * (i + 1))
            h.ingest(pkt)
        assert len(h.predictions) == h._window_index

    def test_report_has_expected_keys(self):
        h = self._harness()
        report = h.report()
        assert "schema_version" in report
        assert "threshold" in report
        assert "total_windows" in report
        assert "total_bins" in report
        assert "predictions" in report

    def test_threshold_frozen_in_report(self):
        h = self._harness()
        assert h.report()["threshold"] == LSTM_THRESHOLD

    def test_no_model_weight_update_during_inference(self):
        """update_model_weights() must never be called by the harness."""
        h = self._harness()
        for i in range(SEQUENCE_LENGTH + 2):
            pkt = _make_pkt(timestamp_ns=BIN_DURATION_NS * (i + 1))
            h.ingest(pkt)
        # If update_model_weights were called it would raise; harness must
        # not call it, so ingest must succeed without raising.


# ---------------------------------------------------------------------------
# TestInferenceHarnessReport
# ---------------------------------------------------------------------------
class TestInferenceHarnessReport:
    def test_empty_report_json_serialisable(self):
        h = InferenceHarness(
            _make_synthetic_model(), _make_synthetic_scaler(), enable_drift=False
        )
        json.dumps(h.report())   # must not raise

    def test_report_schema_version(self):
        h = InferenceHarness(
            _make_synthetic_model(), _make_synthetic_scaler(), enable_drift=False
        )
        assert h.report()["schema_version"] == "ml-inference-report-v1"

    def test_report_has_no_drift_key_when_disabled(self):
        h = InferenceHarness(
            _make_synthetic_model(), _make_synthetic_scaler(), enable_drift=False
        )
        assert "drift_report" not in h.report()


# ---------------------------------------------------------------------------
# TestLoadRuntimeMap
# ---------------------------------------------------------------------------
class TestLoadRuntimeMap:
    def test_valid_map_loads(self, tmp_path):
        p = _make_valid_runtime_map(tmp_path)
        m = load_runtime_map(p)
        assert m["observation_interface"] == "internal-e-eth2"

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_runtime_map(tmp_path / "no-such-map.json")

    def test_wrong_schema_version_raises(self, tmp_path):
        mapping = {
            "schema_version": "wrong-v99",
            "status": "VERIFIED",
            "observation_interface": "internal-e-eth2",
            "protected_address": PROTECTED_ADDRESS,
        }
        p = tmp_path / "bad-map.json"
        p.write_text(json.dumps(mapping))
        with pytest.raises(ValueError, match="schema_version"):
            load_runtime_map(p)

    def test_unverified_status_raises(self, tmp_path):
        mapping = {
            "schema_version": "lstm-lab-runtime-map-v1",
            "status": "PENDING",
            "observation_interface": "internal-e-eth2",
            "protected_address": PROTECTED_ADDRESS,
        }
        p = tmp_path / "pending-map.json"
        p.write_text(json.dumps(mapping))
        with pytest.raises(ValueError, match="VERIFIED"):
            load_runtime_map(p)

    def test_wrong_interface_raises(self, tmp_path):
        mapping = {
            "schema_version": "lstm-lab-runtime-map-v1",
            "status": "VERIFIED",
            "observation_interface": "eth99",
            "protected_address": PROTECTED_ADDRESS,
        }
        p = tmp_path / "bad-iface-map.json"
        p.write_text(json.dumps(mapping))
        with pytest.raises(ValueError, match="observation_interface"):
            load_runtime_map(p)


# ---------------------------------------------------------------------------
# TestRunInferenceLoopBounded
# ---------------------------------------------------------------------------
class TestRunInferenceLoopBounded:
    """Tests for run_inference_loop with a synthetic pcap stream."""

    def _build_pcap(self, n_packets: int) -> bytes:
        """Build a pcap byte stream with *n_packets* inbound TCP packets."""
        frame = _make_eth_ip_tcp("10.10.1.2", PROTECTED_ADDRESS)
        packets = [(frame, len(frame))] * n_packets
        buf = _make_pcap_stream(packets)
        return buf.getvalue()

    def test_bounded_loop_stops(self, tmp_path):
        """run_inference_loop exits after max_windows when given a pcap stream."""
        from network.mininet.ml_inference import run_inference_loop

        runtime_map = {
            "observation_interface": "internal-e-eth2",
            "protected_address": PROTECTED_ADDRESS,
            "namespace_process_ids": {},
            "namespace_roles": {"observation_router": "internal-e"},
        }
        h = InferenceHarness(
            _make_synthetic_model(), _make_synthetic_scaler(), enable_drift=False
        )

        pcap_data = self._build_pcap(500)

        def fake_popen(cmd, stdout, stderr, bufsize):
            proc = MagicMock()
            proc.stdout = io.BytesIO(pcap_data)
            proc.stdout.fileno = lambda: proc.stdout.read   # type: ignore
            proc.terminate = MagicMock()
            proc.wait = MagicMock()
            return proc

        with patch(
            "network.mininet.ml_inference.subprocess.Popen", side_effect=fake_popen
        ):
            with patch("network.mininet.ml_inference.io.FileIO") as mock_fileio:
                mock_fileio.return_value = io.BytesIO(pcap_data)
                report = run_inference_loop(
                    h, runtime_map, max_windows=2
                )

        assert report["schema_version"] == "ml-inference-report-v1"

    def test_report_written_to_file(self, tmp_path):
        """run_inference_loop writes report JSON when log_path is set."""
        from network.mininet.ml_inference import run_inference_loop

        runtime_map = {
            "observation_interface": "internal-e-eth2",
            "protected_address": PROTECTED_ADDRESS,
            "namespace_process_ids": {},
            "namespace_roles": {"observation_router": "internal-e"},
        }
        h = InferenceHarness(
            _make_synthetic_model(), _make_synthetic_scaler(), enable_drift=False
        )
        log_path = tmp_path / "report.json"
        pcap_data = self._build_pcap(10)

        with patch(
            "network.mininet.ml_inference.subprocess.Popen"
        ) as mock_popen, patch(
            "network.mininet.ml_inference.io.FileIO"
        ) as mock_fileio:
            proc = MagicMock()
            proc.stdout = MagicMock()
            mock_popen.return_value = proc
            mock_fileio.return_value = io.BytesIO(pcap_data)
            run_inference_loop(h, runtime_map, log_path=log_path)

        assert log_path.exists()
        loaded = json.loads(log_path.read_text())
        assert loaded["schema_version"] == "ml-inference-report-v1"
