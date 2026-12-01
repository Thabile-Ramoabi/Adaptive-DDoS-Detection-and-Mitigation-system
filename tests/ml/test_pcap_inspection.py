"""Synthetic packet audit checks; no network activity or large fixtures."""

import io
import struct

import pytest
from data.inspect_pcap_archive import decode, scan_pcap


def pcap(records, magic=b"\xd4\xc3\xb2\xa1", endian="<"):
    header = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, 1)
    return io.BytesIO(
        header
        + b"".join(
            struct.pack(endian + "IIII", s, f, len(p), original) + p
            for s, f, p, original in records
        )
    )


def test_complete_record_counts_lengths_and_regressions():
    result = scan_pcap(pcap([(10, 2, b"1234", 8), (9, 3, b"12", 2)]), sample_stride=1)
    assert result["packet_count_complete"] == 2
    assert result["captured_bytes"] == 6
    assert result["truncated_packets"] == 1
    assert result["timestamp_regressions"] == 1
    assert result["minimum_timestamp_utc"] == "1970-01-01T00:00:09.000003000Z"
    assert result["per_second_complete"] == {"9": [1, 2], "10": [1, 8]}


def test_nanosecond_big_endian_and_partial_record_failure():
    stream = pcap([(10, 123, b"abc", 3)], b"\xa1\xb2\x3c\x4d", ">")
    assert scan_pcap(stream)["first_timestamp_utc"] == "1970-01-01T00:00:10.000000123Z"
    bad = stream.getvalue()[:-1]
    with pytest.raises(ValueError, match="Incomplete"):
        scan_pcap(io.BytesIO(bad))


def test_udp_fields_and_noninitial_fragment():
    ethernet = b"\0" * 12 + b"\x08\x00"
    ip = bytearray(20)
    ip[0], ip[9] = 0x45, 17
    ip[12:16], ip[16:20] = b"\x01\x02\x03\x04", b"\x05\x06\x07\x08"
    udp = struct.pack("!HHHH", 123, 80, 8, 0)
    result = decode(ethernet + ip + udp, 1)
    assert result["source"] == "1.2.3.4"
    assert result["destination_port"] == 80
    ip[7] = 1
    result = decode(ethernet + ip + udp, 1)
    assert "destination_port" not in result
    assert result["transport_unavailable"] == "noninitial_fragment"
