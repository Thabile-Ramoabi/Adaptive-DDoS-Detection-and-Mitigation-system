"""Synthetic exporter checks; no detector training or network traffic."""

import io
import json
import struct
import zipfile
from argparse import Namespace

import pytest
from data.build_lstm_bins import (
    Budget,
    Direction,
    assign_groups,
    bin_index,
    decode_record,
    export,
    iter_records,
    mark_gap,
    ns_from_iso,
    sequence_starts,
    sha256,
    validate_groups,
)
from data.inspect_pcap_archive import scan_pcap


def packet(fragment=0, tcp=True):
    ip = bytearray(20)
    ip[0], ip[9] = 0x45, 6 if tcp else 17
    ip[2:4] = (40 if tcp else 28).to_bytes(2, "big")
    ip[6:8] = fragment.to_bytes(2, "big")
    ip[12:16], ip[16:20] = b"\x01\x02\x03\x04", b"\xc0\xa8\x32\x01"
    transport = bytearray(20 if tcp else 8)
    transport[:4] = struct.pack("!HH", 1234, 80)
    if tcp:
        transport[12:14] = b"\x50\x02"
    else:
        transport[4:6] = (8).to_bytes(2, "big")
    return b"\0" * 12 + b"\x08\x00" + ip + transport


def pcap(times, packets=None):
    packets = packets if packets is not None else [packet()] * len(times)
    return (
        b"\xd4\xc3\xb2\xa1"
        + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
        + b"".join(
            struct.pack("<IIII", 0, microseconds, len(value), len(value)) + value
            for microseconds, value in zip(times, packets, strict=True)
        )
    )


def reverse_packet():
    value = bytearray(packet())
    value[26:30], value[30:34] = value[30:34], value[26:30]
    value[34:36], value[36:38] = value[36:38], value[34:36]
    return bytes(value)


def groups():
    return [
        {
            "id": "tcp",
            "protected_ip": "192.168.50.1",
            "protocol": 6,
            "service_port": 80,
            "rationale": "test",
        },
        {
            "id": "udp",
            "protected_ip": "192.168.50.1",
            "protocol": 17,
            "service_port": None,
            "rationale": "test",
        },
    ]


def setup_export(tmp_path, times, packets=None):
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("capture", pcap(times, packets))
    audit = tmp_path / "audit"
    audit.mkdir()
    with zipfile.ZipFile(path) as z:
        info = z.infolist()[0]
        with z.open(info) as stream:
            prior = scan_pcap(stream)
    prior["member"] = "capture"
    inventory = {
        "files": [
            {
                "bytes": path.stat().st_size,
                "sha256": sha256(path),
                "members": [
                    {
                        "name": "capture",
                        "compressed_bytes": info.compress_size,
                        "uncompressed_bytes": info.file_size,
                        "crc32": f"{info.CRC:08x}",
                    }
                ],
            }
        ]
    }
    (audit / "inventory.json").write_text(json.dumps(inventory))
    (audit / "capture-summary.json").write_text(json.dumps({"members": [prior]}))
    config = tmp_path / "groups.json"
    config.write_text(json.dumps({"groups": groups()}))
    out = tmp_path / "out"
    out.mkdir()
    args = Namespace(
        archive=path,
        audit_dir=audit,
        groups=config,
        start="1970-01-01T00:00:00Z",
        end="1970-01-01T00:00:00.200Z",
        bin_ms=50,
        sequence_bins=2,
        gap_threshold_ms=50,
        max_groups=8,
        oversize_bytes=1518,
        output_dir=out,
        max_output_bytes=1_048_576,
    )
    return args, Budget(out, args.max_output_bytes)


def test_integer_half_open_edges():
    assert [
        bin_index(t, 0, 100_000_000, 50_000_000)
        for t in (-1, 0, 49_999_999, 50_000_000, 99_999_999, 100_000_000)
    ] == [None, 0, 0, 1, 1, None]
    assert ns_from_iso("1970-01-01T00:00:00.000000001Z") == 1
    assert ns_from_iso("1970-01-01T04:00:00+04:00") == 0


def test_direction_service_normalization_and_fragments():
    fields = decode_record(packet(), 1)
    assert assign_groups(fields, groups()) == ([(0, 0)], [])
    fields["source"], fields["destination"] = fields["destination"], fields["source"]
    fields["source_port"], fields["destination_port"] = 80, 1234
    assert assign_groups(fields, groups()) == ([(0, 1)], [])
    fields["source_port"] = 81
    assert assign_groups(fields, groups()) == ([], [])
    fragmented = decode_record(packet(fragment=1), 1)
    assert "source_port" not in fragmented
    assert assign_groups(fragmented, groups()) == ([], [0])
    wild = groups()
    wild[0]["service_port"] = None
    assert assign_groups(fragmented, wild) == ([(0, 0)], [])


def test_lengths_truncation_oversize_and_missing_transport():
    fields = decode_record(packet(), 1)
    state = Direction()
    state.add(0, 54, 2000, fields, 1518)
    values, masks = state.output(6)
    assert values[:3] == [1, 54, 2000]
    assert values[3:7] == [2000, 0, 2000, 2000]
    assert values[7:11] == [None] * 4
    assert not any(masks[7:11])
    assert state.truncated == state.oversized == 1
    short = decode_record(packet()[:34], 1)
    assert "tcp_flags" not in short
    state.add(1000, 34, 54, short, 1518)
    values, masks = state.output(6)
    assert values[7:11] == [1, 0, 1, 1]
    assert values[11:] == [None] * 4
    assert not any(masks[11:])
    assert Direction().output(17)[0][:3] == [0, 0, 0]
    assert Direction().output(17)[0][3:] == [None] * 12


def test_sequence_and_uncertain_gap_boundaries():
    assert list(sequence_starts([False] * 1200, 40)) == list(range(1161))
    mask = [False] * 6
    mark_gap(mask, 49_999_999, 150_000_000, 0, 300_000_000, 50_000_000)
    assert mask == [False, True, True, False, False, False]
    assert list(sequence_starts(mask, 3)) == [3]
    assert list(sequence_starts([False] * 39, 40)) == []


def test_full_export_unknown_labels_masks_and_no_cross_group_sequences(tmp_path):
    args, budget = setup_export(
        tmp_path, [0, 49_000, 50_000, 100_000, 150_000, 200_000]
    )
    export(args, budget)
    bins = [
        json.loads(row)
        for row in (args.output_dir / "bins.jsonl").read_text().splitlines()
    ]
    sequences = [
        json.loads(row)
        for row in (args.output_dir / "sequences.jsonl").read_text().splitlines()
    ]
    assert len(bins) == 8
    assert len(sequences) == 6
    assert [b["features"][0] for b in bins[:4]] == [2, 1, 1, 1]
    assert all(
        b["label"] == "UNKNOWN"
        and not b["label_valid"]
        and b["observation_coverage"] == "UNKNOWN"
        for b in bins
    )
    assert all(not b["observed_gap_uncertain"] for b in bins)
    for seq in sequences:
        rows = bins[seq["row_start"] : seq["row_start"] + seq["row_count"]]
        assert {b["group_id"] for b in rows} == {seq["group_id"]}
        assert not seq["training_eligible"]
    report = json.loads((args.output_dir / "report.json").read_text())
    assert report["counters"]["outside_interval_records"] == 1
    assert (
        sum(p.stat().st_size for p in args.output_dir.iterdir())
        <= args.max_output_bytes
    )


def test_external_capture_edge_mask_is_written_and_blocks_crossing_sequences(tmp_path):
    args, budget = setup_export(tmp_path, [0, 49_000, 50_000, 100_000, 150_000])
    args.capture_edge_uncertain_bins = [1]
    export(args, budget)
    bins = [
        json.loads(row)
        for row in (args.output_dir / "bins.jsonl").read_text().splitlines()
    ]
    sequences = [
        json.loads(row)
        for row in (args.output_dir / "sequences.jsonl").read_text().splitlines()
    ]
    report = json.loads((args.output_dir / "report.json").read_text())
    assert bins[1]["capture_edge_uncertain"] is True
    assert bins[0]["capture_edge_uncertain"] is False
    assert report["externally_marked_capture_edge_uncertain_bin_indices"] == [1]
    assert all(
        not (sequence["start_bin"] <= 1 < sequence["end_bin_exclusive"])
        for sequence in sequences
    )


def test_reversal_and_malformed_record_fail_clearly(tmp_path):
    args, budget = setup_export(tmp_path, [50_000, 0, 200_000])
    with pytest.raises(ValueError, match="Timestamp reversal"):
        export(args, budget)
    failure = json.loads((args.output_dir / "stream-failure.json").read_text())
    assert failure["counters_partial"]["timestamp_reversals"] == 1
    assert not (args.output_dir / "bins.jsonl").exists()
    with pytest.raises(ValueError, match="incomplete"):
        list(iter_records(io.BytesIO(pcap([0])[:-1]), {}))


def test_same_bin_cross_direction_reorder_requires_explicit_tolerance_and_masks_history(
    tmp_path,
):
    args, budget = setup_export(
        tmp_path,
        [0, 50_100, 50_000, 100_000, 150_000, 199_000],
        [
            packet(),
            packet(),
            reverse_packet(),
            packet(),
            packet(),
            packet(),
        ],
    )
    args.same_bin_reorder_tolerance_us = 100
    args.gap_threshold_ms = 250
    args.sequence_bins = 1
    export(args, budget)
    bins = [
        json.loads(row)
        for row in (args.output_dir / "bins.jsonl").read_text().splitlines()
    ]
    sequences = [
        json.loads(row)
        for row in (args.output_dir / "sequences.jsonl").read_text().splitlines()
    ]
    report = json.loads((args.output_dir / "report.json").read_text())
    assert bins[1]["observed_order_uncertain"] is True
    assert bins[5]["observed_order_uncertain"] is True
    assert report["timestamp_reorders_tolerated"] == 1
    assert report["order_uncertain_bins_per_group"] == 1
    assert report["timestamp_reorder_examples"][0]["reversal_us"] == 100
    assert {sequence["start_bin"] for sequence in sequences} == {0, 2}
    assert all(
        not (sequence["start_bin"] <= 1 < sequence["end_bin_exclusive"])
        for sequence in sequences
    )


def test_timestamp_reorder_tolerance_does_not_allow_cross_bin_or_same_direction_order(
    tmp_path,
):
    args, budget = setup_export(
        tmp_path, [50_100, 49_900], [packet(), reverse_packet()]
    )
    args.same_bin_reorder_tolerance_us = 100
    with pytest.raises(ValueError, match="Timestamp reversal"):
        export(args, budget)

    same_direction_root = tmp_path / "same-direction"
    same_direction_root.mkdir()
    args, budget = setup_export(same_direction_root, [50_100, 50_000])
    args.same_bin_reorder_tolerance_us = 100
    with pytest.raises(ValueError, match="Timestamp reversal in feature stream"):
        export(args, budget)


def test_group_and_output_bounds(tmp_path):
    bad = groups()
    bad.append({**bad[0], "id": "duplicate-scope", "service_port": None})
    with pytest.raises(ValueError, match="Overlapping"):
        validate_groups({"groups": bad})
    budget = Budget(tmp_path, 10)
    with pytest.raises(ValueError, match="Output-size limit"):
        budget.file("too-large.json", {"large": "0123456789"})
    assert sum(p.stat().st_size for p in tmp_path.iterdir()) <= 10
