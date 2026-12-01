"""Bounded read-only ZIP-to-window feature-pipeline prototype; never labels/trains."""

import argparse
import collections
import ctypes
import datetime as dt
import hashlib
import ipaddress
import itertools
import json
import math
import os
import re
import shutil
import struct
import sys
import time
import zipfile
from pathlib import Path

try:
    from data.inspect_pcap_archive import BLOCK, MAGIC, MAX_PACKET, decode, iso
except ModuleNotFoundError:
    from inspect_pcap_archive import BLOCK, MAGIC, MAX_PACKET, decode, iso

FIELDS = [
    "records",
    "captured_length_sum_bytes",
    "original_length_sum_bytes",
    "original_length_mean_bytes",
    "original_length_std_bytes",
    "original_length_min_bytes",
    "original_length_max_bytes",
    "iat_mean_us",
    "iat_std_us",
    "iat_min_us",
    "iat_max_us",
    "tcp_syn_records",
    "tcp_ack_records",
    "tcp_rst_records",
    "tcp_fin_records",
]
FEATURES = [
    f"win_{direction}_{field}" for direction in ("in", "out") for field in FIELDS
]
FLAGS = (2, 16, 4, 1)
MAX_GROUP_BINS = 10_000


def ns_from_iso(value):
    match = re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?(?:Z|[+-]\d{2}:\d{2})",
        value,
    )
    if not match:
        raise ValueError(
            "ISO timestamp with explicit timezone and <=9 fraction digits required"
        )
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Explicit timezone required")
    delta = parsed.replace(microsecond=0).astimezone(dt.UTC) - dt.datetime(
        1970, 1, 1, tzinfo=dt.UTC
    )
    fraction_ns = int((match.group(1) or "0").ljust(9, "0"))
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + fraction_ns


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def memory_snapshot():
    if os.name != "nt":
        return {"measurement": "Windows process instrumentation unavailable"}

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (name, ctypes.c_ulonglong)
            for name in (
                "total",
                "available",
                "page_total",
                "page_free",
                "virtual",
                "virtual_free",
                "extended",
            )
        ]

    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_ulong), ("faults", ctypes.c_ulong)] + [
            (name, ctypes.c_size_t)
            for name in (
                "peak",
                "working",
                "quota_peak_paged",
                "quota_paged",
                "quota_peak_nonpaged",
                "quota_nonpaged",
                "pagefile",
                "peak_pagefile",
            )
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
    ]
    status, counters = Status(), Counters()
    status.length, counters.cb = ctypes.sizeof(status), ctypes.sizeof(counters)
    if not kernel.GlobalMemoryStatusEx(
        ctypes.byref(status)
    ) or not psapi.GetProcessMemoryInfo(
        kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    ):
        raise OSError("Memory instrumentation failed")
    return {
        "available_physical_bytes": status.available,
        "total_physical_bytes": status.total,
        "working_set_bytes": counters.working,
        "lifetime_peak_working_set_bytes": counters.peak,
    }


class Budget:
    def __init__(self, directory, limit):
        self.directory, self.limit, self.used = directory, limit, 0

    def write(self, stream, value):
        data = (
            json.dumps(value, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode()
        if self.used + len(data) > self.limit:
            raise ValueError("Output-size limit reached; partial outputs preserved")
        stream.write(data)
        self.used += len(data)

    def file(self, name, value):
        with (self.directory / name).open("wb") as stream:
            self.write(stream, value)


def validate_groups(config, maximum=8):
    groups = config["groups"]
    if not 1 <= len(groups) <= maximum <= 8:
        raise ValueError("Group count must be bounded by 8")
    seen = set()
    for group in groups:
        if not isinstance(group["id"], str) or not group["id"] or group["id"] in seen:
            raise ValueError("Missing/duplicate group ID")
        seen.add(group["id"])
        ipaddress.ip_address(group["protected_ip"])
        if group["protocol"] not in (6, 17) or type(group["protocol"]) is not int:
            raise ValueError("Only explicit TCP=6 or UDP=17 groups supported")
        port = group["service_port"]
        if port is not None and (type(port) is not int or not 0 <= port <= 65535):
            raise ValueError("Service port must be null or 0..65535")
        if not group.get("rationale"):
            raise ValueError("Group rationale required before export")
    for index, left in enumerate(groups):
        for right in groups[index + 1 :]:
            if (left["protected_ip"], left["protocol"]) == (
                right["protected_ip"],
                right["protocol"],
            ) and (
                left["service_port"] is None
                or right["service_port"] is None
                or left["service_port"] == right["service_port"]
            ):
                raise ValueError("Overlapping groups could double-count records")
    return groups


def decode_record(prefix, linktype):
    fields = decode(prefix, linktype)
    if fields["status"] != "ip":
        return fields
    offset = 14
    ethertype = int.from_bytes(prefix[12:14], "big")
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8):
            break
        ethertype = int.from_bytes(prefix[offset + 2 : offset + 4], "big")
        offset += 4
    ip_payload_length = None
    if ethertype == 0x0800:
        ihl = (prefix[offset] & 15) * 4
        declared = int.from_bytes(prefix[offset + 2 : offset + 4], "big")
        if declared < ihl:
            return {"status": "malformed_ipv4_length"}
        fields["ip_declared_length_bytes"] = declared
        ip_payload_length = declared - ihl
        fragment_word = int.from_bytes(prefix[offset + 6 : offset + 8], "big")
        fields["fragmented"] = bool(fragment_word & 0x3FFF)
        offset += ihl
    else:
        fields["fragmented"] = False
        offset += 40
    if "source_port" in fields:
        minimum = 20 if fields["protocol"] == 6 else 8
        invalid = len(prefix) < offset + minimum or (
            ip_payload_length is not None and ip_payload_length < minimum
        )
        if fields["protocol"] == 6 and not invalid:
            header_bytes = (prefix[offset + 12] >> 4) * 4
            invalid = (
                header_bytes < 20
                or len(prefix) < offset + header_bytes
                or (ip_payload_length is not None and ip_payload_length < header_bytes)
            )
        if fields["protocol"] == 17 and not invalid:
            # A first fragment's UDP length may exceed this IP fragment; do not reassemble.
            invalid = int.from_bytes(prefix[offset + 4 : offset + 6], "big") < 8
        if invalid:
            for key in ("source_port", "destination_port", "tcp_flags"):
                fields.pop(key, None)
            fields["transport_unavailable"] = "short_or_malformed_transport"
    return fields


def assign_groups(fields, groups):
    matched, unresolved = [], []
    if fields["status"] != "ip":
        return matched, unresolved
    for index, group in enumerate(groups):
        if fields["protocol"] != group["protocol"]:
            continue
        inbound = fields["destination"] == group["protected_ip"]
        outbound = fields["source"] == group["protected_ip"]
        if inbound and outbound:
            unresolved.append(index)
            continue
        if not inbound and not outbound:
            continue
        direction = 0 if inbound else 1
        key = "destination_port" if inbound else "source_port"
        if group["service_port"] is not None:
            if key not in fields:
                unresolved.append(index)
                continue
            if fields[key] != group["service_port"]:
                continue
        matched.append((index, direction))
    if len(matched) > 1:
        raise ValueError("Ambiguous group assignment")
    return matched, unresolved


def iter_records(stream, stats):
    digest = hashlib.sha256()

    def read(size):
        data = stream.read(size)
        digest.update(data)
        return data

    header = read(24)
    if len(header) != 24 or header[:4] not in MAGIC:
        raise ValueError("Unsupported/malformed PCAP header")
    endian, resolution = MAGIC[header[:4]]
    major, minor, _zone, _sigfigs, snaplen, network = struct.unpack(
        endian + "HHiIII", header[4:]
    )
    if (major, minor) != (2, 4) or snaplen == 0:
        raise ValueError("Unsupported PCAP version/snaplen")
    record = struct.Struct(endian + "IIII")
    stats.update(
        records=0,
        first_ns=None,
        last_ns=None,
        minimum_ns=None,
        maximum_ns=None,
        linktype=network & 0xFFFF,
    )
    tail = b""
    while True:
        chunk = read(BLOCK)
        if not chunk:
            break
        buffer, pos = tail + chunk, 0
        while len(buffer) - pos >= 16:
            sec, fraction, captured, original = record.unpack_from(buffer, pos)
            if (
                fraction >= resolution
                or captured > min(MAX_PACKET, snaplen)
                or captured > original
            ):
                raise ValueError("Malformed/unbounded PCAP record")
            end = pos + 16 + captured
            if end > len(buffer):
                break
            timestamp = sec * 1_000_000_000 + fraction * (1_000_000_000 // resolution)
            stats["records"] += 1
            if stats["first_ns"] is None:
                stats["first_ns"] = stats["minimum_ns"] = stats["maximum_ns"] = (
                    timestamp
                )
            stats["last_ns"] = timestamp
            stats["minimum_ns"] = min(stats["minimum_ns"], timestamp)
            stats["maximum_ns"] = max(stats["maximum_ns"], timestamp)
            yield (
                timestamp,
                captured,
                original,
                buffer[pos + 16 : min(end, pos + 272)],
                stats["linktype"],
            )
            pos = end
        tail = buffer[pos:]
    if tail:
        raise ValueError("Malformed/incomplete final PCAP record")
    stats.update(sha256=digest.hexdigest(), crc_verified=True)


class Moments:
    __slots__ = ("m2", "maximum", "mean", "minimum", "n")

    def __init__(self):
        self.n, self.mean, self.m2, self.minimum, self.maximum = 0, 0.0, 0.0, None, None

    def add(self, value):
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (value - self.mean)
        self.minimum = value if self.minimum is None else min(self.minimum, value)
        self.maximum = value if self.maximum is None else max(self.maximum, value)

    def values(self):
        return (
            [self.mean, math.sqrt(max(0, self.m2 / self.n)), self.minimum, self.maximum]
            if self.n
            else [None] * 4
        )


class Direction:
    __slots__ = (
        "captured",
        "flags",
        "fragmented",
        "iat",
        "last_ns",
        "length",
        "missing_tcp",
        "missing_transport",
        "n",
        "original",
        "oversized",
        "truncated",
    )

    def __init__(self):
        self.n = self.captured = self.original = self.missing_tcp = 0
        self.truncated = self.oversized = self.missing_transport = self.fragmented = 0
        self.length, self.iat = Moments(), Moments()
        self.last_ns, self.flags = None, [0] * 4

    def add(self, timestamp, captured, original, fields, oversize_bytes):
        self.n += 1
        self.captured += captured
        self.original += original
        self.length.add(original)
        if self.last_ns is not None:
            if timestamp < self.last_ns:
                raise ValueError("Timestamp reversal in feature stream")
            self.iat.add((timestamp - self.last_ns) / 1000)
        self.last_ns = timestamp
        self.truncated += captured < original
        self.oversized += max(captured, original) > oversize_bytes
        self.missing_transport += "source_port" not in fields
        self.fragmented += bool(fields.get("fragmented"))
        if fields["protocol"] == 6:
            if "tcp_flags" not in fields:
                self.missing_tcp += 1
            else:
                for index, flag in enumerate(FLAGS):
                    self.flags[index] += bool(fields["tcp_flags"] & flag)

    def output(self, protocol, unassigned=False):
        flags = self.flags if protocol == 6 and not self.missing_tcp else [None] * 4
        values = [
            self.n,
            self.captured,
            self.original,
            *self.length.values(),
            *self.iat.values(),
            *flags,
        ]
        return values, [value is not None and not unassigned for value in values]


def bin_index(timestamp, start, end, width):
    return (timestamp - start) // width if start <= timestamp < end else None


def is_tolerable_same_bin_reorder(previous, current, start, end, width, tolerance_ns):
    if current >= previous:
        return False
    previous_bin = bin_index(previous, start, end, width)
    current_bin = bin_index(current, start, end, width)
    if (
        tolerance_ns <= 0
        or previous - current > tolerance_ns
        or previous_bin is None
        or previous_bin != current_bin
    ):
        raise ValueError(
            "Timestamp reversal exceeds the configured same-bin tolerance"
        )
    return True


def mark_gap(mask, left, right, start, end, width):
    first, last = max(start, left + 1), min(end, right)
    if first < last:
        lo, hi = (first - start) // width, (last - 1 - start) // width
        for index in range(lo, hi + 1):
            mask[index] = True


def sequence_starts(blocked, length):
    if length < 1:
        raise ValueError("Sequence length must be positive")
    running = 0
    for index, invalid in enumerate(blocked):
        running = 0 if invalid else running + 1
        if running >= length:
            yield index - length + 1


def select_members(archive, inventory, audit, start, end):
    actual = archive.infolist()
    expected = inventory["files"][0]["members"]
    if len(actual) != len(expected) or len({i.filename for i in actual}) != len(actual):
        raise ValueError("ZIP inventory count or duplicate member mismatch")
    for info, prior in zip(actual, expected):
        if (info.filename, info.file_size, info.compress_size, f"{info.CRC:08x}") != (
            prior["name"],
            prior["uncompressed_bytes"],
            prior["compressed_bytes"],
            prior["crc32"],
        ):
            raise ValueError("ZIP central directory changed")
    indexed = {member["member"]: member for member in audit["members"]}
    if set(indexed) != {i.filename for i in actual}:
        raise ValueError("Timestamp inventory incomplete")
    ordered = sorted(
        indexed.values(), key=lambda m: ns_from_iso(m["minimum_timestamp_utc"])
    )
    overlaps = []
    for left, right in itertools.pairwise(ordered):
        if ns_from_iso(right["minimum_timestamp_utc"]) < ns_from_iso(
            left["maximum_timestamp_utc"]
        ):
            overlaps.append([left["member"], right["member"]])
    if overlaps:
        raise ValueError(f"Unresolved cross-member overlaps: {overlaps[:8]}")
    selected = [
        m
        for m in ordered
        if ns_from_iso(m["minimum_timestamp_utc"]) < end
        and ns_from_iso(m["maximum_timestamp_utc"]) >= start
    ]
    if not selected:
        raise ValueError("No members overlap requested interval")
    return selected


def export(args, budget):
    begin = time.perf_counter()
    memory_before = memory_snapshot()
    config = json.loads(args.groups.read_text(encoding="utf-8-sig"))
    groups = validate_groups(config, args.max_groups)
    start, end = ns_from_iso(args.start), ns_from_iso(args.end)
    width, gap_threshold = args.bin_ms * 1_000_000, args.gap_threshold_ms * 1_000_000
    reorder_tolerance_us = getattr(args, "same_bin_reorder_tolerance_us", 0)
    if (
        width <= 0
        or end <= start
        or (end - start) % width
        or gap_threshold < width
        or args.sequence_bins < 1
        or not 0 <= reorder_tolerance_us <= 1000
    ):
        raise ValueError("Invalid grid/sequence/gap settings")
    reorder_tolerance_ns = reorder_tolerance_us * 1000
    count = (end - start) // width
    if count * len(groups) > MAX_GROUP_BINS:
        raise ValueError("Group/bin state budget exceeded")
    if not args.archive.is_file():
        raise FileNotFoundError(args.archive)
    inventory = json.loads((args.audit_dir / "inventory.json").read_text())
    audit = json.loads((args.audit_dir / "capture-summary.json").read_text())
    expected = inventory["files"][0]
    if (
        args.archive.stat().st_size != expected["bytes"]
        or sha256(args.archive) != expected["sha256"]
    ):
        raise ValueError("Archive hash/size differs from verified inventory")
    plan = {
        "command": [sys.executable, *sys.argv],
        "python": sys.version,
        "type": "feature-pipeline prototype",
        "archive": str(args.archive.resolve()),
        "archive_sha256": expected["sha256"],
        "inventory_sha256": sha256(args.audit_dir / "inventory.json"),
        "timestamp_inventory_sha256": sha256(args.audit_dir / "capture-summary.json"),
        "groups": groups,
        "group_config_sha256": sha256(args.groups),
        "start_ns": start,
        "end_ns_exclusive": end,
        "bin_width_ns": width,
        "bin_count_per_group": count,
        "sequence_bins": args.sequence_bins,
        "sequence_stride_bins": 1,
        "same_bin_reorder_tolerance_us": reorder_tolerance_us,
        "timestamp_order_policy": (
            "Strict unless an explicit tolerance permits a same-bin reversal; "
            "per-direction reversals always fail."
        ),
        "externally_marked_capture_edge_uncertain_bin_indices": sorted(
            set(getattr(args, "capture_edge_uncertain_bins", []))
        ),
        "gap_threshold_ns": gap_threshold,
        "oversize_reference_bytes": args.oversize_bytes,
        "output_limit_bytes": args.max_output_bytes,
        "feature_order": FEATURES,
        "timestamp_policy": "Encoded UTC unchanged; possible CSV+4h correspondence is audit-only, not applied.",
        "labels": "UNKNOWN",
        "observation_coverage": "UNKNOWN",
        "split_assignments": None,
        "preprocessing_fitted": False,
        "disk_before": shutil.disk_usage(args.archive.parent)._asdict(),
        "script_sha256": sha256(Path(__file__)),
    }
    budget.file("export-plan.json", plan)
    states = [[[Direction(), Direction()] for _ in range(count)] for _ in groups]
    unassigned = [[0] * count for _ in groups]
    gap_mask, edge_mask, order_mask, unknown_decode = (
        [False] * count,
        [False] * count,
        [False] * count,
        [0] * count,
    )
    external_edge_bins = set(getattr(args, "capture_edge_uncertain_bins", []))
    if any(index < 0 or index >= count for index in external_edge_bins):
        raise ValueError(
            "Capture-edge uncertainty index falls outside the feature grid"
        )
    counters = collections.Counter()
    member_reports, gap_examples = [], []
    reorder_examples = []
    last_timestamp = None
    with zipfile.ZipFile(args.archive) as archive:
        selected = select_members(archive, inventory, audit, start, end)
        plan["selected_members"] = [m["member"] for m in selected]
        budget.file("selected-members.json", plan["selected_members"])
        first_ns = ns_from_iso(selected[0]["minimum_timestamp_utc"])
        last_ns = ns_from_iso(selected[-1]["maximum_timestamp_utc"])
        for index in range(count):
            edge_mask[index] = (
                start + index * width < first_ns
                or start + (index + 1) * width > last_ns
                or index in external_edge_bins
            )
        for prior in selected:
            stats = {"member": prior["member"]}
            with archive.open(prior["member"]) as stream:
                for timestamp, captured, original, prefix, linktype in iter_records(
                    stream, stats
                ):
                    counters["scanned_records"] += 1
                    if last_timestamp is not None:
                        if timestamp < last_timestamp:
                            try:
                                is_tolerable_same_bin_reorder(
                                    last_timestamp,
                                    timestamp,
                                    start,
                                    end,
                                    width,
                                    reorder_tolerance_ns,
                                )
                            except ValueError:
                                counters["timestamp_reversals"] += 1
                                budget.file(
                                    "stream-failure.json",
                                    {
                                        "counters_partial": dict(counters),
                                        "member": prior["member"],
                                        "previous_ns": last_timestamp,
                                        "current_ns": timestamp,
                                    },
                                )
                                raise ValueError(
                                    "Timestamp reversal/cross-member overlap; export aborted"
                                ) from None
                            order_mask[bin_index(timestamp, start, end, width)] = True
                            counters["timestamp_reorders_tolerated"] += 1
                            if len(reorder_examples) < 32:
                                reorder_examples.append(
                                    {
                                        "previous_ns": last_timestamp,
                                        "current_ns": timestamp,
                                        "reversal_us": (last_timestamp - timestamp)
                                        / 1000,
                                        "bin_index": bin_index(
                                            timestamp, start, end, width
                                        ),
                                    }
                                )
                        elif timestamp - last_timestamp > gap_threshold:
                            lo, hi = max(start, last_timestamp + 1), min(end, timestamp)
                            if lo < hi:
                                counters["observed_global_gaps_over_threshold"] += 1
                                mark_gap(
                                    gap_mask,
                                    last_timestamp,
                                    timestamp,
                                    start,
                                    end,
                                    width,
                                )
                                if len(gap_examples) < 32:
                                    gap_examples.append([last_timestamp, timestamp])
                    last_timestamp = (
                        timestamp
                        if last_timestamp is None
                        else max(last_timestamp, timestamp)
                    )
                    index = bin_index(timestamp, start, end, width)
                    if index is None:
                        counters["outside_interval_records"] += 1
                        continue
                    counters["interval_records"] += 1
                    fields = decode_record(prefix, linktype)
                    if fields["status"] != "ip":
                        counters["excluded_unsupported_or_malformed_network"] += 1
                        counters["decode_" + fields["status"]] += 1
                        unknown_decode[index] += 1
                        continue
                    matched, uncertain = assign_groups(fields, groups)
                    for group_index in uncertain:
                        unassigned[group_index][index] += 1
                    if not matched:
                        counters[
                            "excluded_unresolved_group"
                            if uncertain
                            else "excluded_no_configured_group"
                        ] += 1
                        continue
                    group_index, direction = matched[0]
                    states[group_index][index][direction].add(
                        timestamp, captured, original, fields, args.oversize_bytes
                    )
                    counters["included_records"] += 1
                    counters[
                        f"included_{groups[group_index]['id']}_{'in' if direction == 0 else 'out'}"
                    ] += 1
            if (
                stats["sha256"] != prior["sha256"]
                or stats["records"] != prior["packet_count_complete"]
                or iso(stats["minimum_ns"]) != prior["minimum_timestamp_utc"]
                or iso(stats["maximum_ns"]) != prior["maximum_timestamp_utc"]
            ):
                raise ValueError(
                    "Scanned member differs from prior hash/count/timestamp audit"
                )
            member_reports.append(stats)
            print(f"Verified {prior['member']}: {stats['records']} records", flush=True)
    if (
        counters["scanned_records"]
        != counters["outside_interval_records"] + counters["interval_records"]
    ):
        raise ValueError("Record accounting mismatch")
    excluded = sum(
        counters[key]
        for key in (
            "excluded_no_configured_group",
            "excluded_unresolved_group",
            "excluded_unsupported_or_malformed_network",
        )
    )
    if counters["interval_records"] != counters["included_records"] + excluded:
        raise ValueError("Group accounting mismatch")
    sequence_counts = {}
    with (
        (args.output_dir / "bins.jsonl").open("xb") as bins_file,
        (args.output_dir / "sequences.jsonl").open("xb") as sequences_file,
    ):
        for group_index, group in enumerate(groups):
            for index, directions in enumerate(states[group_index]):
                values, masks = [], []
                for direction in directions:
                    v, m = direction.output(
                        group["protocol"], bool(unassigned[group_index][index])
                    )
                    values.extend(v)
                    masks.extend(m)
                budget.write(
                    bins_file,
                    {
                        "group_id": group["id"],
                        "bin_index": index,
                        "start_ns": start + index * width,
                        "end_ns_exclusive": start + (index + 1) * width,
                        "features": values,
                        "computable": masks,
                        "label": "UNKNOWN",
                        "label_valid": False,
                        "observation_coverage": "UNKNOWN",
                        "capture_edge_uncertain": edge_mask[index],
                        "observed_gap_uncertain": gap_mask[index],
                        "observed_order_uncertain": order_mask[index],
                        "unassigned_group_records": unassigned[group_index][index],
                        "unsupported_network_records_global": unknown_decode[index],
                        "included_truncated_records": sum(
                            d.truncated for d in directions
                        ),
                        "included_oversized_records": sum(
                            d.oversized for d in directions
                        ),
                        "included_fragmented_records": sum(
                            d.fragmented for d in directions
                        ),
                        "included_missing_transport_records": sum(
                            d.missing_transport for d in directions
                        ),
                    },
                )
            blocked = [
                gap_mask[i] or edge_mask[i] or order_mask[i] for i in range(count)
            ]
            n_sequences = 0
            for index in sequence_starts(blocked, args.sequence_bins):
                budget.write(
                    sequences_file,
                    {
                        "group_id": group["id"],
                        "start_bin": index,
                        "end_bin_exclusive": index + args.sequence_bins,
                        "row_start": group_index * count + index,
                        "row_count": args.sequence_bins,
                        "label": "UNKNOWN",
                        "label_valid": False,
                        "observation_coverage": "UNKNOWN",
                        "training_eligible": False,
                    },
                )
                n_sequences += 1
            sequence_counts[group["id"]] = n_sequences
    report = {
        "status": "COMPLETE feature-pipeline prototype; not a detector/evaluation",
        "counters": dict(counters),
        "members": member_reports,
        "cross_member_overlaps": [],
        "timestamp_reversals": counters["timestamp_reorders_tolerated"],
        "timestamp_reorders_tolerated": counters["timestamp_reorders_tolerated"],
        "malformed_pcap_records": 0,
        "selected_members_scanned_to_eof": True,
        "bin_rows": count * len(groups),
        "bins_per_group": count,
        "sequence_counts": sequence_counts,
        "maximum_sequences_per_group_without_gaps": max(
            0, count - args.sequence_bins + 1
        ),
        "gap_uncertain_bins_per_group": sum(gap_mask),
        "edge_uncertain_bins_per_group": sum(edge_mask),
        "order_uncertain_bins_per_group": sum(order_mask),
        "timestamp_reorder_examples": reorder_examples,
        "externally_marked_capture_edge_uncertain_bin_indices": sorted(
            external_edge_bins
        ),
        "gap_examples_ns": gap_examples,
        "included_truncated_records": sum(
            d.truncated for group in states for b in group for d in b
        ),
        "included_oversized_records": sum(
            d.oversized for group in states for b in group for d in b
        ),
        "included_missing_transport_records": sum(
            d.missing_transport for group in states for b in group for d in b
        ),
        "feature_order": FEATURES,
        "labels": "UNKNOWN",
        "splits": None,
        "fitted_preprocessing": None,
        "memory_before": memory_before,
        "memory_after": memory_snapshot(),
        "disk_after": shutil.disk_usage(args.archive.parent)._asdict(),
        "runtime_seconds_before_report": time.perf_counter() - begin,
        "files_before_report": [
            {"name": p.name, "bytes": p.stat().st_size, "sha256": sha256(p)}
            for p in sorted(args.output_dir.iterdir())
        ],
        "output_limit_bytes": args.max_output_bytes,
        "bytes_before_report": budget.used,
        "limitations": [
            "All labels/observation coverage unknown; no training or independent evaluation.",
            "Counts and lengths describe captured records, not verified wire traffic.",
            "Record-gap threshold is a conservative unknown-coverage heuristic, not a detected collection failure.",
            "Configured timestamp reversals are accepted only within one feature bin and the explicit tolerance; the affected bin is marked order-uncertain and excluded from histories. Per-direction reversals still fail.",
            "Source distribution, entropy, IP-length features and flow-response ratios deferred; no unbounded source/peer state.",
            "All duplicate-looking records and retransmissions retained; no deduplication.",
        ],
    }
    budget.file("report.json", report)
    print(
        json.dumps(
            {
                "counters": dict(counters),
                "bins": report["bin_rows"],
                "sequences": sequence_counts,
                "runtime_seconds": report["runtime_seconds_before_report"],
                "output_bytes": budget.used,
            },
            indent=2,
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--groups", type=Path, required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    parser.add_argument("--bin-ms", type=int, required=True)
    parser.add_argument("--sequence-bins", type=int, required=True)
    parser.add_argument("--gap-threshold-ms", type=int, required=True)
    parser.add_argument(
        "--same-bin-reorder-tolerance-us",
        type=int,
        default=0,
        help="Explicitly tolerate small cross-direction record reordering within one bin; affected histories are masked",
    )
    parser.add_argument("--max-groups", type=int, default=8)
    parser.add_argument("--oversize-bytes", type=int, default=1518)
    parser.add_argument(
        "--capture-edge-uncertain-bins",
        type=lambda value: [int(item) for item in value.split(",") if item],
        default=[],
        help="Comma-separated bin indices with capture-start/stop uncertainty",
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if not 65536 <= args.max_output_bytes <= 64 * 1024 * 1024:
        parser.error("Output limit must be 64 KiB..64 MiB")
    raw = Path(__file__).resolve().parents[2] / "data/raw"
    if args.output_dir.resolve().is_relative_to(raw):
        parser.error("Output must be outside data/raw")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    # Reserve 16 KiB for a small failure record; no write can exceed total cap.
    budget = Budget(args.output_dir, args.max_output_bytes - 16384)
    try:
        export(args, budget)
    except Exception as exc:
        budget.limit = args.max_output_bytes
        budget.file(
            "failure.json",
            {
                "status": "FAILED; outputs incomplete, not model-ready",
                "error_type": type(exc).__name__,
                "error": str(exc)[:2000],
                "bytes_before_failure": budget.used,
            },
        )
        raise


if __name__ == "__main__":
    main()
