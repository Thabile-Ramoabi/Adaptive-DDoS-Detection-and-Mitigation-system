"""Bounded flow/packet association pilot; source annotations are not bin labels."""

import argparse
import bisect
import collections
import csv
import decimal
import io
import itertools
import json
import time
import zipfile
from pathlib import Path

try:
    from data.build_lstm_bins import (
        Budget,
        decode_record,
        iter_records,
        memory_snapshot,
        ns_from_iso,
        sha256,
    )
except ModuleNotFoundError:
    from build_lstm_bins import (
        Budget,
        decode_record,
        iter_records,
        memory_snapshot,
        ns_from_iso,
        sha256,
    )


def canonical_tuple(source, source_port, destination, destination_port, protocol):
    return (*sorted(((source, source_port), (destination, destination_port))), protocol)


def raw_clock_ns(raw):
    # Numeric coordinate only: this does NOT establish the naive source's timezone.
    return ns_from_iso(raw.replace(" ", "T") + "Z")


def match_status(packet, flows, offset_seconds):
    timestamp = packet["timestamp_ns"]
    eligible = [
        f
        for f in flows
        if f["start_coordinate_ns"] + offset_seconds * 10**9
        <= timestamp
        <= f["start_coordinate_ns"]
        + offset_seconds * 10**9
        + f["duration_us_hypothesis"] * 1000
    ]
    if not eligible:
        return "UNMATCHED_BOUNDED_SEARCH", []
    if len({f["source_label"] for f in eligible}) > 1:
        return "CONFLICTING_SOURCE_LABELS", eligible
    if len(eligible) > 1:
        return "AMBIGUOUS_REPEATED_OR_OVERLAPPING_TUPLE", eligible
    start = eligible[0]["start_coordinate_ns"] + offset_seconds * 10**9
    return (
        "UNIQUE_EXACT_START" if timestamp == start else "UNIQUE_INTERVAL_CANDIDATE"
    ), eligible


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet-archive", type=Path, required=True)
    parser.add_argument("--flow-archive", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--flow-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--clock-offset-seconds", type=int, required=True)
    parser.add_argument("--max-flow-rows-per-member", type=int, default=1_250_000)
    args = parser.parse_args()
    if (
        not 1 <= args.max_flow_rows_per_member <= 1_250_000
        or args.clock_offset_seconds not in (0, 14400)
    ):
        parser.error("Pilot row/clock bounds exceeded")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    budget = Budget(args.output_dir, 8 * 1024 * 1024)
    begin, before = time.perf_counter(), memory_snapshot()
    inventory = json.loads((args.audit_dir / "inventory.json").read_text())
    flow_summary = json.loads(args.flow_summary.read_text())
    packet_sha, flow_sha = sha256(args.packet_archive), sha256(args.flow_archive)
    if (
        packet_sha != inventory["files"][0]["sha256"]
        or flow_sha != flow_summary["archive_sha256"]
    ):
        raise ValueError("Source archive hash mismatch")
    # Each prefix is contiguous, deterministic and capped; no complete audit repeated.
    specs = [
        (0, 10_000),
        (1, 2000),
        (187, 2000),
        (189, 2000),
        (191, 2000),
        (197, 2000),
        (249, 2000),
    ]
    budget.file(
        "pilot-plan.json",
        {
            "packet_archive_sha256": packet_sha,
            "flow_archive_sha256": flow_sha,
            "packet_prefixes": specs,
            "max_flow_rows_per_member": args.max_flow_rows_per_member,
            "clock_offsets_compared_seconds": [0, 14400],
            "selected_hypothesis_seconds": args.clock_offset_seconds,
            "source_clock_policy": "Explicit hypothesis for comparisons only; raw timestamps/dates unchanged.",
            "duration_policy": "CSV Flow Duration interpreted as microseconds as a tested subset hypothesis; bounds alone do not establish packet membership.",
            "output_cap_bytes": 8 * 1024 * 1024,
            "new_crc_audit": False,
        },
    )
    packets, previews = [], []
    with zipfile.ZipFile(args.packet_archive) as archive:
        members = inventory["files"][0]["members"]
        for index, maximum in specs:
            name, first, last = members[index]["name"], None, None
            n = 0
            with archive.open(name) as stream:
                for ordinal, record in enumerate(
                    itertools.islice(iter_records(stream, {}), maximum), 1
                ):
                    timestamp, captured, original, prefix, linktype = record
                    n += 1
                    first = timestamp if first is None else first
                    last = timestamp
                    fields = decode_record(prefix, linktype)
                    packet = {
                        "member": name,
                        "ordinal": ordinal,
                        "timestamp_ns": timestamp,
                        "captured_length": captured,
                        "original_length": original,
                        **fields,
                    }
                    if "source_port" in fields:
                        packet["tuple"] = canonical_tuple(
                            fields["source"],
                            fields["source_port"],
                            fields["destination"],
                            fields["destination_port"],
                            fields["protocol"],
                        )
                    packets.append(packet)
            previews.append(
                {
                    "member": name,
                    "records_previewed": n,
                    "start_ns": first,
                    "end_ns": last,
                    "integrity": "Prefix only; rely on prior complete CRC/member hashes, not a new CRC claim.",
                }
            )
    times = collections.defaultdict(list)
    for packet in packets:
        if "tuple" in packet:
            times[packet["tuple"]].append(packet["timestamp_ns"])
    for values in times.values():
        values.sort()
    candidates, scans = collections.defaultdict(list), []
    selected_flows = 0
    offsets = [0, 14400]
    flow_by_name = {m["member"]: m for m in flow_summary["members"]}
    with zipfile.ZipFile(args.flow_archive) as archive:
        for name in ("01-12/DrDoS_NTP.csv", "01-12/DrDoS_DNS.csv"):
            print(f"Scanning bounded flow candidates: {name}", flush=True)
            scanned = 0
            invalid = 0
            with archive.open(name) as stream:
                reader = csv.reader(
                    io.TextIOWrapper(stream, encoding="utf-8-sig", newline="")
                )
                header = [value.strip() for value in next(reader)]
                col = {
                    value: header.index(value)
                    for value in (
                        "Source IP",
                        "Source Port",
                        "Destination IP",
                        "Destination Port",
                        "Protocol",
                        "Timestamp",
                        "Flow Duration",
                        "Label",
                        "Total Fwd Packets",
                        "Total Backward Packets",
                    )
                }
                for row_number, row in enumerate(
                    itertools.islice(reader, args.max_flow_rows_per_member), 1
                ):
                    scanned += 1
                    key = canonical_tuple(
                        row[col["Source IP"]],
                        int(row[col["Source Port"]]),
                        row[col["Destination IP"]],
                        int(row[col["Destination Port"]]),
                        int(row[col["Protocol"]]),
                    )
                    if key not in times:
                        continue
                    start = raw_clock_ns(row[col["Timestamp"]])
                    duration = decimal.Decimal(row[col["Flow Duration"]])
                    if duration < 0 or duration != int(duration):
                        invalid += 1
                        continue
                    duration = int(duration)
                    plausible = False
                    for offset in offsets:
                        lo, hi = (
                            start + offset * 10**9,
                            start + offset * 10**9 + duration * 1000,
                        )
                        i = bisect.bisect_left(times[key], lo)
                        plausible |= i < len(times[key]) and times[key][i] <= hi
                    if not plausible:
                        continue
                    if len(candidates[key]) >= 128 or selected_flows >= 50_000:
                        raise ValueError(
                            "Bounded candidate capacity exceeded; no silent truncation"
                        )
                    flow = {
                        "member": name,
                        "row_1based": row_number,
                        "source_member_sha256": flow_by_name[name]["sha256"],
                        "source": row[col["Source IP"]],
                        "source_port": int(row[col["Source Port"]]),
                        "destination": row[col["Destination IP"]],
                        "destination_port": int(row[col["Destination Port"]]),
                        "protocol": int(row[col["Protocol"]]),
                        "raw_start": row[col["Timestamp"]],
                        "start_coordinate_ns": start,
                        "duration_us_hypothesis": duration,
                        "source_label": row[col["Label"]].strip(),
                        "forward_records": int(row[col["Total Fwd Packets"]]),
                        "backward_records": int(row[col["Total Backward Packets"]]),
                    }
                    candidates[key].append(flow)
                    selected_flows += 1
            scans.append(
                {
                    "member": name,
                    "rows_scanned": scanned,
                    "known_total_rows_from_prior_audit": flow_by_name[name]["rows"],
                    "complete_source_scan": scanned == flow_by_name[name]["rows"],
                    "invalid_duration_candidates": invalid,
                }
            )
    result_counts, by_preview, annotations = {}, {}, collections.Counter()
    evidence, clock_examples = [], []
    for offset in offsets:
        counts, grouped, examples_per_member = (
            collections.Counter(),
            collections.defaultdict(collections.Counter),
            collections.Counter(),
        )
        for packet in packets:
            if "tuple" not in packet:
                status, flows = "UNSUPPORTED_FRAGMENT_OR_MISSING_TRANSPORT", []
            else:
                status, flows = match_status(
                    packet, candidates.get(packet["tuple"], []), offset
                )
            counts[status] += 1
            grouped[packet["member"]][status] += 1
            if offset == args.clock_offset_seconds and len(flows) == 1:
                flow = flows[0]
                endpoint = (
                    "protected_50_1"
                    if "192.168.50.1"
                    in (packet.get("source"), packet.get("destination"))
                    else "other_endpoint"
                )
                annotations[
                    (packet.get("protocol"), endpoint, flow["source_label"], status)
                ] += 1
                if examples_per_member[packet["member"]] < 16:
                    evidence.append(
                        {
                            "packet": {k: v for k, v in packet.items() if k != "tuple"},
                            "status": status,
                            "flow": flow,
                            "transferred_bin_label": "UNKNOWN",
                        }
                    )
                    examples_per_member[packet["member"]] += 1
                if (
                    status == "UNIQUE_EXACT_START"
                    and sum(
                        example["packet_member"] == packet["member"]
                        and example["protocol"] == packet["protocol"]
                        for example in clock_examples
                    )
                    < 8
                ):
                    clock_examples.append(
                        {
                            "packet_member": packet["member"],
                            "packet_ordinal": packet["ordinal"],
                            "packet_timestamp_ns": packet["timestamp_ns"],
                            "raw_csv_start": flow["raw_start"],
                            "protocol": packet["protocol"],
                            "source": packet["source"],
                            "destination": packet["destination"],
                            "source_port": packet["source_port"],
                            "destination_port": packet["destination_port"],
                            "source_label": flow["source_label"],
                            "offset_seconds": offset,
                        }
                    )
        result_counts[str(offset)] = dict(counts)
        by_preview[str(offset)] = {name: dict(value) for name, value in grouped.items()}
    # Check complete observed tuple sets where an entire source flow window lies in a contiguous preview.
    set_checks = collections.Counter()
    set_examples = []
    by_key = collections.defaultdict(list)
    for packet in packets:
        if "tuple" in packet:
            by_key[packet["tuple"]].append(packet)
    for key, flows in candidates.items():
        for flow in flows:
            lo = flow["start_coordinate_ns"] + args.clock_offset_seconds * 10**9
            hi = lo + flow["duration_us_hypothesis"] * 1000
            if not any(p["start_ns"] <= lo and p["end_ns"] >= hi for p in previews):
                continue
            observed = [
                packet for packet in by_key[key] if lo <= packet["timestamp_ns"] <= hi
            ]
            forward = sum(
                (p["source"], p["source_port"], p["destination"], p["destination_port"])
                == (
                    flow["source"],
                    flow["source_port"],
                    flow["destination"],
                    flow["destination_port"],
                )
                for p in observed
            )
            exact = (
                bool(observed)
                and min(p["timestamp_ns"] for p in observed) == lo
                and max(p["timestamp_ns"] for p in observed) == hi
            )
            same_counts = (
                forward == flow["forward_records"]
                and len(observed) - forward == flow["backward_records"]
            )
            status = (
                "COUNTS_AND_ENDPOINT_TIMES_CONSISTENT"
                if exact and same_counts
                else "COUNTS_OR_ENDPOINT_TIMES_DISAGREE"
            )
            set_checks[status] += 1
            if len(set_examples) < 40:
                set_examples.append(
                    {
                        "status": status,
                        "flow": flow,
                        "observed_forward": forward,
                        "observed_reverse": len(observed) - forward,
                        "warning": "Tuple/time-compatible set only; overlaps/retransmissions and source-label validity still require review.",
                    }
                )
    report = {
        "packet_previews": previews,
        "packet_records_previewed": len(packets),
        "unique_tuples": len(times),
        "flow_scans": scans,
        "candidate_flows_retained": selected_flows,
        "clock_comparison": result_counts,
        "per_preview_clock_comparison": by_preview,
        "exact_start_clock_examples": clock_examples,
        "unique_candidate_source_annotations": [
            {
                "protocol": k[0],
                "endpoint_scope": k[1],
                "source_label": k[2],
                "match_status": k[3],
                "sampled_records": v,
            }
            for k, v in sorted(annotations.items())
        ],
        "flow_set_checks": dict(set_checks),
        "flow_set_examples": set_examples,
        "confirmed_bin_labels": {"ATTACK": 0, "BENIGN": 0},
        "decision": "No automatic current-bin label transfer approved. Source annotations/candidate windows are evidence, not packet maliciousness or exhaustive group-bin truth.",
        "limitations": [
            "Deterministic bounded prefixes, not prevalence estimates; DNS scan may be partial.",
            "Repeated tuples/overlaps/conflicts explicitly classified; unmatched records never BENIGN.",
            "Flow-duration microseconds are a checked subset hypothesis, not verified historical exporter configuration.",
            "Exact tuple/start matches support the local +4h correspondence, not a universal timezone/date repair.",
            "Some TCP/80 source flows are labelled DrDoS_NTP; family-level annotation cannot establish per-packet attack activity.",
            "Collection health is separate: UNKNOWN health alone does not veto a well-evidenced label.",
        ],
        "runtime_seconds": time.perf_counter() - begin,
        "memory_before": before,
        "memory_after": memory_snapshot(),
    }
    budget.file("packet-flow-evidence.json", evidence)
    budget.file("report.json", report)
    print(
        json.dumps(
            {
                "packets": len(packets),
                "flow_scans": scans,
                "clock": result_counts,
                "flow_set_checks": dict(set_checks),
                "runtime_seconds": report["runtime_seconds"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
