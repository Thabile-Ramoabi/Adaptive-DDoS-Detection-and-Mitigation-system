"""Bounded, reference-derived current-bin labels for selected CIC PCAP windows.

This creates a labelled development pilot, not independent ground truth.
"""

import argparse
import bisect
import collections
import csv
import decimal
import hashlib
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
    from data.reconcile_lstm_labels import canonical_tuple, raw_clock_ns
except ModuleNotFoundError:
    from build_lstm_bins import (
        Budget,
        decode_record,
        iter_records,
        memory_snapshot,
        ns_from_iso,
        sha256,
    )
    from reconcile_lstm_labels import canonical_tuple, raw_clock_ns

TARGET_IP = "192.168.50.1"
OFFSET_SECONDS = 14_400
SEQUENCE_BINS = 40
BIN_NS = 50_000_000
NTP_MEMBER = "01-12/DrDoS_NTP.csv"
INTERVALS = {
    "early-source-benign-candidate": (
        "2018-12-01T13:17:11Z",
        "2018-12-01T13:18:41Z",
    ),
    "inspected-prototype-minute": (
        "2018-12-01T14:35:30Z",
        "2018-12-01T14:36:30Z",
    ),
}
MAX_SCANNED_RECORDS = 10_000_000
MAX_CANDIDATE_FLOWS = 100_000
MAX_FLOWS_PER_TUPLE = 128
PRESERVED_ARTIFACTS = (
    Path("artifacts/models/cic-ddos-binary/random-forest-all.joblib"),
    Path("artifacts/models/xgboost-comparison-replay-2026-10-09/xgboost-all.joblib"),
)


def packet_detail(prefix, linktype, fields):
    """Decode bounded IPv4 identifiers, TCP behavior and NTP header evidence."""
    result = {
        "fragmented": bool(fields.get("fragmented")),
        "noninitial_fragment": False,
        "ipv4_id": None,
        "tcp_sequence": None,
        "tcp_acknowledgment": None,
        "tcp_flags": fields.get("tcp_flags"),
        "payload_kind": "UNAVAILABLE",
        "ntp_header_plausible": False,
        "ntp_version": None,
        "ntp_mode": None,
    }
    if linktype != 1 or fields.get("status") != "ip" or len(prefix) < 34:
        return result
    offset = 14
    ethertype = int.from_bytes(prefix[12:14], "big")
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8) or len(prefix) < offset + 4:
            break
        ethertype = int.from_bytes(prefix[offset + 2 : offset + 4], "big")
        offset += 4
    if ethertype != 0x0800 or len(prefix) < offset + 20:
        return result
    ihl = (prefix[offset] & 15) * 4
    if ihl < 20 or len(prefix) < offset + ihl:
        return result
    fragment_word = int.from_bytes(prefix[offset + 6 : offset + 8], "big")
    result["ipv4_id"] = int.from_bytes(prefix[offset + 4 : offset + 6], "big")
    result["noninitial_fragment"] = bool(fragment_word & 0x1FFF)
    if result["noninitial_fragment"]:
        return result
    transport = offset + ihl
    if fields.get("protocol") == 6 and len(prefix) >= transport + 20:
        result["tcp_sequence"] = int.from_bytes(
            prefix[transport + 4 : transport + 8], "big"
        )
        result["tcp_acknowledgment"] = int.from_bytes(
            prefix[transport + 8 : transport + 12], "big"
        )
        tcp_header = ((prefix[transport + 12] >> 4) & 15) * 4
        payload = prefix[transport + tcp_header :]
        upper = payload[:32].upper()
        result["payload_kind"] = next(
            (
                kind
                for token, kind in (
                    (b"GET ", "HTTP_GET"),
                    (b"POST ", "HTTP_POST"),
                    (b"HEAD ", "HTTP_HEAD"),
                    (b"PUT ", "HTTP_PUT"),
                    (b"HTTP/1.", "HTTP_RESPONSE"),
                )
                if upper.startswith(token)
            ),
            "TLS_RECORD"
            if payload[:1] == b"\x16"
            else ("TCP_PAYLOAD" if payload else "NO_TCP_PAYLOAD"),
        )
    elif fields.get("protocol") == 17 and len(prefix) >= transport + 9:
        udp_length = int.from_bytes(prefix[transport + 4 : transport + 6], "big")
        payload_start = transport + 8
        payload = prefix[payload_start : payload_start + 48]
        if payload:
            first = payload[0]
            version, mode = (first >> 3) & 7, first & 7
            result["ntp_version"], result["ntp_mode"] = version, mode
            ip_length = int.from_bytes(prefix[offset + 2 : offset + 4], "big")
            ip_payload_length = max(0, ip_length - ihl)
            result["ntp_header_plausible"] = (
                udp_length >= 56
                and ip_payload_length >= 56
                and len(payload) >= 48
                and 1 <= version <= 4
                and 1 <= mode <= 7
            )
            result["payload_kind"] = (
                f"NTP_V{version}_MODE_{mode}"
                if result["ntp_header_plausible"]
                else "UDP_PAYLOAD"
            )
    return result


def compatible_attack(flow, packet):
    """Only accept family annotation when observed protocol/behavior supports it."""
    if flow["source_label"] != "DrDoS_NTP":
        return False, "UNSUPPORTED_ATTACK_FAMILY_ANNOTATION"
    if packet["protocol"] != 17 or flow["protocol"] != 17:
        return False, "NTP_ANNOTATION_ON_NON_UDP_FLOW"
    if packet["direction"] != "in":
        return False, "ATTACK_ANNOTATION_NOT_DIRECTED_AT_PROTECTED_DESTINATION"
    if not packet["detail"]["ntp_header_plausible"]:
        return False, "NTP_HEADER_NOT_PLAUSIBLE"
    if packet["detail"]["ntp_mode"] != 4:
        return False, "NTP_SERVER_MODE_NOT_VERIFIED"
    if packet["source_port"] != 123 and packet["destination_port"] != 123:
        return True, "NTP_SERVER_MODE_PACKET_WITH_NONSTANDARD_PORT"
    return True, "UDP_NTP_SERVER_MODE_PACKET_AND_PORT_MATCH"


def evaluate_record(candidates, packet, flow_quality):
    """Return class support and a local reason for one captured record."""
    if not candidates:
        return "UNKNOWN", "UNMATCHED_RECORD", False
    binary = {
        "BENIGN" if f["source_label"] == "BENIGN" else "ATTACK" for f in candidates
    }
    if len(binary) > 1:
        return "UNKNOWN", "CONFLICTING_BINARY_SOURCE_ANNOTATIONS", True
    labels = {f["source_label"] for f in candidates}
    if labels == {"BENIGN"}:
        if all(flow_quality.get(f["flow_id"]) == "CONCORDANT" for f in candidates):
            reason = "BENIGN_FLOW_SET_CONCORDANT"
            if len(candidates) > 1:
                reason += "_MEMBERSHIP_AMBIGUOUS_SAME_ANNOTATION"
            return "BENIGN", reason, True
        return "UNKNOWN", "BENIGN_FLOW_SET_NOT_FULLY_CONCORDANT", True

    compatible = [compatible_attack(f, packet) for f in candidates]
    if any(not ok for ok, _ in compatible):
        reasons = sorted({why for ok, why in compatible if not ok})
    else:
        reasons = []
    supported = [
        f for f in candidates if flow_quality.get(f["flow_id"]) == "CONCORDANT"
    ]
    if supported and all(ok for ok, _ in compatible):
        reason = "REFERENCE_ATTACK_FLOWSET_AND_PACKET_BEHAVIOR_SUPPORTED"
        if any(
            why == "NTP_SERVER_MODE_PACKET_WITH_NONSTANDARD_PORT"
            for _, why in compatible
        ):
            reason += "_NONSTANDARD_PORT_PAYLOAD_SUPPORTED"
        if len(candidates) > 1:
            reason += "_MEMBERSHIP_AMBIGUOUS_SAME_ANNOTATION"
        return "ATTACK", reason, True
    if reasons:
        return "UNKNOWN", ";".join(reasons), False
    return "UNKNOWN", "ATTACK_FLOWSET_NOT_FULLY_CONCORDANT", True


def classify_bin(events, flow_quality):
    """Apply current-bin positive/strict-negative rules; empty stays UNKNOWN."""
    total = sum(event["count"] for event in events)
    supported_attack = 0
    supported_benign = 0
    unresolved = collections.Counter()
    reasons = collections.Counter()
    for event in events:
        label, reason, associated = evaluate_record(
            event["candidates"], event["packet"], flow_quality
        )
        event["derived_record_label"] = label
        event["derived_record_reason"] = reason
        if label == "ATTACK":
            supported_attack += event["count"]
        elif label == "BENIGN":
            supported_benign += event["count"]
        else:
            unresolved[reason] += event["count"]
        if associated and len(event["candidates"]) > 1:
            reasons["same_annotation_membership_ambiguity"] += event["count"]
        reasons[reason] += event["count"]
    if supported_attack:
        return {
            "label": "ATTACK",
            "evidence_level": "REFERENCE_ATTACK_ASSOCIATION_SUPPORTED",
            "reason": "At least one inbound, protocol/content-compatible DrDoS_NTP association has concordant complete-flow packet counts/times; unrelated unresolved records remain reported.",
            "observed_group_records": total,
            "attack_supported_records": supported_attack,
            "benign_supported_records": supported_benign,
            "unresolved_records": dict(unresolved),
            "record_evidence_counts": dict(reasons),
        }
    if total and supported_benign == total:
        return {
            "label": "BENIGN",
            "evidence_level": "REFERENCE_BENIGN_GROUP_ACCOUNTED",
            "reason": "Every observed configured-group record is accounted by flow-set-concordant BENIGN annotations; no attack, conflict or relevant unresolved record remains.",
            "observed_group_records": total,
            "attack_supported_records": 0,
            "benign_supported_records": supported_benign,
            "unresolved_records": {},
            "record_evidence_counts": dict(reasons),
        }
    return {
        "label": "UNKNOWN",
        "evidence_level": "INSUFFICIENT_OR_CONFLICTING_REFERENCE_EVIDENCE",
        "reason": "Empty bins cannot establish BENIGN; otherwise at least one relevant record is unmatched, incompatible, conflicting or not flow-set-concordant.",
        "observed_group_records": total,
        "attack_supported_records": supported_attack,
        "benign_supported_records": supported_benign,
        "unresolved_records": dict(unresolved),
        "record_evidence_counts": dict(reasons),
    }


def sequence_windows(rows, length):
    """Generate same-group, same-interval windows with the last bin as target."""
    if length < 1:
        raise ValueError("Sequence length must be positive")
    for start in range(max(0, len(rows) - length + 1)):
        window = rows[start : start + length]
        first = window[0]
        width = first["end_ns_exclusive"] - first["start_ns"]
        if width <= 0 or any(
            row.get("interval_id") != first.get("interval_id")
            or row.get("group_id") != first.get("group_id")
            or row["end_ns_exclusive"] - row["start_ns"] != width
            for row in window
        ):
            continue
        if any(
            left["end_ns_exclusive"] != right["start_ns"]
            for left, right in itertools.pairwise(window)
        ):
            continue
        if any(row.get("capture_edge_uncertain", False) for row in window):
            continue
        yield start, window[-1]


def flow_set_quality(flow, observed, covered_start, covered_end):
    if flow["start_ns"] < covered_start or flow["end_ns"] > covered_end:
        return "NOT_FULLY_CAPTURED_IN_SCANNED_MEMBERS"
    if observed["count"] == 0:
        return "NO_OBSERVED_PACKETS"
    endpoints_match = (
        observed["minimum_ns"] == flow["start_ns"]
        and observed["maximum_ns"] == flow["end_ns"]
    )
    counts_match = (
        observed["forward"] == flow["forward_records"]
        and observed["reverse"] == flow["backward_records"]
    )
    return "CONCORDANT" if endpoints_match and counts_match else "DISAGREE"


def eligible_candidates(index, tuple_key, timestamp):
    candidates = index.get(tuple_key, [])
    starts = index.get(("starts", tuple_key), [])
    stop = bisect.bisect_right(starts, timestamp)
    return [flow for flow in candidates[:stop] if flow["end_ns"] >= timestamp]


def load_flows(flow_archive, flow_summary, interval_bounds, offset_seconds):
    target_member = next(
        (m for m in flow_summary["members"] if m["member"] == NTP_MEMBER), None
    )
    if target_member is None:
        raise ValueError(
            "Verified NTP source member is missing from prior flow inventory"
        )
    max_rows = target_member["rows"]
    if max_rows > 1_250_000:
        raise ValueError("Full NTP source member exceeds the pilot row bound")
    index = collections.defaultdict(list)
    stats = collections.Counter()
    windows = list(interval_bounds)
    archive = zipfile.ZipFile(flow_archive)
    info = archive.getinfo(NTP_MEMBER)
    digest = hashlib.sha256()
    with archive.open(info) as raw:

        class DigestReader(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, buffer):
                data = raw.read(len(buffer))
                if data:
                    digest.update(data)
                    buffer[: len(data)] = data
                return len(data)

        text = io.TextIOWrapper(
            io.BufferedReader(DigestReader()), encoding="utf-8-sig", newline=""
        )
        reader = csv.reader(text)
        header = [value.strip() for value in next(reader)]
        required = (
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
        if any(column not in header for column in required):
            raise ValueError("NTP flow source schema mismatch")
        col = {column: header.index(column) for column in required}
        for row_number, row in enumerate(reader, 1):
            stats["rows_scanned"] += 1
            try:
                source, destination = row[col["Source IP"]], row[col["Destination IP"]]
                source_port, destination_port = (
                    int(row[col["Source Port"]]),
                    int(row[col["Destination Port"]]),
                )
                protocol = int(row[col["Protocol"]])
                label = row[col["Label"]].strip()
                start = (
                    raw_clock_ns(row[col["Timestamp"]]) + offset_seconds * 1_000_000_000
                )
                duration_raw = decimal.Decimal(row[col["Flow Duration"]])
                if duration_raw < 0 or duration_raw != int(duration_raw):
                    stats["invalid_duration_rows"] += 1
                    continue
                duration = int(duration_raw)
                finish = start + duration * 1000
                if source != TARGET_IP and destination != TARGET_IP:
                    continue
                if protocol not in (6, 17) or not any(
                    finish >= begin and start < end for begin, end in windows
                ):
                    continue
                flow = {
                    "flow_id": row_number,
                    "member": NTP_MEMBER,
                    "row_1based": row_number,
                    "source": source,
                    "source_port": source_port,
                    "destination": destination,
                    "destination_port": destination_port,
                    "protocol": protocol,
                    "start_ns": start,
                    "end_ns": finish,
                    "raw_timestamp": row[col["Timestamp"]],
                    "duration_us_hypothesis": duration,
                    "source_label": label,
                    "forward_records": int(row[col["Total Fwd Packets"]]),
                    "backward_records": int(row[col["Total Backward Packets"]]),
                }
            except (IndexError, ValueError, decimal.InvalidOperation):
                stats["invalid_candidate_rows"] += 1
                continue
            key = canonical_tuple(
                source, source_port, destination, destination_port, protocol
            )
            if len(index[key]) >= MAX_FLOWS_PER_TUPLE:
                raise ValueError("Per-tuple source-flow capacity exceeded")
            index[key].append(flow)
            stats["candidate_rows"] += 1
            stats[
                "candidate_" + ("BENIGN" if label == "BENIGN" else "ATTACK") + "_rows"
            ] += 1
            stats[f"candidate_protocol_{protocol}_{label}_rows"] += 1
            if (
                label == "DrDoS_NTP"
                and protocol == 6
                and 80
                in (
                    source_port,
                    destination_port,
                )
            ):
                stats["candidate_DrDoS_NTP_TCP_80_rows"] += 1
            if stats["candidate_rows"] > MAX_CANDIDATE_FLOWS:
                raise ValueError("Source-flow candidate capacity exceeded")
    archive.close()
    if stats["rows_scanned"] != max_rows:
        raise ValueError(
            "Source flow member was not scanned to its prior audited row count"
        )
    if digest.hexdigest() != target_member["sha256"]:
        raise ValueError("NTP source member SHA differs from prior audit")
    tuple_keys = [
        key for key, values in index.items() if values and isinstance(values[0], dict)
    ]
    for key in tuple_keys:
        flows = index[key]
        flows.sort(key=lambda flow: (flow["start_ns"], flow["end_ns"], flow["flow_id"]))
        index[("starts", key)] = [flow["start_ns"] for flow in flows]
    stats["complete_source_member_scan"] = True
    return index, stats


def read_feature_directory(directory, expected_rows, expected_groups):
    path = Path(directory)
    bins = [json.loads(line) for line in (path / "bins.jsonl").read_text().splitlines()]
    if len(bins) != expected_rows:
        raise ValueError(f"Feature row count mismatch in {path}")
    groups = {row["group_id"] for row in bins}
    if groups != set(expected_groups):
        raise ValueError(f"Feature group mismatch in {path}")
    for group in expected_groups:
        selected = sorted(
            (r for r in bins if r["group_id"] == group), key=lambda r: r["bin_index"]
        )
        if any(r["end_ns_exclusive"] - r["start_ns"] != BIN_NS for r in selected):
            raise ValueError(f"Feature width mismatch in {path}")
        if any(
            right["bin_index"] != left["bin_index"] + 1
            for left, right in itertools.pairwise(selected)
        ):
            raise ValueError(f"Feature grid gap in {path}")
    return bins


def make_packet_event(packet, candidates, count=1):
    return {
        "count": count,
        "candidates": candidates,
        "packet": packet,
        "derived_record_label": None,
        "derived_record_reason": None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet-archive", type=Path, required=True)
    parser.add_argument("--flow-archive", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--flow-summary", type=Path, required=True)
    parser.add_argument("--group-config", type=Path, required=True)
    parser.add_argument("--minute-features", type=Path, required=True)
    parser.add_argument("--early-features", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    parser.add_argument("--max-records", type=int, default=MAX_SCANNED_RECORDS)
    args = parser.parse_args()
    raw_dir = Path(__file__).resolve().parents[2] / "data" / "raw"
    if args.output_dir.resolve().is_relative_to(raw_dir):
        parser.error("Output must be outside data/raw")
    if (
        not 1 <= args.max_records <= MAX_SCANNED_RECORDS
        or not 1_048_576 <= args.max_output_bytes <= 32 * 1024 * 1024
    ):
        parser.error("Record/output capacity exceeded")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    budget = Budget(args.output_dir, args.max_output_bytes - 16384)
    started, memory_before = time.perf_counter(), memory_snapshot()
    inventory = json.loads((args.audit_dir / "inventory.json").read_text())
    capture_summary = json.loads((args.audit_dir / "capture-summary.json").read_text())
    flow_summary = json.loads(args.flow_summary.read_text())
    archive_prior = inventory["files"][0]
    if args.packet_archive.stat().st_size != archive_prior["bytes"]:
        raise ValueError("Packet archive size differs from verified prior inventory")
    if args.flow_archive.stat().st_size != flow_summary["archive_bytes"]:
        raise ValueError("Flow archive size differs from verified prior inventory")
    groups = json.loads(args.group_config.read_text(encoding="utf-8-sig"))["groups"]
    group_by_id = {group["id"]: group for group in groups}
    if len(groups) != 2 or any(
        group["protected_ip"] != TARGET_IP or group["protocol"] not in (6, 17)
        for group in groups
    ):
        raise ValueError(
            "Pilot requires the two previously configured .1 TCP/UDP groups"
        )
    bounds = {
        interval_id: (ns_from_iso(start), ns_from_iso(end))
        for interval_id, (start, end) in INTERVALS.items()
    }
    if any((end - start) % BIN_NS for start, end in bounds.values()):
        raise ValueError("Interval must align to the 50ms bin grid")

    expected_prototype = Path("artifacts/metrics/lstm-recorded-trace-v2-2026-10-27")
    original_prototype = Path("artifacts/metrics/lstm-window-prototype-2026-10-27")
    prior_boundary_evidence = Path(
        "artifacts/metrics/lstm-label-pilot-v2-2026-10-27/early-case-details.json"
    )
    expected_preserved = (
        [
            expected_prototype / name
            for name in (
                "bins.jsonl",
                "sequences.jsonl",
                "provenance.json",
                "labels-manifest.json",
                "capture-breaks.json",
                "report.json",
            )
        ]
        + [
            original_prototype / name
            for name in (
                "bins.jsonl",
                "sequences.jsonl",
                "export-plan.json",
                "selected-members.json",
                "report.json",
            )
        ]
        + list(PRESERVED_ARTIFACTS)
    )
    if any(not path.is_file() for path in expected_preserved):
        raise FileNotFoundError("A required prior prototype/model artifact is missing")
    preservation_paths = [
        *[
            expected_prototype / name
            for name in (
                "bins.jsonl",
                "sequences.jsonl",
                "provenance.json",
                "labels-manifest.json",
                "capture-breaks.json",
                "report.json",
            )
            if (expected_prototype / name).is_file()
        ],
        *[
            original_prototype / name
            for name in (
                "bins.jsonl",
                "sequences.jsonl",
                "export-plan.json",
                "selected-members.json",
                "report.json",
            )
            if (original_prototype / name).is_file()
        ],
        *[path for path in PRESERVED_ARTIFACTS if path.is_file()],
    ]
    preservation_before = {str(path): sha256(path) for path in preservation_paths}
    before_prototype_hash = sha256(expected_prototype / "bins.jsonl")
    minute_rows = read_feature_directory(args.minute_features, 2400, group_by_id)
    early_rows = read_feature_directory(args.early_features, 3600, group_by_id)
    minute_provenance = json.loads(
        (args.minute_features / "provenance.json").read_text()
    )
    early_plan = json.loads((args.early_features / "export-plan.json").read_text())
    feature_order = minute_provenance["feature_order"]
    if early_plan["feature_order"] != feature_order:
        raise ValueError("Early/prototype feature contracts differ")
    feature_sources = {
        "minute_v2_bins_sha256": sha256(args.minute_features / "bins.jsonl"),
        "minute_v2_prototype_bins_sha256": before_prototype_hash,
        "early_export_bins_sha256": sha256(args.early_features / "bins.jsonl"),
    }
    features_by_interval = {
        "inspected-prototype-minute": minute_rows,
        "early-source-benign-candidate": early_rows,
    }
    expected_counts = {
        interval_id: (end - start) // BIN_NS
        for interval_id, (start, end) in bounds.items()
    }
    for interval_id, rows in features_by_interval.items():
        expected = expected_counts[interval_id] * len(groups)
        if len(rows) != expected:
            raise ValueError(f"Feature bins do not match {interval_id}")
        for row in rows:
            if not (
                bounds[interval_id][0]
                <= row["start_ns"]
                < row["end_ns_exclusive"]
                <= bounds[interval_id][1]
            ):
                raise ValueError("Feature timestamp outside configured label interval")

    flow_index, flow_scan = load_flows(
        args.flow_archive, flow_summary, list(bounds.values()), OFFSET_SECONDS
    )
    flow_objects = {
        flow["flow_id"]: flow
        for values in flow_index.values()
        if isinstance(values, list) and values and isinstance(values[0], dict)
        for flow in values
    }
    flow_observed = {
        flow_id: {
            "count": 0,
            "forward": 0,
            "reverse": 0,
            "minimum_ns": None,
            "maximum_ns": None,
        }
        for flow_id in flow_objects
    }
    bin_events = collections.defaultdict(dict)
    bin_records = collections.Counter()
    interval_counters = {interval_id: collections.Counter() for interval_id in bounds}
    association_quality = collections.Counter()
    flow_boundaries = []
    boundary_flow_ids = {30, 153, 309, 310, 311, 312}
    boundary_packet_samples = collections.defaultdict(list)
    scanned_members = []
    all_prior = {item["member"]: item for item in capture_summary["members"]}
    ordered = sorted(
        all_prior.values(), key=lambda item: ns_from_iso(item["minimum_timestamp_utc"])
    )
    for left, right in itertools.pairwise(ordered):
        if ns_from_iso(right["minimum_timestamp_utc"]) < ns_from_iso(
            left["maximum_timestamp_utc"]
        ):
            raise ValueError("Prior capture inventory has an unresolved member overlap")
    target_start = min(start for start, _ in bounds.values())
    target_end = max(end for _, end in bounds.values())
    hit_indices = [
        i
        for i, item in enumerate(ordered)
        if ns_from_iso(item["minimum_timestamp_utc"]) < target_end
        and ns_from_iso(item["maximum_timestamp_utc"]) >= target_start
    ]
    if not hit_indices:
        raise ValueError("No audited PCAP member overlaps selected intervals")
    # Include one whole neighboring member after each edge so flows that finish just
    # outside the label window and exact cross-member boundaries are observable.
    first_index, last_index = hit_indices[0], min(len(ordered) - 1, hit_indices[-1] + 1)
    selected = ordered[first_index : last_index + 1]
    covered_start = ns_from_iso(selected[0]["minimum_timestamp_utc"])
    covered_end = ns_from_iso(selected[-1]["maximum_timestamp_utc"])
    previous_timestamp = None
    record_ordinal_by_member = collections.Counter()
    selected_record_total = sum(item["packet_count_complete"] for item in selected)
    if selected_record_total > args.max_records:
        raise ValueError("Selected-member record budget exceeded")
    with zipfile.ZipFile(args.packet_archive) as archive:
        for prior in selected:
            stats = {"member": prior["member"]}
            boundary = {
                "member": prior["member"],
                "records_in_target_intervals": 0,
                "previous_member_last_ns": previous_timestamp,
                "first_timestamp_ns": None,
            }
            with archive.open(prior["member"]) as stream:
                for timestamp, captured, original, prefix, linktype in iter_records(
                    stream, stats
                ):
                    record_ordinal_by_member[prior["member"]] += 1
                    if boundary["first_timestamp_ns"] is None:
                        boundary["first_timestamp_ns"] = timestamp
                    if (
                        previous_timestamp is not None
                        and timestamp < previous_timestamp
                    ):
                        raise ValueError(
                            "Timestamp reversal across selected complete members"
                        )
                    previous_timestamp = timestamp
                    interval_id = next(
                        (
                            name
                            for name, (start, end) in bounds.items()
                            if start <= timestamp < end
                        ),
                        None,
                    )
                    fields = decode_record(prefix, linktype)
                    if interval_id is not None:
                        interval_counters[interval_id]["pcap_records_total"] += 1
                        boundary["records_in_target_intervals"] += 1
                    if fields.get("status") != "ip":
                        if interval_id is not None:
                            interval_counters[interval_id][
                                "unsupported_or_malformed_network_records"
                            ] += 1
                        continue
                    proto = fields.get("protocol")
                    if proto not in (6, 17) or TARGET_IP not in (
                        fields.get("source"),
                        fields.get("destination"),
                    ):
                        if interval_id is not None:
                            interval_counters[interval_id][
                                "other_observed_records"
                            ] += 1
                        continue
                    group = next((g for g in groups if g["protocol"] == proto), None)
                    if group is None:
                        continue
                    direction = "in" if fields["destination"] == TARGET_IP else "out"
                    detail = packet_detail(prefix, linktype, fields)
                    packet = {
                        "timestamp_ns": timestamp,
                        "protocol": proto,
                        "direction": direction,
                        "source": fields["source"],
                        "destination": fields["destination"],
                        "source_port": fields.get("source_port"),
                        "destination_port": fields.get("destination_port"),
                        "detail": detail,
                        "captured_length": captured,
                        "original_length": original,
                        "member": prior["member"],
                        "ordinal": record_ordinal_by_member[prior["member"]],
                    }
                    tuple_key = None
                    if "source_port" in fields and "destination_port" in fields:
                        tuple_key = canonical_tuple(
                            fields["source"],
                            fields["source_port"],
                            fields["destination"],
                            fields["destination_port"],
                            proto,
                        )
                    candidates = (
                        eligible_candidates(flow_index, tuple_key, timestamp)
                        if tuple_key
                        else []
                    )
                    for flow in candidates:
                        observed = flow_observed[flow["flow_id"]]
                        observed["count"] += 1
                        forward = (
                            fields["source"],
                            fields.get("source_port"),
                            fields["destination"],
                            fields.get("destination_port"),
                        ) == (
                            flow["source"],
                            flow["source_port"],
                            flow["destination"],
                            flow["destination_port"],
                        )
                        observed["forward" if forward else "reverse"] += 1
                        observed["minimum_ns"] = (
                            timestamp
                            if observed["minimum_ns"] is None
                            else min(observed["minimum_ns"], timestamp)
                        )
                        observed["maximum_ns"] = (
                            timestamp
                            if observed["maximum_ns"] is None
                            else max(observed["maximum_ns"], timestamp)
                        )
                        if (
                            flow["row_1based"] in boundary_flow_ids
                            and len(boundary_packet_samples[flow["row_1based"]]) < 32
                        ):
                            boundary_packet_samples[flow["row_1based"]].append(
                                {
                                    "timestamp_ns": timestamp,
                                    "member": prior["member"],
                                    "ordinal": record_ordinal_by_member[
                                        prior["member"]
                                    ],
                                    "protocol": proto,
                                    "source": fields["source"],
                                    "source_port": fields.get("source_port"),
                                    "destination": fields["destination"],
                                    "destination_port": fields.get("destination_port"),
                                    "tcp_sequence": detail["tcp_sequence"],
                                    "tcp_acknowledgment": detail["tcp_acknowledgment"],
                                    "tcp_flags": detail["tcp_flags"],
                                    "payload_kind": detail["payload_kind"],
                                }
                            )
                    if interval_id is None:
                        continue
                    interval_counters[interval_id][
                        f"group_{group['id']}_{direction}_records"
                    ] += 1
                    bin_index = (timestamp - bounds[interval_id][0]) // BIN_NS
                    key = (interval_id, group["id"], bin_index)
                    bin_records[key] += 1
                    if tuple_key is None:
                        fragment_status = (
                            "NONINITIAL_IPV4_FRAGMENT"
                            if detail["noninitial_fragment"]
                            else "NO_TRANSPORT_TUPLE"
                        )
                        association_quality[
                            (interval_id, group["id"], direction, fragment_status)
                        ] += 1
                        if detail["noninitial_fragment"]:
                            interval_counters[interval_id][
                                "noninitial_ipv4_fragment_group_records"
                            ] += 1
                        signature = (fragment_status, direction, ())
                    else:
                        labelset = tuple(
                            sorted({flow["source_label"] for flow in candidates})
                        )
                        status = (
                            "UNMATCHED"
                            if not candidates
                            else (
                                "CONFLICTING_LABELS"
                                if len(
                                    {
                                        "BENIGN" if x == "BENIGN" else "ATTACK"
                                        for x in labelset
                                    }
                                )
                                > 1
                                else (
                                    "EXACT_START"
                                    if any(
                                        timestamp == f["start_ns"] for f in candidates
                                    )
                                    else (
                                        "SAME_LABEL_AMBIGUOUS"
                                        if len(candidates) > 1
                                        else "UNIQUE_INTERVAL"
                                    )
                                )
                            )
                        )
                        association_quality[
                            (interval_id, group["id"], direction, status)
                        ] += 1
                        signature = (
                            status,
                            direction,
                            tuple(flow["flow_id"] for flow in candidates),
                        )
                    event_map = bin_events[key]
                    if signature not in event_map:
                        event_map[signature] = make_packet_event(packet, candidates)
                    else:
                        event_map[signature]["count"] += 1
                    if candidates and any(
                        flow["source_label"] == "DrDoS_NTP"
                        and flow["protocol"] == 6
                        and 80 in (flow["source_port"], flow["destination_port"])
                        for flow in candidates
                    ):
                        counters = interval_counters[interval_id]
                        counters["DrDoS_NTP_TCP_80_packet_records"] += 1
                        counters["DrDoS_NTP_TCP_80_direction_" + direction] += 1
                        if detail["tcp_flags"] is not None:
                            for flag_name, flag_bit in (
                                ("syn", 2),
                                ("ack", 16),
                                ("fin", 1),
                                ("rst", 4),
                            ):
                                if detail["tcp_flags"] & flag_bit:
                                    counters["DrDoS_NTP_TCP_80_flag_" + flag_name] += 1
                        counters[
                            "DrDoS_NTP_TCP_80_payload_" + detail["payload_kind"]
                        ] += 1
                        if counters["DrDoS_NTP_TCP_80_samples"] < 8:
                            counters["DrDoS_NTP_TCP_80_samples"] += 1
                            counters.setdefault(
                                "DrDoS_NTP_TCP_80_packet_examples", []
                            ).append(packet)
            if (
                stats["sha256"] != prior["sha256"]
                or stats["records"] != prior["packet_count_complete"]
                or stats["minimum_ns"] is None
                or stats["maximum_ns"] is None
                or ns_from_iso(prior["minimum_timestamp_utc"]) != stats["minimum_ns"]
                or ns_from_iso(prior["maximum_timestamp_utc"]) != stats["maximum_ns"]
            ):
                raise ValueError(
                    "Complete selected member differs from prior SHA/count/timestamp inventory"
                )
            boundary.update(
                {
                    "complete_records": stats["records"],
                    "first_timestamp_ns": stats["minimum_ns"],
                    "last_timestamp_ns": stats["maximum_ns"],
                    "member_sha256": stats["sha256"],
                    "zip_crc_verified": True,
                }
            )
            if boundary["previous_member_last_ns"] is not None:
                boundary["boundary_delta_ns"] = (
                    boundary["first_timestamp_ns"] - boundary["previous_member_last_ns"]
                )
            scanned_members.append(boundary)
            print(
                f"Verified {prior['member']}: {stats['records']} records; {boundary['records_in_target_intervals']} in selected windows",
                flush=True,
            )

    flow_quality = {
        flow_id: flow_set_quality(
            flow, flow_observed[flow_id], covered_start, covered_end
        )
        for flow_id, flow in flow_objects.items()
    }
    flow_quality_counts = collections.Counter(flow_quality.values())
    labels_by_bin = {}
    for interval_id, (start, end) in bounds.items():
        count = (end - start) // BIN_NS
        for group in groups:
            for bin_index in range(count):
                key = (interval_id, group["id"], bin_index)
                events = list(bin_events.get(key, {}).values())
                result = classify_bin(events, flow_quality)
                for event in events:
                    association_quality[
                        (
                            interval_id,
                            group["id"],
                            event["packet"]["direction"],
                            "policy_" + event["derived_record_reason"],
                        )
                    ] += event["count"]
                result.update(
                    {
                        "interval_id": interval_id,
                        "start_iso": INTERVALS[interval_id][0],
                        "end_exclusive_iso": INTERVALS[interval_id][1],
                        "group_id": group["id"],
                        "protocol": group["protocol"],
                        "bin_index": bin_index,
                        "start_ns": start + bin_index * BIN_NS,
                        "end_ns_exclusive": start + (bin_index + 1) * BIN_NS,
                        "label_valid": result["label"] != "UNKNOWN",
                        "independent_ground_truth": "NOT_ESTABLISHED",
                        "collection_health": "UNKNOWN",
                        "observation_coverage": "UNKNOWN",
                        "evidence_flow_ids": sorted(
                            {
                                flow["flow_id"]
                                for event in events
                                if event.get("derived_record_label")
                                in (None, "ATTACK", "BENIGN")
                                for flow in event["candidates"]
                                if flow_quality.get(flow["flow_id"]) == "CONCORDANT"
                            }
                        )[:64],
                        "reference_attack_family": (
                            "DrDoS_NTP" if result["label"] == "ATTACK" else None
                        ),
                    }
                )
                labels_by_bin[key] = result

    # Refuse a gap in the feature census: every timestamp/group cell must be present.
    feature_rows = []
    labels_rows = []
    sequence_rows = []
    row_index = 0
    label_counts = collections.defaultdict(collections.Counter)
    for interval_id in ("early-source-benign-candidate", "inspected-prototype-minute"):
        ordered_rows = sorted(
            features_by_interval[interval_id],
            key=lambda row: (row["group_id"], row["bin_index"]),
        )
        grouped_features = collections.defaultdict(list)
        for row in ordered_rows:
            key = (interval_id, row["group_id"], row["bin_index"])
            label = labels_by_bin[key]
            if (
                row["features"] is None
                or len(row["features"]) != len(feature_order)
                or row["computable"] is None
            ):
                raise ValueError("Feature schema/order mismatch")
            feature_rows.append(
                {
                    "row_index": row_index,
                    "interval_id": interval_id,
                    "group_id": row["group_id"],
                    "bin_index": row["bin_index"],
                    "start_ns": row["start_ns"],
                    "end_ns_exclusive": row["end_ns_exclusive"],
                    "features": row["features"],
                    "computable": row["computable"],
                }
            )
            labelrow = dict(label)
            labelrow["row_index"] = row_index
            labels_rows.append(labelrow)
            label_counts[(interval_id, row["group_id"])][label["label"]] += 1
            grouped_features[row["group_id"]].append((row_index, row, label))
            row_index += 1
        for group_id, values in grouped_features.items():
            if len(values) < SEQUENCE_BINS:
                continue
            feature_group = [row for _, row, _ in values]
            for offset, _ in sequence_windows(feature_group, SEQUENCE_BINS):
                window = values[offset : offset + SEQUENCE_BINS]
                current = window[-1][2]
                sequence_rows.append(
                    {
                        "interval_id": interval_id,
                        "group_id": group_id,
                        "row_start": window[0][0],
                        "row_count": SEQUENCE_BINS,
                        "target_bin": window[-1][1]["bin_index"],
                        "target_start_ns": current["start_ns"],
                        "target_end_ns_exclusive": current["end_ns_exclusive"],
                        "target_label": current["label"],
                        "target_evidence_level": current["evidence_level"],
                        "eligible_current_target": current["label_valid"],
                        "collection_health": "UNKNOWN",
                        "split": None,
                    }
                )

    stratum_summary = []
    for interval_id in bounds:
        for group in groups:
            bin_evidence = collections.Counter()
            bin_labels = collections.Counter()
            for (
                candidate_interval,
                candidate_group,
                _,
            ), value in labels_by_bin.items():
                if (candidate_interval, candidate_group) == (interval_id, group["id"]):
                    bin_labels[value["label"]] += 1
                    bin_evidence[(value["label"], value["evidence_level"])] += 1
            current_sequences = [
                row
                for row in sequence_rows
                if row["interval_id"] == interval_id and row["group_id"] == group["id"]
            ]
            eligible_counts = collections.Counter(
                (row["target_label"], row["target_evidence_level"])
                for row in current_sequences
                if row["eligible_current_target"]
            )
            stratum_summary.append(
                {
                    "interval_id": interval_id,
                    "group_id": group["id"],
                    "protocol": group["protocol"],
                    "bin_counts_by_label": {
                        label: bin_labels[label]
                        for label in ("BENIGN", "ATTACK", "UNKNOWN")
                    },
                    "bin_counts_by_label_and_evidence_level": {
                        f"{label}|{level}": count
                        for (label, level), count in sorted(bin_evidence.items())
                    },
                    "all_current_target_sequences": len(current_sequences),
                    "eligible_current_target_sequences": sum(eligible_counts.values()),
                    "eligible_sequences_by_label_and_evidence_level": {
                        f"{label}|{level}": count
                        for (label, level), count in sorted(eligible_counts.items())
                    },
                }
            )

    with (args.output_dir / "features.jsonl").open("xb") as stream:
        for row in feature_rows:
            budget.write(stream, row)
    with (args.output_dir / "labels.jsonl").open("xb") as stream:
        for row in labels_rows:
            budget.write(stream, row)
    with (args.output_dir / "sequence-index.jsonl").open("xb") as stream:
        for row in sequence_rows:
            budget.write(stream, row)

    # Deterministic temporal examples: first, middle and last labelled bin per stratum.
    examples = []
    for interval_id in bounds:
        for group in groups:
            for label_name in ("ATTACK", "BENIGN"):
                matching = [
                    value
                    for key, value in labels_by_bin.items()
                    if key[0] == interval_id
                    and key[1] == group["id"]
                    and value["label"] == label_name
                ]
                if not matching:
                    continue
                matching.sort(key=lambda value: value["bin_index"])
                indices = sorted({0, (len(matching) - 1) // 2, len(matching) - 1})
                for ix in indices:
                    selected_label = matching[ix]
                    event_values = list(
                        bin_events.get(
                            (interval_id, group["id"], selected_label["bin_index"]), {}
                        ).values()
                    )
                    examples.append(
                        {
                            "interval_id": interval_id,
                            "group_id": group["id"],
                            "label": label_name,
                            "bin_index": selected_label["bin_index"],
                            "selection": "deterministic temporal first/middle/last; independent of traffic volume and model predictions",
                            "label_evidence": selected_label,
                            "record_examples": [
                                {
                                    "count_in_signature": event["count"],
                                    "packet": event["packet"],
                                    "candidate_flows": [
                                        {
                                            key: flow[key]
                                            for key in (
                                                "row_1based",
                                                "source",
                                                "source_port",
                                                "destination",
                                                "destination_port",
                                                "protocol",
                                                "raw_timestamp",
                                                "source_label",
                                                "forward_records",
                                                "backward_records",
                                            )
                                        }
                                        for flow in event["candidates"][:4]
                                    ],
                                    "candidate_flow_set_quality": [
                                        flow_quality.get(flow["flow_id"])
                                        for flow in event["candidates"][:4]
                                    ],
                                }
                                for event in event_values
                                if event["derived_record_label"] == label_name
                            ][:4],
                        }
                    )

    boundary_rows = [
        flow
        for flow in flow_objects.values()
        if flow["row_1based"] in (30, 153, 309, 310, 311, 312)
    ]
    for flow in boundary_rows:
        observed = flow_observed[flow["flow_id"]]
        flow_boundaries.append(
            {
                "row_1based": flow["row_1based"],
                "flow": {
                    key: flow[key]
                    for key in (
                        "source",
                        "source_port",
                        "destination",
                        "destination_port",
                        "protocol",
                        "raw_timestamp",
                        "duration_us_hypothesis",
                        "source_label",
                        "forward_records",
                        "backward_records",
                    )
                },
                "observed": observed,
                "flow_set_quality": flow_quality[flow["flow_id"]],
                "packet_behavior_samples": boundary_packet_samples[flow["row_1based"]],
            }
        )

    per_stratum = []
    for interval_id in bounds:
        for group in groups:
            for direction in ("in", "out"):
                per_stratum.append(
                    {
                        "interval_id": interval_id,
                        "group_id": group["id"],
                        "protocol": group["protocol"],
                        "direction": direction,
                        "association_counts": {
                            status: count
                            for (
                                iid,
                                gid,
                                direct,
                                status,
                            ), count in association_quality.items()
                            if (iid, gid, direct)
                            == (interval_id, group["id"], direction)
                        },
                    }
                )
    for interval_id, counters in interval_counters.items():
        total = counters["pcap_records_total"]
        group_total = sum(
            counters[key]
            for key in counters
            if key.startswith("group_") and key.endswith("_records")
        )
        other = counters["other_observed_records"]
        unsupported = counters["unsupported_or_malformed_network_records"]
        if total != group_total + other + unsupported:
            raise ValueError(f"Observed-record accounting mismatch in {interval_id}")

    report = {
        "version": "lstm-reference-label-pilot-v3.2-full-census",
        "type": "evidence-backed feature/label pilot; not independent ground truth or a trained detector",
        "source_archives": {
            "packet_sha256": archive_prior["sha256"],
            "packet_bytes": archive_prior["bytes"],
            "flow_archive_sha256": flow_summary["archive_sha256"],
            "flow_member": NTP_MEMBER,
            "flow_member_sha256": next(
                m["sha256"]
                for m in flow_summary["members"]
                if m["member"] == NTP_MEMBER
            ),
        },
        "annotation_sources": {
            "official_dataset_description": "https://www.unb.ca/cic/datasets/ddos-2019.html",
            "independent_label_quality_analysis": "https://marinho-barcellos.github.io/publication/2023-conext-ddos2vec/2023-conext-ddos2vec.pdf",
            "prior_bounded_boundary_evidence_sha256": sha256(prior_boundary_evidence),
            "accessed_utc_date": "2026-10-27",
        },
        "clock_policy": {
            "raw_timestamps_changed": False,
            "explicit_offset_seconds": OFFSET_SECONDS,
            "scope": "Only the two named intervals, supported by previously recorded exact-start examples and this pilot's full-census checks; not a timezone or universal correction.",
        },
        "intervals": {
            name: {
                "start_iso": INTERVALS[name][0],
                "end_exclusive_iso": INTERVALS[name][1],
                "start_ns": start,
                "end_ns_exclusive": end,
                "duration_seconds": (end - start) / 1e9,
                "bin_width_ns": BIN_NS,
                "bin_count": (end - start) // BIN_NS,
                "pcap_records": dict(interval_counters[name]),
                "groups": {
                    group["id"]: {
                        label: label_counts[(name, group["id"])][label]
                        for label in ("BENIGN", "ATTACK", "UNKNOWN")
                    }
                    for group in groups
                },
            }
            for name, (start, end) in bounds.items()
        },
        "selected_members": scanned_members,
        "flow_source_scan": dict(flow_scan),
        "candidate_flow_set_quality": dict(flow_quality_counts),
        "association_quality_by_protocol_direction": per_stratum,
        "label_and_sequence_counts_by_group_interval_evidence": stratum_summary,
        "flow_boundary_review": flow_boundaries,
        "nonprotected_boundary_pairs": {
            "rows_309_310_and_311_312": {
                "previous_evidence_path": str(prior_boundary_evidence),
                "previous_evidence_sha256": sha256(prior_boundary_evidence),
                "finding": "These touching UDP source-flow pairs involve public endpoints and 192.168.50.7, not configured protected destination .1. They are outside both label groups, so their membership ambiguity does not affect this current-bin target. The earlier bounded review found same BENIGN source annotations for each pair.",
            }
        },
        "representative_evidence": examples,
        "tcp80_dr_dos_ntp_observation": {
            "source_flow_rows_in_scoped_intervals": flow_scan.get(
                "candidate_DrDoS_NTP_TCP_80_rows", 0
            ),
            "matched_capture_records": {
                name: value.get("DrDoS_NTP_TCP_80_packet_records", 0)
                for name, value in interval_counters.items()
            },
            "packet_behavior_examples": {
                name: value.get("DrDoS_NTP_TCP_80_packet_examples", [])
                for name, value in interval_counters.items()
            },
            "packet_behavior_summary": {
                name: {
                    key: value
                    for key, value in interval_counters[name].items()
                    if key.startswith("DrDoS_NTP_TCP_80_")
                    and key != "DrDoS_NTP_TCP_80_packet_examples"
                    and key != "DrDoS_NTP_TCP_80_samples"
                }
                for name in interval_counters
            },
            "attack_mapping_policy": "Excluded from reference attack transfer: official CIC taxonomy describes NTP as UDP, while these source rows and observed packets are TCP/80. Packet samples show TCP handshake/ACK/FIN behavior without captured application payload; that does not prove benign HTTP or NTP. Keep them UNKNOWN.",
        },
        "label_semantics": {
            "target": "attack activity directed to 192.168.50.1 in the current 50ms bin",
            "reference_labels_are_ground_truth": False,
            "independent_ground_truth": "NOT_ESTABLISHED",
            "attack_policy": "DrDoS_NTP source annotation requires inbound UDP to protected .1, a plausible captured NTP header in standard server mode 4 (version 1..4), and full-flow count/start/end concordance. Mode 7 is private-use with implementation-specific or arbitrary following content and does not establish NTP behavior without capture-specific protocol documentation. Port 123 corroborates the association when present but is not mandatory if the mode-4 packet header is plausible; nonstandard ports remain explicitly flagged. TCP/80 DrDoS_NTP and other incompatible annotations are excluded as attack evidence and remain unresolved.",
            "benign_policy": "Every observed configured-group record in a nonempty bin must map to flow-set-concordant BENIGN source annotation; any unmatched, fragment, conflict, incompatible label or nonconcordant flow leaves the bin UNKNOWN.",
            "positive_rule": "At least one supported reference-attack association makes its current bin ATTACK; other records remain separately counted as unresolved.",
            "empty_bin": "UNKNOWN",
        },
        "limitations": [
            "Source flow annotations are reference labels, not independently verified packet ground truth.",
            "Only NTP flow export has source start timestamps overlapping these two scoped intervals according to the existing complete flow inventory. Other CSV members were not rescanned; a very long source flow starting outside these times could still require targeted review.",
            "Flow Duration is interpreted as microseconds from prior scoped reconciliation evidence; the historical exporter configuration is still unknown.",
            "PCAP and CSV capture health are UNKNOWN. CRC and count concordance do not prove no collection loss.",
            "Flow-set concordance is stronger tuple/time/count evidence, but same-tuple overlaps and source annotation semantics remain distinct uncertainties.",
            "All records in label intervals are counted, including unmatched/unsupported records; record counts are captured PCAP records, not verified wire-packet counts.",
            "No train/validation/test splits or training were run; these intervals and sequences are exposed to prior RF/XGBoost experiments through the same capture/source family.",
        ],
        "feature_order": feature_order,
        "feature_inputs": feature_sources,
        "feature_order_unchanged": True,
        "sequences": {
            "length_bins": SEQUENCE_BINS,
            "stride_bins": 1,
            "all_candidate_sequences": len(sequence_rows),
            "eligible_known_current_target": sum(
                row["eligible_current_target"] for row in sequence_rows
            ),
            "overlap_warning": "Sliding histories overlap; sequences are correlated examples, not independent sessions.",
            "split_assignments": None,
        },
        "observed_record_accounting_complete": True,
        "memory_before": memory_before,
        "memory_after": memory_snapshot(),
        "runtime_seconds_before_report": time.perf_counter() - started,
        "output_limit_bytes": args.max_output_bytes,
        "output_bytes_before_report": budget.used,
        "disk_after": __import__("shutil").disk_usage(args.output_dir.parent)._asdict(),
        "preservation_hashes_before": preservation_before,
    }
    budget.file(
        "association-census.json",
        {
            "association_quality_by_protocol_direction": per_stratum,
            "flow_set_quality": dict(flow_quality_counts),
            "flow_boundary_review": flow_boundaries,
            "representative_evidence": examples,
            "complete_member_hash_checks": scanned_members,
        },
    )
    budget.file(
        "label-manifest.json",
        {
            "version": "lstm-reference-label-manifest-v3.2",
            "labels": ["ATTACK", "BENIGN", "UNKNOWN"],
            "target": report["label_semantics"]["target"],
            "independent_ground_truth": "NOT_ESTABLISHED",
            "collection_health": "UNKNOWN",
            "clock_policy": report["clock_policy"],
            "sources": report["source_archives"],
            "annotation_sources": report["annotation_sources"],
            "annotation_policy": report["label_semantics"],
            "intervals": report["intervals"],
            "label_evidence_excluded_from_features": True,
        },
    )
    preservation_after = {str(path): sha256(path) for path in preservation_paths}
    if preservation_after != preservation_before:
        raise ValueError("A preserved prior feature/model/report artifact changed")
    report["preservation_hashes_after"] = preservation_after
    report["preserved_artifacts_verified"] = True
    budget.file("report.json", report)
    if sha256(expected_prototype / "bins.jsonl") != before_prototype_hash:
        raise ValueError("Existing v2 prototype features changed")
    print(
        json.dumps(
            {
                "intervals": {
                    name: {
                        "start_iso": interval["start_iso"],
                        "end_exclusive_iso": interval["end_exclusive_iso"],
                        "pcap_records": interval["pcap_records"].get(
                            "pcap_records_total", 0
                        ),
                        "group_labels": interval["groups"],
                    }
                    for name, interval in report["intervals"].items()
                },
                "label_sequence_strata": stratum_summary,
                "association_quality_by_protocol_direction": per_stratum,
                "candidate_flow_set_quality": dict(flow_quality_counts),
                "sequences": report["sequences"],
                "runtime_seconds": report["runtime_seconds_before_report"],
                "memory_peak": report["memory_after"][
                    "lifetime_peak_working_set_bytes"
                ],
                "output_bytes": budget.used,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
