"""Bounded exact tuple/time review for selected CIC SYN flows and PCAP records."""

import argparse
import collections
import csv
import decimal
import hashlib
import io
import json
import zipfile
from pathlib import Path

try:
    from data.build_lstm_bins import decode_record, iter_records
    from data.reconcile_lstm_labels import canonical_tuple, raw_clock_ns
except ModuleNotFoundError:
    from build_lstm_bins import decode_record, iter_records
    from reconcile_lstm_labels import canonical_tuple, raw_clock_ns

FLOW_MEMBER = "01-12/Syn.csv"
PCAP_MEMBER = "SAT-01-12-2018_0"
SOURCE = "172.16.0.5"
DESTINATION = "192.168.50.1"
OFFSET_HYPOTHESES = (0, 14_400)
CHECKPOINTS = (
    "2018-12-01 13:31:00.000000",
    "2018-12-01 13:32:00.000000",
    "2018-12-01 13:33:00.000000",
    "2018-12-01 13:34:00.000000",
)
CHECKPOINT_TOLERANCE_NS = 1_000_000_000
MAX_FLOW_ROWS = 2_000_000
MAX_MEMBER_RECORDS = 1_000_000
MAX_OUTPUT_BYTES = 2 * 1024 * 1024


def bounded_source_samples(flow_archive, flow_summary):
    prior = next(
        (item for item in flow_summary["members"] if item["member"] == FLOW_MEMBER),
        None,
    )
    if prior is None or prior["rows"] > MAX_FLOW_ROWS:
        raise ValueError("Missing or over-cap verified SYN flow member")
    selected = {}
    checkpoint_ns = {value: raw_clock_ns(value) for value in CHECKPOINTS}
    prior_timestamp = None
    reversals = 0
    row_count = 0
    scoped_syn_rows = 0
    scoped_min_ns = None
    scoped_max_ns = None
    digest = hashlib.sha256()
    with zipfile.ZipFile(flow_archive) as archive:
        info = archive.getinfo(FLOW_MEMBER)
        if info.file_size != prior.get("uncompressed_bytes", info.file_size):
            raise ValueError("SYN member size differs from prior inventory")
        raw = archive.open(info)

        class DigestReader(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, buffer):
                block = raw.read(len(buffer))
                if block:
                    digest.update(block)
                    buffer[: len(block)] = block
                return len(block)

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
            "Total Fwd Packets",
            "Total Backward Packets",
            "Label",
        )
        if any(name not in header for name in required):
            raise ValueError("SYN source member schema mismatch")
        col = {name: header.index(name) for name in required}
        for row_number, row in enumerate(reader, 1):
            row_count += 1
            if row_count > MAX_FLOW_ROWS:
                raise ValueError("SYN flow row capacity exceeded")
            try:
                source, destination = row[col["Source IP"]], row[col["Destination IP"]]
                protocol = int(row[col["Protocol"]])
                source_port = int(row[col["Source Port"]])
                destination_port = int(row[col["Destination Port"]])
                label = row[col["Label"]].strip()
                raw_timestamp = row[col["Timestamp"]]
                start_ns = raw_clock_ns(raw_timestamp)
                duration_raw = decimal.Decimal(row[col["Flow Duration"]])
                duration_us = int(duration_raw)
                forward = int(row[col["Total Fwd Packets"]])
                backward = int(row[col["Total Backward Packets"]])
            except (IndexError, ValueError, decimal.InvalidOperation):
                continue
            if prior_timestamp is not None and start_ns < prior_timestamp:
                reversals += 1
            prior_timestamp = start_ns
            if (
                source != SOURCE
                or destination != DESTINATION
                or protocol != 6
                or label != "Syn"
                or duration_raw < 0
                or duration_raw != duration_us
            ):
                continue
            scoped_syn_rows += 1
            scoped_min_ns = (
                start_ns if scoped_min_ns is None else min(scoped_min_ns, start_ns)
            )
            scoped_max_ns = (
                start_ns if scoped_max_ns is None else max(scoped_max_ns, start_ns)
            )
            flow = {
                "flow_row_1based": row_number,
                "source": source,
                "source_port": source_port,
                "destination": destination,
                "destination_port": destination_port,
                "protocol": protocol,
                "raw_timestamp": raw_timestamp,
                "start_ns_numeric_coordinate": start_ns,
                "duration_us_hypothesis": duration_us,
                "end_ns_numeric_coordinate": start_ns + duration_us * 1000,
                "source_label": label,
                "forward_records": forward,
                "backward_records": backward,
            }
            if row_number == 1:
                selected["source-row-1"] = flow
            for checkpoint, checkpoint_value in checkpoint_ns.items():
                if (
                    not checkpoint_value
                    <= start_ns
                    < checkpoint_value + CHECKPOINT_TOLERANCE_NS
                ):
                    continue
                existing = selected.get(checkpoint)
                if existing is None or (
                    start_ns,
                    row_number,
                ) < (
                    existing["start_ns_numeric_coordinate"],
                    existing["flow_row_1based"],
                ):
                    selected[checkpoint] = flow
        text.close()
    if row_count != prior["rows"]:
        raise ValueError(f"SYN row count mismatch: {row_count} != {prior['rows']}")
    if digest.hexdigest() != prior["sha256"]:
        raise ValueError("SYN source member SHA-256 differs from prior inventory")
    if "source-row-1" not in selected:
        raise ValueError("Expected first SYN source row was not selected")
    unique = {flow["flow_row_1based"]: flow for flow in selected.values()}
    return list(unique.values()), {
        "member": FLOW_MEMBER,
        "rows_scanned": row_count,
        "member_sha256": digest.hexdigest(),
        "zip_crc_verified": True,
        "source_timestamp_reversals": reversals,
        "scoped_syn_source_rows": scoped_syn_rows,
        "scoped_source_timestamp_min_ns": scoped_min_ns,
        "scoped_source_timestamp_max_ns": scoped_max_ns,
        "checkpoint_rows_found": {
            name: value.get("flow_row_1based") for name, value in selected.items()
        },
        "checkpoint_tolerance_ms": CHECKPOINT_TOLERANCE_NS / 1_000_000,
    }


def initial_observation(flow, offset):
    return {
        "flow_row_1based": flow["flow_row_1based"],
        "offset_seconds": offset,
        "records": 0,
        "forward_records": 0,
        "reverse_records": 0,
        "exact_start_records": 0,
        "minimum_ns": None,
        "maximum_ns": None,
        "syn_flag_records": 0,
        "examples": [],
    }


def packet_flag_summary(flags):
    flags = int(flags or 0)
    return {
        "syn": bool(flags & 0x02),
        "ack": bool(flags & 0x10),
        "rst": bool(flags & 0x04),
        "fin": bool(flags & 0x01),
    }


def scan_candidate_member(packet_archive, inventory, flows):
    prior = next(
        (item for item in inventory["members"] if item["member"] == PCAP_MEMBER),
        None,
    )
    if prior is None or prior["packet_count_complete"] > MAX_MEMBER_RECORDS:
        raise ValueError("Missing or over-cap candidate PCAP member")
    states = {}
    tuple_index = collections.defaultdict(list)
    for flow in flows:
        flow["canonical_tuple"] = canonical_tuple(
            flow["source"],
            flow["source_port"],
            flow["destination"],
            flow["destination_port"],
            flow["protocol"],
        )
        states[flow["flow_row_1based"]] = {
            offset: initial_observation(flow, offset) for offset in OFFSET_HYPOTHESES
        }
        tuple_index[flow["canonical_tuple"]].append(flow)
    previous_timestamp = None
    with (
        zipfile.ZipFile(packet_archive) as archive,
        archive.open(PCAP_MEMBER) as stream,
    ):
        stats = {"member": PCAP_MEMBER}
        for timestamp, captured, original, prefix, linktype in iter_records(
            stream, stats
        ):
            if previous_timestamp is not None and timestamp < previous_timestamp:
                raise ValueError("Timestamp reversal inside selected complete member")
            previous_timestamp = timestamp
            fields = decode_record(prefix, linktype)
            if fields.get("status") != "ip" or fields.get("protocol") != 6:
                continue
            if "source_port" not in fields or "destination_port" not in fields:
                continue
            key = canonical_tuple(
                fields["source"],
                fields["source_port"],
                fields["destination"],
                fields["destination_port"],
                6,
            )
            for flow in tuple_index.get(key, ()):
                forward = (
                    fields["source"],
                    fields["source_port"],
                    fields["destination"],
                    fields["destination_port"],
                ) == (
                    flow["source"],
                    flow["source_port"],
                    flow["destination"],
                    flow["destination_port"],
                )
                for offset in OFFSET_HYPOTHESES:
                    lo = flow["start_ns_numeric_coordinate"] + offset * 1_000_000_000
                    hi = flow["end_ns_numeric_coordinate"] + offset * 1_000_000_000
                    if not lo <= timestamp <= hi:
                        continue
                    value = states[flow["flow_row_1based"]][offset]
                    value["records"] += 1
                    value["forward_records" if forward else "reverse_records"] += 1
                    value["exact_start_records"] += timestamp == lo
                    value["minimum_ns"] = (
                        timestamp
                        if value["minimum_ns"] is None
                        else min(value["minimum_ns"], timestamp)
                    )
                    value["maximum_ns"] = (
                        timestamp
                        if value["maximum_ns"] is None
                        else max(value["maximum_ns"], timestamp)
                    )
                    flags = fields.get("tcp_flags")
                    value["syn_flag_records"] += bool(int(flags or 0) & 0x02)
                    if len(value["examples"]) < 8:
                        value["examples"].append(
                            {
                                "timestamp_ns": timestamp,
                                "direction": "forward" if forward else "reverse",
                                "source": fields["source"],
                                "source_port": fields["source_port"],
                                "destination": fields["destination"],
                                "destination_port": fields["destination_port"],
                                "tcp_flags": flags,
                                "tcp_flag_names": packet_flag_summary(flags),
                                "captured_length": captured,
                                "original_length": original,
                            }
                        )
        if (
            stats["records"] != prior["packet_count_complete"]
            or stats["sha256"] != prior["sha256"]
            or stats["minimum_ns"]
            != raw_clock_ns(prior["minimum_timestamp_utc"].replace("Z", ""))
            or stats["maximum_ns"]
            != raw_clock_ns(prior["maximum_timestamp_utc"].replace("Z", ""))
        ):
            raise ValueError("Selected PCAP member differs from verified inventory")
    results = []
    for flow in flows:
        for offset in OFFSET_HYPOTHESES:
            value = states[flow["flow_row_1based"]][offset]
            expected_start = (
                flow["start_ns_numeric_coordinate"] + offset * 1_000_000_000
            )
            expected_end = flow["end_ns_numeric_coordinate"] + offset * 1_000_000_000
            full_capture_interval = (
                expected_start >= stats["minimum_ns"]
                and expected_end <= stats["maximum_ns"]
            )
            endpoint_match = (
                value["minimum_ns"] == expected_start
                and value["maximum_ns"] == expected_end
            )
            count_match = (
                value["forward_records"] == flow["forward_records"]
                and value["reverse_records"] == flow["backward_records"]
            )
            value["flow_window_inside_scanned_member"] = full_capture_interval
            value["source_flow_count_match"] = count_match
            value["source_flow_start_end_match"] = endpoint_match
            value["full_flow_set_concordant"] = bool(
                full_capture_interval and count_match and endpoint_match
            )
            value["association_strength"] = (
                "EXACT_START_AND_FLOWSET_CONCORDANT"
                if value["exact_start_records"] and value["full_flow_set_concordant"]
                else (
                    "EXACT_START_PACKET_ONLY"
                    if value["exact_start_records"]
                    else "NO_EXACT_START_PACKET"
                )
            )
            results.append(value)
    stats["zip_crc_verified"] = True
    return results, stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet-archive", type=Path, required=True)
    parser.add_argument("--flow-archive", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--flow-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    raw_dir = Path(__file__).resolve().parents[2] / "data" / "raw"
    if args.output_dir.resolve().is_relative_to(raw_dir.resolve()):
        parser.error("Output must stay outside data/raw")
    if args.output_dir.exists():
        parser.error("Refusing to overwrite an existing output directory")
    inventory = json.loads((args.audit_dir / "capture-summary.json").read_text())
    flow_summary = json.loads(args.flow_summary.read_text())
    packet_inventory = json.loads((args.audit_dir / "inventory.json").read_text())
    packet_prior = packet_inventory["files"][0]
    if args.packet_archive.stat().st_size != packet_prior["bytes"]:
        parser.error("Packet archive size differs from verified inventory")
    if args.flow_archive.stat().st_size != flow_summary["archive_bytes"]:
        parser.error("Flow archive size differs from verified inventory")
    flows, source_scan = bounded_source_samples(args.flow_archive, flow_summary)
    if len(flows) > 12:
        parser.error("Selected candidate flow count exceeded the small-sample bound")
    packet_rows, member_scan = scan_candidate_member(
        args.packet_archive, inventory, flows
    )
    output = {
        "version": "lstm-syn-reference-reconciliation-v1",
        "scope": "Bounded source-row and packet samples; not a full current-bin SYN census or independent ground truth.",
        "source_archives": {
            "packet_archive_sha256_from_prior_inventory": packet_prior["sha256"],
            "flow_archive_sha256_from_prior_inventory": flow_summary["archive_sha256"],
            "flow_member": FLOW_MEMBER,
            "flow_member_sha256": source_scan["member_sha256"],
        },
        "clock_policy": {
            "raw_timestamps_changed": False,
            "numeric_offsets_compared_seconds": list(OFFSET_HYPOTHESES),
            "offset_scope": "These selected Syn.csv rows and PCAP member only; no universal timezone/date correction.",
        },
        "source_flow_member_scan": source_scan,
        "pcap_member_scan": {
            "member": PCAP_MEMBER,
            "records_complete": member_scan["records"],
            "sha256": member_scan["sha256"],
            "zip_crc_verified": True,
            "minimum_timestamp_ns": member_scan["minimum_ns"],
            "maximum_timestamp_ns": member_scan["maximum_ns"],
        },
        "event_logs": {
            "local_event_log_found": False,
            "limitation": "The local CIC raw directory contains only the official flow ZIP and PCAP ZIP; no supplied Windows/Ubuntu event log was found.",
        },
        "cross_family_label_conflict_search_complete": False,
        "source_rows": flows,
        "packet_associations": packet_rows,
        "context": {
            "official_dataset_description": "https://www.unb.ca/cic/datasets/ddos-2019.html",
            "context_note": "The official page lists first-day SYN activity 11:28-17:35 and identifies 192.168.50.1 as the first-day server. This supports scenario compatibility if the local date/day mapping is correct; it is not packet-level ground truth.",
        },
        "decision": "Report exact associations and packet flags. Do not publish final current-bin ATTACK labels until plausible cross-family flow conflicts and broader group-bin evidence are checked.",
    }
    serialized = json.dumps(output, indent=2, sort_keys=True) + "\n"
    encoded = serialized.encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        parser.error("Output limit exceeded")
    args.output_dir.mkdir(parents=True)
    (args.output_dir / "syn-association.json").write_bytes(encoded)
    print(
        json.dumps(
            {
                "output_dir": str(args.output_dir),
                "bytes": len(encoded),
                "samples": len(flows),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
