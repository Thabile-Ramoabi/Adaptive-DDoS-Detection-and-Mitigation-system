"""One bounded per-record NTP format census for the already selected bins."""

import argparse
import collections
import hashlib
import json
import shutil
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_lstm_bins import decode_record, iter_records, ns_from_iso
from build_lstm_label_pilot_v3 import (
    NTP_MEMBER,
    OFFSET_SECONDS,
    TARGET_IP,
    eligible_candidates,
    flow_set_quality,
    load_flows,
)
from ntp_protocol_evidence import parse_ntp_packet
from reconcile_lstm_labels import canonical_tuple

VERSION = "lstm-reference-label-pilot-v3.4"
TARGET = "192.168.50.1"
TARGET_BYTES = bytes((192, 168, 50, 1))
BIN_NS = 50_000_000
MAX_MEMBER_RECORDS = 500_000


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_jsonl(path):
    with Path(path).open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def write_jsonl(path, rows):
    with Path(path).open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, separators=(",", ":"), ensure_ascii=False))
            stream.write("\n")


def key(row):
    return (row["interval_id"], row["group_id"], row["bin_index"])


def packet_ip(prefix, linktype):
    """Fast bounded Ethernet/IPv4 prefilter; returns (protocol, src, dst)."""
    if linktype != 1 or len(prefix) < 34:
        return None
    offset = 14
    ethertype = int.from_bytes(prefix[12:14], "big")
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8):
            break
        if len(prefix) < offset + 4:
            return None
        ethertype = int.from_bytes(prefix[offset + 2 : offset + 4], "big")
        offset += 4
    if ethertype != 0x0800 or len(prefix) < offset + 20:
        return None
    if (prefix[offset] >> 4) != 4:
        return None
    return (
        prefix[offset + 9],
        prefix[offset + 12 : offset + 16],
        prefix[offset + 16 : offset + 20],
    )


def classify_candidate(observed_records, protocol_counts, direct_flow_witnesses):
    """Classify only when a supported response packet has a direct flow witness."""
    if observed_records <= 0:
        return "EMPTY_CANDIDATE_BIN", 0
    shape_witnesses = protocol_counts.get("mode4_shape", 0) + protocol_counts.get(
        "mode7_success_response", 0
    )
    if direct_flow_witnesses and shape_witnesses:
        return "PUBLISHER_ATTACK_DIRECT_PACKET_FLOW_WITNESS_SUPPORTED", sum(
            item["packet_flow_associations"] for item in direct_flow_witnesses
        )
    if protocol_counts.get("mode7_invalid", 0):
        return "MODE7_CANDIDATE_FORMAT_INVALID_NOT_PROTOCOL_IDENTIFICATION", 0
    if protocol_counts.get("mode7_request", 0) or protocol_counts.get(
        "mode7_error_response", 0
    ):
        return "MODE7_NO_SUCCESSFUL_RESPONSE_WITNESS", 0
    return "NO_DIRECT_CONCORDANT_PACKET_FLOW_WITNESS", 0


def summarize(labels, sequences):
    bins = collections.Counter()
    evidence = collections.Counter()
    targets = collections.Counter()
    for row in labels:
        bins[(row["interval_id"], row["group_id"], row["label"])] += 1
        evidence[(row["interval_id"], row["group_id"], row["evidence_level"])] += 1
    for row in sequences:
        targets[
            (
                row["interval_id"],
                row["group_id"],
                row["target_label"],
                bool(row["eligible_current_target"]),
            )
        ] += 1
    strata = []
    for interval_id, group_id in sorted({k[:2] for k in bins}):
        strata.append(
            {
                "interval_id": interval_id,
                "group_id": group_id,
                "protocol": 6 if "tcp" in group_id else 17,
                "bins_by_label": {
                    label: bins[(interval_id, group_id, label)]
                    for label in ("BENIGN", "ATTACK", "UNKNOWN")
                },
                "bins_by_evidence_level": {
                    level: count
                    for (iid, gid, level), count in sorted(evidence.items())
                    if (iid, gid) == (interval_id, group_id)
                },
                "sequence_targets": {
                    f"{label}|eligible={eligible}": count
                    for (iid, gid, label, eligible), count in sorted(targets.items())
                    if (iid, gid) == (interval_id, group_id)
                },
            }
        )
    return strata


def revise(
    source_dir,
    archive_path,
    flow_archive_path,
    flow_audit_path,
    output_dir,
    max_output_bytes,
):
    started = time.perf_counter()
    source_dir, archive_path, flow_archive_path, flow_audit_path, output_dir = map(
        Path, (source_dir, archive_path, flow_archive_path, flow_audit_path, output_dir)
    )
    if output_dir.exists():
        raise FileExistsError(f"Refusing to overwrite {output_dir}")
    raw_dir = Path(__file__).resolve().parents[2] / "data" / "raw"
    if output_dir.resolve().is_relative_to(raw_dir.resolve()):
        raise ValueError("Census outputs must stay outside data/raw")
    required = (
        "features.jsonl",
        "labels.jsonl",
        "sequence-index.jsonl",
        "association-census.json",
        "label-manifest.json",
        "report.json",
    )
    if any(not (source_dir / name).is_file() for name in required):
        raise FileNotFoundError("Input is not a complete v3.2 pilot directory")
    source_hashes = {name: sha256(source_dir / name) for name in required}
    source_report = json.loads((source_dir / "report.json").read_text(encoding="utf-8"))
    source_manifest = json.loads(
        (source_dir / "label-manifest.json").read_text(encoding="utf-8")
    )
    association = json.loads(
        (source_dir / "association-census.json").read_text(encoding="utf-8")
    )
    flow_audit = json.loads(flow_audit_path.read_text(encoding="utf-8"))
    if source_report.get("version") != "lstm-reference-label-pilot-v3.2":
        raise ValueError("Expected immutable v3.2 pilot inputs")
    if flow_audit.get("member") != NTP_MEMBER:
        raise ValueError("Flow audit does not describe the selected NTP source member")
    if (
        flow_audit.get("archive_sha256")
        != source_manifest["source"]["source_flow_archive_sha256"]
    ):
        raise ValueError(
            "Flow archive audit hash differs from the v3.2 source manifest"
        )
    if flow_audit.get("rows", 0) > 1_250_000 or flow_audit.get("malformed") != 0:
        raise ValueError(
            "Flow member exceeds the audited row bound or has malformed rows"
        )

    labels = read_jsonl(source_dir / "labels.jsonl")
    sequences = read_jsonl(source_dir / "sequence-index.jsonl")
    interval_bounds = {
        scope["interval_id"]: (
            ns_from_iso(scope["start_iso"]),
            ns_from_iso(scope["end_exclusive_iso"]),
        )
        for scope in source_manifest["scopes"]
    }
    if any(
        row["interval_id"] not in interval_bounds
        or row["start_ns"] < interval_bounds[row["interval_id"]][0]
        or row["end_ns_exclusive"] > interval_bounds[row["interval_id"]][1]
        or row["end_ns_exclusive"] - row["start_ns"] != BIN_NS
        for row in labels
    ):
        raise ValueError("Saved bin rows do not match the explicit interval scopes")
    candidate_keys = {
        key(row) for row in labels if row.get("candidate_attack_annotation_present")
    }
    counts = collections.Counter()
    protocol_counts = collections.defaultdict(collections.Counter)
    nonstandard_ports = collections.Counter()
    flow_stats = {
        "members": [
            {
                "member": NTP_MEMBER,
                "rows": flow_audit["rows"],
                "sha256": source_manifest["source"]["flow_member_sha256"],
            }
        ]
    }
    flow_index, flow_load_stats = load_flows(
        flow_archive_path,
        flow_stats,
        list(interval_bounds.values()),
        OFFSET_SECONDS,
    )
    flows_by_id = {}
    for values in flow_index.values():
        if values and isinstance(values[0], dict):
            for flow in values:
                flows_by_id[flow["flow_id"]] = flow
    flow_observed = {
        flow_id: {
            "count": 0,
            "forward": 0,
            "reverse": 0,
            "minimum_ns": None,
            "maximum_ns": None,
        }
        for flow_id in flows_by_id
    }
    witness_flow_counts = collections.defaultdict(collections.Counter)
    conflicting_witness_records = collections.Counter()
    association_counts = collections.Counter()
    selected_members = [
        row
        for row in association["complete_member_hash_checks"]
        if row["records_in_target_intervals"] > 0
    ]
    if len(selected_members) > 14 or any(
        row["complete_records"] > MAX_MEMBER_RECORDS for row in selected_members
    ):
        raise ValueError("Selected member set exceeds the bounded census limits")

    previous_last = None
    scan_summaries = []
    covered_start = min(row["first_timestamp_ns"] for row in selected_members)
    covered_end = max(row["last_timestamp_ns"] for row in selected_members)
    with zipfile.ZipFile(archive_path) as zf:
        names = {info.filename for info in zf.infolist()}
        for inventory in selected_members:
            member = inventory["member"]
            if member not in names:
                raise FileNotFoundError(f"Prior selected member missing: {member}")
            stats = {}
            reversals = 0
            member_last = None
            interval_record_count = 0
            with zf.open(member) as stream:
                for timestamp, captured, original, prefix, linktype in iter_records(
                    stream, stats
                ):
                    if member_last is not None and timestamp < member_last:
                        reversals += 1
                    member_last = timestamp
                    if (
                        timestamp < inventory["first_timestamp_ns"]
                        or timestamp > inventory["last_timestamp_ns"]
                    ):
                        raise ValueError(
                            f"Member timestamp outside prior inventory: {member}"
                        )
                    interval_id = next(
                        (
                            name
                            for name, (start, end) in interval_bounds.items()
                            if start <= timestamp < end
                        ),
                        None,
                    )
                    fields = decode_record(prefix, linktype)
                    if fields.get("status") != "ip":
                        continue
                    protocol = fields.get("protocol")
                    source, destination = (
                        fields.get("source"),
                        fields.get("destination"),
                    )
                    if protocol not in (6, 17) or TARGET_IP not in (
                        source,
                        destination,
                    ):
                        continue
                    direction = "in" if destination == TARGET_IP else "out"
                    bin_id = None
                    if interval_id is not None:
                        group_id = (
                            f"protected-50-1-{'tcp' if protocol == 6 else 'udp'}-any"
                        )
                        start_ns, _end_ns = interval_bounds[interval_id]
                        bin_index = (timestamp - start_ns) // BIN_NS
                        bin_id = (interval_id, group_id, bin_index)
                        counts[bin_id] += 1
                        interval_record_count += 1

                    candidates = []
                    if "source_port" in fields and "destination_port" in fields:
                        tuple_key = canonical_tuple(
                            source,
                            fields["source_port"],
                            destination,
                            fields["destination_port"],
                            protocol,
                        )
                        candidates = eligible_candidates(
                            flow_index, tuple_key, timestamp
                        )
                    if bin_id is not None:
                        group_id = bin_id[1]
                        association_key = (interval_id, group_id, direction)
                        if not candidates:
                            status = (
                                "FRAGMENT_OR_MISSING_TRANSPORT"
                                if fields.get("fragmented")
                                or fields.get("transport_unavailable")
                                else "UNMATCHED_TUPLE_TIME"
                            )
                        else:
                            binary_labels = {
                                "BENIGN"
                                if flow["source_label"] == "BENIGN"
                                else "ATTACK"
                                for flow in candidates
                            }
                            if len(binary_labels) > 1:
                                status = "CONFLICTING_BINARY_CANDIDATES"
                            elif len(candidates) > 1:
                                status = "SAME_BINARY_MEMBERSHIP_AMBIGUITY"
                            elif binary_labels == {"BENIGN"}:
                                status = "BENIGN_TUPLE_TIME_CANDIDATE"
                            else:
                                status = "ATTACK_TUPLE_TIME_CANDIDATE"
                        association_counts[(*association_key, status)] += 1
                    for flow in candidates:
                        observed = flow_observed[flow["flow_id"]]
                        observed["count"] += 1
                        forward = (
                            source,
                            fields.get("source_port"),
                            destination,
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
                        bin_id is None
                        or bin_id not in candidate_keys
                        or protocol != 17
                        or direction != "in"
                    ):
                        continue
                    parsed = parse_ntp_packet(prefix, captured, original, linktype)
                    if (
                        parsed.get("protocol_evidence")
                        == "NTP_MODE7_REMOTE_FACILITY_FORMAT_PLAUSIBLE"
                    ):
                        mode7 = parsed["mode7"]
                        if mode7.get("response") == 1 and mode7.get("error") == 0:
                            protocol_counts[bin_id]["mode7_success_response"] += 1
                            port_kind = (
                                "standard_123"
                                if parsed["standard_ntp_port_present"]
                                else "nonstandard"
                            )
                            nonstandard_ports[port_kind] += 1
                            witness = True
                        elif mode7.get("response") == 0:
                            protocol_counts[bin_id]["mode7_request"] += 1
                            witness = False
                        elif mode7.get("error") != 0:
                            protocol_counts[bin_id]["mode7_error_response"] += 1
                            witness = False
                        else:
                            protocol_counts[bin_id]["mode7_other_plausible"] += 1
                            witness = False
                    elif (
                        parsed.get("protocol_evidence")
                        == "NTP_V4_MODE4_PACKET_SHAPE_PLAUSIBLE"
                    ):
                        protocol_counts[bin_id]["mode4_shape"] += 1
                        witness = True
                    elif (
                        parsed.get("ntp_mode") == 7
                        and parsed.get("format_status") == "INVALID"
                    ):
                        protocol_counts[bin_id]["mode7_invalid"] += 1
                        witness = False
                    elif parsed.get("format_status") == "UNRESOLVED":
                        protocol_counts[bin_id]["unresolved"] += 1
                        witness = False
                    else:
                        protocol_counts[bin_id]["other_udp"] += 1
                        witness = False
                    if witness and candidates:
                        binary_labels = {
                            "BENIGN" if flow["source_label"] == "BENIGN" else "ATTACK"
                            for flow in candidates
                        }
                        if binary_labels == {"ATTACK"}:
                            for flow in candidates:
                                if flow["source_label"] == "DrDoS_NTP":
                                    witness_flow_counts[bin_id][flow["flow_id"]] += 1
                        elif len(binary_labels) > 1:
                            conflicting_witness_records[bin_id] += 1
            if reversals:
                raise ValueError(f"Timestamp reversals in {member}: {reversals}")
            if stats.get("records") != inventory["complete_records"]:
                raise ValueError(f"Member record count changed: {member}")
            if stats.get("sha256") != inventory["member_sha256"]:
                raise ValueError(f"Member hash changed: {member}")
            if not stats.get("crc_verified"):
                raise ValueError(f"Member ZIP CRC was not verified: {member}")
            if previous_last is not None and stats["first_ns"] < previous_last:
                raise ValueError(f"Cross-member timestamp reversal/overlap at {member}")
            previous_last = stats["last_ns"]
            scan_summaries.append(
                {
                    "member": member,
                    "records_complete": stats["records"],
                    "records_in_selected_intervals": interval_record_count,
                    "first_timestamp_ns": stats["first_ns"],
                    "last_timestamp_ns": stats["last_ns"],
                    "sha256": stats["sha256"],
                    "sha256_matches_prior_inventory": True,
                    "zip_crc_verified": stats["crc_verified"],
                    "timestamp_reversals": reversals,
                }
            )

    flow_qualities = {
        flow_id: flow_set_quality(
            flow, flow_observed[flow_id], covered_start, covered_end
        )
        for flow_id, flow in flows_by_id.items()
    }
    direct_witnesses = collections.defaultdict(list)
    for bin_id, by_flow in witness_flow_counts.items():
        for flow_id, packet_associations in by_flow.items():
            flow = flows_by_id[flow_id]
            if (
                flow["source_label"] == "DrDoS_NTP"
                and flow_qualities[flow_id] == "CONCORDANT"
            ):
                direct_witnesses[bin_id].append(
                    {
                        "flow_id": flow_id,
                        "source_label": flow["source_label"],
                        "flow_set_quality": flow_qualities[flow_id],
                        "packet_flow_associations": packet_associations,
                    }
                )

    output_candidates = []
    for row in labels:
        if not row.get("candidate_attack_annotation_present"):
            continue
        bin_id = key(row)
        observed = row["observed_group_records"]
        flow_counts = row.get("candidate_attack_association_evidence_counts", {})
        packet_count = counts[bin_id]
        if packet_count != observed:
            decision, witness_count = "CENSUS_RECORD_COUNT_MISMATCH", 0
        else:
            decision, witness_count = classify_candidate(
                observed, protocol_counts[bin_id], direct_witnesses.get(bin_id, [])
            )
        output_candidates.append(
            {
                "interval_id": row["interval_id"],
                "group_id": row["group_id"],
                "bin_index": row["bin_index"],
                "observed_group_records_prior": observed,
                "observed_group_records_census": packet_count,
                "saved_attack_flow_association_counts": flow_counts,
                "protocol_counts": dict(protocol_counts[bin_id]),
                "direct_concordant_publisher_flow_witnesses": direct_witnesses.get(
                    bin_id, []
                ),
                "conflicting_candidate_records_with_protocol_witness": conflicting_witness_records[
                    bin_id
                ],
                "decision": decision,
                "direct_packet_flow_associations": witness_count,
            }
        )
        row["publisher_attack_annotation"] = "DrDoS_NTP"
        row["publisher_binary_annotation"] = "ATTACK"
        row["capture_health"] = "UNKNOWN"
        row["independent_ground_truth"] = "NOT_ESTABLISHED"
        row["attack_subtype_verified"] = False
        if decision == "PUBLISHER_ATTACK_DIRECT_PACKET_FLOW_WITNESS_SUPPORTED":
            unresolved_flow_evidence = {
                name: value
                for name, value in flow_counts.items()
                if not name.startswith(
                    "REFERENCE_ATTACK_FLOWSET_AND_PACKET_BEHAVIOR_SUPPORTED"
                )
            }
            row.update(
                label="ATTACK",
                label_valid=True,
                evidence_level="PUBLISHER_ATTACK_PACKET_AND_DIRECT_CONCORDANT_FLOW_WITNESS",
                reason=(
                    "At least one inbound packet in this current bin passed the complete mode-4 or RFC 9327 mode-7 "
                    "response-shape checks and matched a DrDoS_NTP source flow by tuple and the scoped time coordinate. "
                    "That source flow's observed complete-member counts, directions, start and end are concordant. "
                    "Other unmatched or ambiguous records remain reported and do not erase this publisher-derived "
                    "reference label; independent ground truth and capture health remain unestablished."
                ),
                reference_attack_family=None,
                direct_packet_flow_witness_associations=witness_count,
                protocol_mechanism_evidence="MODE7_RESPONSE_OR_MODE4_SHAPE_SUPPORTED; IMPLEMENTATION_SUBTYPE_UNVERIFIED",
                mode7_census_witness_records=protocol_counts[bin_id].get(
                    "mode7_success_response", 0
                ),
                concordant_attack_flow_ids=[
                    item["flow_id"] for item in direct_witnesses.get(bin_id, [])
                ],
                unresolved_record_evidence=unresolved_flow_evidence,
                amplification_factor_inferred=False,
            )
            row["unresolved_records"] = unresolved_flow_evidence
            row["record_evidence_counts"] = {
                **flow_counts,
                "DIRECT_CONCORDANT_PACKET_FLOW_WITNESS_ASSOCIATION": witness_count,
            }
        else:
            row["label"] = "UNKNOWN"
            row["label_valid"] = False
            row["reference_attack_family"] = None
            row["attack_supported_records"] = 0
            row["protocol_mechanism_evidence"] = decision
            row["evidence_level"] = (
                "ATTACK_ANNOTATION_PACKET_OR_FLOW_ASSOCIATION_UNRESOLVED"
            )
            row["reason"] = (
                "The source DrDoS_NTP annotation is retained. No packet in this current bin had both a supported "
                "response shape and a direct, complete, concordant DrDoS_NTP flow association. A mode-bit match, "
                "a malformed mode-7 candidate, or an unassociated protocol-shaped packet alone is insufficient. "
                "Keep UNKNOWN; do not infer BENIGN."
            )

    labels_by_key = {key(row): row for row in labels}
    for row in sequences:
        target = labels_by_key[(row["interval_id"], row["group_id"], row["target_bin"])]
        row["target_label"] = target["label"]
        row["target_evidence_level"] = target["evidence_level"]
        row["eligible_current_target"] = bool(target["label_valid"])

    strata = summarize(labels, sequences)
    bin_counts = collections.Counter(row["label"] for row in labels)
    sequence_counts = collections.Counter(
        (row["target_label"], bool(row["eligible_current_target"])) for row in sequences
    )
    decision_counts = collections.Counter(row["decision"] for row in output_candidates)
    census = {
        "version": "lstm-ntp-mode7-full-selected-interval-census-v1",
        "source_v3_2_hashes_sha256": source_hashes,
        "source_packet_archive_sha256_from_prior_inventory": source_manifest["source"][
            "source_packet_archive_sha256"
        ],
        "intervals_half_open": source_manifest["scopes"],
        "bin_width_ns": BIN_NS,
        "scoped_clock_hypothesis_seconds": 14_400,
        "scoped_clock_mapping_is_global": False,
        "scan_members": scan_summaries,
        "member_records_scanned": sum(
            row["records_complete"] for row in scan_summaries
        ),
        "flow_member": {
            "archive_sha256_from_prior_verified_audit": flow_audit["archive_sha256"],
            "member": NTP_MEMBER,
            "member_sha256_verified_during_stream": source_manifest["source"][
                "flow_member_sha256"
            ],
            "rows_verified_during_stream": flow_load_stats["rows_scanned"],
            "zip_crc_verified": True,
            "candidate_flow_rows": flow_load_stats["candidate_rows"],
            "candidate_flow_set_quality_counts": dict(
                collections.Counter(flow_qualities.values())
            ),
            "clock_offset_seconds": OFFSET_SECONDS,
            "clock_scope": "only the two saved intervals; not a global correction",
        },
        "group_record_census_matches_prior": all(
            counts[key(row)] == row.get("observed_group_records", 0)
            for row in labels
            if row.get("protocol") == 17 and row["group_id"] == "protected-50-1-udp-any"
        ),
        "candidate_bin_decisions": output_candidates,
        "candidate_decision_counts": dict(decision_counts),
        "tuple_time_association_counts_by_protocol_direction": [
            {
                "interval_id": interval_id,
                "group_id": group_id,
                "direction": direction,
                "association_counts": {
                    status: count
                    for (iid, gid, direct, status), count in sorted(
                        association_counts.items()
                    )
                    if (iid, gid, direct) == (interval_id, group_id, direction)
                },
            }
            for interval_id, group_id in sorted({key[:2] for key in association_counts})
            for direction in ("in", "out")
        ],
        "mode7_success_port_counts": dict(nonstandard_ports),
        "independent_ground_truth": "NOT_ESTABLISHED",
        "capture_health": "UNKNOWN",
        "amplification_factor_inferred": False,
    }

    output_dir.mkdir(parents=True)
    shutil.copyfile(source_dir / "features.jsonl", output_dir / "features.jsonl")
    shutil.copyfile(
        source_dir / "association-census.json", output_dir / "association-census.json"
    )
    write_jsonl(output_dir / "labels.jsonl", labels)
    write_jsonl(output_dir / "sequence-index.jsonl", sequences)
    (output_dir / "ntp-mode7-census.json").write_text(
        json.dumps(census, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    output_hashes = {
        name: sha256(output_dir / name)
        for name in (
            "features.jsonl",
            "labels.jsonl",
            "sequence-index.jsonl",
            "association-census.json",
            "ntp-mode7-census.json",
        )
    }
    if output_hashes["features.jsonl"] != source_hashes["features.jsonl"]:
        raise RuntimeError("Feature bytes changed during label revision")
    if (
        output_hashes["association-census.json"]
        != source_hashes["association-census.json"]
    ):
        raise RuntimeError(
            "Historical association census changed during label revision"
        )

    report = {
        "version": VERSION,
        "type": "complete bounded mode-7 packet-shape census over the previously selected intervals; publisher-reference labels only",
        "bins_by_label": {
            name: bin_counts[name] for name in ("BENIGN", "ATTACK", "UNKNOWN")
        },
        "candidate_publisher_attack_bins": len(output_candidates),
        "candidate_decision_counts": dict(decision_counts),
        "attack_bins_with_direct_concordant_flow_witness": decision_counts[
            "PUBLISHER_ATTACK_DIRECT_PACKET_FLOW_WITNESS_SUPPORTED"
        ],
        "flow_member_rows_scanned": flow_load_stats["rows_scanned"],
        "flow_member_crc_verified": True,
        "candidate_flow_set_quality_counts": dict(
            collections.Counter(flow_qualities.values())
        ),
        "flow_archive_sha256_matches_saved_v3_2_source": flow_audit["archive_sha256"]
        == source_manifest["source"]["source_flow_archive_sha256"],
        "sequences_total": len(sequences),
        "eligible_known_target_sequences": sum(
            count
            for (label, eligible), count in sequence_counts.items()
            if eligible and label in {"BENIGN", "ATTACK"}
        ),
        "sequences_by_target_and_eligibility": {
            f"{label}|eligible={eligible}": count
            for (label, eligible), count in sorted(sequence_counts.items())
        },
        "strata": strata,
        "member_records_scanned": census["member_records_scanned"],
        "member_count": len(scan_summaries),
        "all_members_crc_and_hash_verified": all(
            row["zip_crc_verified"] and row["sha256_matches_prior_inventory"]
            for row in scan_summaries
        ),
        "timestamp_reversals": sum(
            row["timestamp_reversals"] for row in scan_summaries
        ),
        "group_record_census_matches_prior": census[
            "group_record_census_matches_prior"
        ],
        "feature_order_unchanged": True,
        "source_v3_2_inputs_unchanged": all(
            sha256(source_dir / name) == digest
            for name, digest in source_hashes.items()
        ),
        "train_run": False,
        "split_assignments": None,
        "capture_health": "UNKNOWN",
        "independent_ground_truth": "NOT_ESTABLISHED",
        "runtime_seconds": time.perf_counter() - started,
    }
    (output_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    total_size = sum(
        path.stat().st_size for path in output_dir.iterdir() if path.is_file()
    )
    if total_size > max_output_bytes:
        raise RuntimeError(f"Output budget exceeded: {total_size} > {max_output_bytes}")
    manifest = {
        "version": VERSION,
        "source_version": "lstm-reference-label-pilot-v3.2",
        "target": "publisher-derived DrDoS_NTP activity directed to 192.168.50.1 in current 50 ms bins",
        "source_hashes_sha256": source_hashes,
        "source_packet_archive_sha256_from_prior_inventory": source_manifest["source"][
            "source_packet_archive_sha256"
        ],
        "source_flow_archive_sha256_from_prior_inventory": flow_audit["archive_sha256"],
        "source_flow_member_sha256_verified_during_scan": source_manifest["source"][
            "flow_member_sha256"
        ],
        "census": "ntp-mode7-census.json",
        "policy": {
            "ATTACK": "publisher DrDoS_NTP annotation plus an inbound full-shape NTP response packet directly associated by exact tuple and scoped time with a DrDoS_NTP source flow whose complete scanned packet count, directions, first time and last time are concordant",
            "BENIGN": "unchanged v3.2 complete observed-group accounting rule",
            "UNKNOWN": "no direct concordant packet-flow witness, conflicting binary candidates for the witness packet, malformed or unresolved packet shape, or incomplete evidence; mode bits alone are insufficient",
            "mechanism": "implementation/request-code semantics remain separate and unverified",
            "capture_health": "UNKNOWN",
            "ground_truth": "NOT_ESTABLISHED",
            "amplification_factor_inferred": False,
        },
        "counts": {
            "bins_by_label": report["bins_by_label"],
            "eligible_known_target_sequences": report[
                "eligible_known_target_sequences"
            ],
            "sequences_total": len(sequences),
            "strata": strata,
        },
        "feature_order_unchanged": True,
        "association_census_unchanged": True,
        "output_hashes_sha256": output_hashes,
        "output_limit_bytes": max_output_bytes,
        "output_bytes": total_size,
    }
    (output_dir / "label-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    total_size = sum(
        path.stat().st_size for path in output_dir.iterdir() if path.is_file()
    )
    if total_size > max_output_bytes:
        raise RuntimeError(
            f"Output budget exceeded after manifest: {total_size} > {max_output_bytes}"
        )
    print(json.dumps({**report, "output_bytes": total_size}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--pcap-archive", type=Path, required=True)
    parser.add_argument("--flow-archive", type=Path, required=True)
    parser.add_argument("--flow-member-audit", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if not 1_048_576 <= args.max_output_bytes <= 32 * 1024 * 1024:
        parser.error("Output capacity must be between 1 MiB and 32 MiB")
    revise(
        args.source_dir,
        args.pcap_archive,
        args.flow_archive,
        args.flow_member_audit,
        args.output_dir,
        args.max_output_bytes,
    )


if __name__ == "__main__":
    main()
