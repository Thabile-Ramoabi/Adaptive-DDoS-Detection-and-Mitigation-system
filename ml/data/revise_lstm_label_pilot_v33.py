"""Review saved NTP representatives and make a selective v3.3 label view."""

import argparse
import collections
import hashlib
import json
import shutil
import time
import zipfile
from pathlib import Path

from build_lstm_bins import iter_records
from ntp_protocol_evidence import parse_ntp_packet, publisher_attack_witness

VERSION = "lstm-reference-label-pilot-v3.3"
TARGET = "192.168.50.1"
SCOPED_CLOCK_OFFSET_SECONDS = 14_400
MAX_REVIEWED_MEMBERS = 3
MAX_RECORDS_PER_MEMBER = 500_000
MAX_SELECTED_EXAMPLES = 64
MODE7_REFERENCE = "https://www.rfc-editor.org/rfc/rfc9327.html#appendix-A"
NTPDC_REFERENCE = "https://www.ntp.org/documentation/4.2.8-series/ntpdc/"
MONLIST_REFERENCE = "https://www.ntp.org/support/securitynotice/ntpbug1532/"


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


def bin_key(row):
    return (row["interval_id"], row["group_id"], row["bin_index"])


def tuple_matches(flow, packet, parsed):
    return (
        flow.get("protocol") == packet.get("protocol") == parsed.get("protocol") == 17
        and flow.get("source") == packet.get("source") == parsed.get("source")
        and flow.get("destination")
        == packet.get("destination")
        == parsed.get("destination")
        and flow.get("source_port")
        == packet.get("source_port")
        == parsed.get("source_port")
        and flow.get("destination_port")
        == packet.get("destination_port")
        == parsed.get("destination_port")
    )


def collect_examples(association):
    examples = []
    for stratum in association["representative_evidence"]:
        for record in stratum.get("record_examples", []):
            packet = record["packet"]
            attack = stratum["label"] == "ATTACK"
            benign_udp = stratum["label"] == "BENIGN" and packet["protocol"] == 17
            if not attack and not benign_udp:
                continue
            examples.append(
                {
                    "sample_class": "PUBLISHER_ATTACK_CANDIDATE"
                    if attack
                    else "SOURCE_BENIGN_COUNTEREXAMPLE",
                    "interval_id": stratum["interval_id"],
                    "group_id": stratum["group_id"],
                    "bin_index": stratum["bin_index"],
                    "selection": stratum["selection"],
                    "packet": packet,
                    "candidate_flows": record.get("candidate_flows", []),
                    "candidate_flow_set_quality": record.get(
                        "candidate_flow_set_quality", []
                    ),
                    "count_in_signature": record.get("count_in_signature", 1),
                }
            )
    if len(examples) > MAX_SELECTED_EXAMPLES:
        raise ValueError("Saved representative sample set exceeded the review bound")
    return sorted(
        examples, key=lambda e: (e["packet"]["member"], e["packet"]["ordinal"])
    )


def inspect_saved_examples(archive_path, association, examples):
    expected = {
        row["member"]: row for row in association["complete_member_hash_checks"]
    }
    targets = collections.defaultdict(dict)
    for sample in examples:
        packet = sample["packet"]
        targets[packet["member"]][packet["ordinal"]] = sample
    if len(targets) > MAX_REVIEWED_MEMBERS:
        raise ValueError("Review would read more than the bounded member allowance")
    missing_members = set(targets) - set(expected)
    if missing_members:
        raise ValueError(
            f"Missing prior verified member inventory: {sorted(missing_members)}"
        )

    results = []
    member_scans = []
    with zipfile.ZipFile(archive_path) as zf:
        archive_members = {info.filename for info in zf.infolist()}
        for member in sorted(targets):
            if member not in archive_members:
                raise FileNotFoundError(
                    f"Saved representative member missing from archive: {member}"
                )
            wanted = targets[member]
            if max(wanted) >= MAX_RECORDS_PER_MEMBER:
                raise ValueError(
                    "Saved representative ordinal exceeds per-member review bound"
                )
            stats = {}
            with zf.open(member) as stream:
                for ordinal, (
                    timestamp,
                    captured,
                    original,
                    prefix,
                    linktype,
                ) in enumerate(iter_records(stream, stats), start=1):
                    sample = wanted.get(ordinal)
                    if sample is None:
                        continue
                    packet = sample["packet"]
                    if timestamp != packet["timestamp_ns"]:
                        raise ValueError(
                            f"Timestamp differs for {member} record {ordinal}"
                        )
                    if (
                        captured != packet["captured_length"]
                        or original != packet["original_length"]
                    ):
                        raise ValueError(
                            f"Captured lengths differ for {member} record {ordinal}"
                        )
                    parsed = parse_ntp_packet(prefix, captured, original, linktype)
                    flows = sample["candidate_flows"]
                    quality = sample["candidate_flow_set_quality"]
                    flow = flows[0] if len(flows) == 1 else {}
                    association_quality = (
                        quality[0] if len(quality) == 1 else "AMBIGUOUS"
                    )
                    same_tuple = tuple_matches(flow, packet, parsed) if flow else False
                    witness, witness_reason = publisher_attack_witness(
                        source_label=flow.get("source_label", "UNKNOWN"),
                        flow_association=association_quality,
                        tuple_matches=same_tuple,
                        direction=packet["direction"],
                        packet_destination=parsed.get("destination", ""),
                        protected_destination=TARGET,
                        packet_evidence=parsed,
                    )
                    result = {
                        "sample_class": sample["sample_class"],
                        "interval_id": sample["interval_id"],
                        "group_id": sample["group_id"],
                        "bin_index": sample["bin_index"],
                        "selection": sample["selection"],
                        "member": member,
                        "ordinal": ordinal,
                        "timestamp_ns": timestamp,
                        "flow_row_1based": flow.get("row_1based"),
                        "publisher_flow_annotation": flow.get("source_label"),
                        "flow_set_association": association_quality,
                        "flow_packet_tuple_matches": same_tuple,
                        "direction": packet["direction"],
                        "signature_multiplicity_in_saved_census": sample[
                            "count_in_signature"
                        ],
                        "packet_protocol_evidence": parsed,
                        "publisher_attack_witness": witness,
                        "witness_decision": witness_reason,
                        "clock_mapping": {
                            "raw_flow_timestamp_unchanged": True,
                            "offset_seconds_hypothesis": SCOPED_CLOCK_OFFSET_SECONDS,
                            "scope": "existing two label intervals only; not a universal correction",
                        },
                    }
                    results.append(result)
            inv = expected[member]
            if stats.get("records") != inv["complete_records"]:
                raise ValueError(f"Member record count changed for {member}")
            if stats.get("sha256") != inv["member_sha256"]:
                raise ValueError(f"Member SHA-256 changed for {member}")
            if not stats.get("crc_verified"):
                raise ValueError(f"ZIP CRC was not verified for {member}")
            member_scans.append(
                {
                    "member": member,
                    "records_complete": stats["records"],
                    "sha256_matches_prior_inventory": True,
                    "sha256": stats["sha256"],
                    "zip_crc_verified": stats["crc_verified"],
                    "selected_ordinals": sorted(wanted),
                }
            )
    found = {(row["member"], row["ordinal"]) for row in results}
    requested = {(m, ordinal) for m, records in targets.items() for ordinal in records}
    if found != requested:
        raise ValueError(
            f"Some saved representative records were absent: {sorted(requested - found)}"
        )
    return results, member_scans


def apply_review(labels, sequences, packet_review):
    witnesses = collections.defaultdict(list)
    attack_samples = collections.defaultdict(list)
    for sample in packet_review:
        if sample["sample_class"] != "PUBLISHER_ATTACK_CANDIDATE":
            continue
        key = (sample["interval_id"], sample["group_id"], sample["bin_index"])
        attack_samples[key].append(sample)
        if sample["publisher_attack_witness"]:
            witnesses[key].append(sample)

    for row in labels:
        key = bin_key(row)
        if not row.get("candidate_attack_annotation_present"):
            continue
        row["publisher_attack_annotation"] = "DrDoS_NTP"
        row["publisher_binary_annotation"] = "ATTACK"
        row["flow_association_confidence"] = (
            "CONCORDANT_SCOPED_PACKET_FLOWSET; CONDITIONAL_ON_PLUS_4H_COORDINATE"
        )
        row["protocol_mechanism_evidence"] = "NOT_INSPECTED"
        row["attack_subtype_verified"] = False
        row["capture_health"] = "UNKNOWN"
        row["independent_ground_truth"] = "NOT_ESTABLISHED"
        if witnesses.get(key):
            selected = min(
                witnesses[key],
                key=lambda e: (e["timestamp_ns"], e["member"], e["ordinal"]),
            )
            unresolved_count = max(0, row.get("observed_group_records", 0) - 1)
            row.update(
                label="ATTACK",
                label_valid=True,
                evidence_level="PUBLISHER_ATTACK_MODE7_RESPONSE_SHAPE_AND_FLOWSET_CONCORDANT",
                reason=(
                    "At least one deterministic inbound packet in this current bin has an RFC 9327 Appendix A-compatible "
                    "mode-7 response shape, exact tuple association to a concordant source DrDoS_NTP flow, and scoped time "
                    "correspondence. This is a publisher-derived ATTACK reference label only; request-code semantics, attack "
                    "subtype, malicious intent, and capture completeness are not independently verified."
                ),
                reference_attack_family=None,
                attack_supported_records=1,
                attack_annotation_records_unverified=unresolved_count,
                protocol_mechanism_evidence="NTP_MODE7_RESPONSE_FORMAT_PLAUSIBLE; IMPLEMENTATION_AND_REQUEST_CODE_UNRESOLVED",
                mode7_witness_member=selected["member"],
                mode7_witness_ordinal=selected["ordinal"],
                mode7_witness_flow_row=selected["flow_row_1based"],
                mode7_witness_header=selected["packet_protocol_evidence"]["mode7"],
                witness_ports={
                    "source": selected["packet_protocol_evidence"]["source_port"],
                    "destination": selected["packet_protocol_evidence"][
                        "destination_port"
                    ],
                    "standard_port_123_present": selected["packet_protocol_evidence"][
                        "standard_ntp_port_present"
                    ],
                },
                attack_subtype_verified=False,
                amplification_factor_inferred=False,
            )
            row["unresolved_records"] = (
                {"OTHER_CANDIDATE_ATTACK_RECORDS_NOT_PACKET_REVIEWED": unresolved_count}
                if unresolved_count
                else {}
            )
            row["record_evidence_counts"] = {
                "MODE7_RESPONSE_FORMAT_WITNESS": 1,
                **(
                    {
                        "OTHER_CANDIDATE_ATTACK_RECORDS_NOT_PACKET_REVIEWED": unresolved_count
                    }
                    if unresolved_count
                    else {}
                ),
            }
        elif attack_samples.get(key):
            rejected = [
                sample
                for sample in attack_samples[key]
                if sample["packet_protocol_evidence"].get("format_status") == "INVALID"
            ]
            if rejected:
                row["evidence_level"] = "ATTACK_ANNOTATION_PROTOCOL_SHAPE_CONTRADICTED"
                row["protocol_mechanism_evidence"] = "MODE7_HEADER_SHAPE_CONTRADICTED"
                row["reason"] = (
                    "A deterministic packet associated with the source DrDoS_NTP flow has first-octet mode bits 7 but "
                    "fails RFC 9327 Appendix A field/length checks. The publisher annotation and association are retained "
                    "as evidence, but this current bin remains UNKNOWN; the packet is not relabelled BENIGN."
                )
                row["protocol_counterexample_member"] = rejected[0]["member"]
                row["protocol_counterexample_ordinal"] = rejected[0]["ordinal"]
                row["protocol_counterexample_reason"] = rejected[0][
                    "packet_protocol_evidence"
                ].get("reason")
            else:
                row["protocol_mechanism_evidence"] = (
                    "MODE7_FORMAT_OR_RESPONSE_EVIDENCE_INSUFFICIENT"
                )

    labels_by_key = {bin_key(row): row for row in labels}
    for row in sequences:
        target = labels_by_key[(row["interval_id"], row["group_id"], row["target_bin"])]
        row["target_label"] = target["label"]
        row["target_evidence_level"] = target["evidence_level"]
        row["eligible_current_target"] = bool(target["label_valid"])
    return labels, sequences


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
                row["eligible_current_target"],
            )
        ] += 1
    strata = []
    for interval_id, group_id in sorted({key[:2] for key in bins}):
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
                "eligible_sequence_targets": sum(
                    count
                    for (iid, gid, _label, eligible), count in targets.items()
                    if (iid, gid) == (interval_id, group_id) and eligible
                ),
            }
        )
    return strata


def revise(source_dir, archive_path, output_dir, max_output_bytes):
    started = time.perf_counter()
    source_dir, archive_path, output_dir = map(
        Path, (source_dir, archive_path, output_dir)
    )
    if output_dir.exists():
        raise FileExistsError(f"Refusing to overwrite {output_dir}")
    raw_dir = Path(__file__).resolve().parents[2] / "data" / "raw"
    if output_dir.resolve().is_relative_to(raw_dir.resolve()):
        raise ValueError("Review outputs must stay outside data/raw")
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
    if source_report.get("version") != "lstm-reference-label-pilot-v3.2":
        raise ValueError("Expected immutable v3.2 pilot inputs")
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)

    examples = collect_examples(association)
    packet_review, member_scans = inspect_saved_examples(
        archive_path, association, examples
    )
    labels = read_jsonl(source_dir / "labels.jsonl")
    sequences = read_jsonl(source_dir / "sequence-index.jsonl")
    labels, sequences = apply_review(labels, sequences, packet_review)
    strata = summarize(labels, sequences)
    bin_counts = collections.Counter(row["label"] for row in labels)
    sequence_counts = collections.Counter(
        (row["target_label"], row["eligible_current_target"]) for row in sequences
    )
    candidate_bins = sum(
        row.get("candidate_attack_annotation_present", False) for row in labels
    )
    promoted_bins = sum(
        row["label"] == "ATTACK"
        and row.get("publisher_attack_annotation") == "DrDoS_NTP"
        for row in labels
    )
    contradicted_bins = sum(
        row.get("protocol_mechanism_evidence") == "MODE7_HEADER_SHAPE_CONTRADICTED"
        for row in labels
    )
    attack_examples = [
        row
        for row in packet_review
        if row["sample_class"] == "PUBLISHER_ATTACK_CANDIDATE"
    ]
    witness_examples = [
        row for row in attack_examples if row["publisher_attack_witness"]
    ]
    rejected_mode7 = [
        row
        for row in attack_examples
        if row["packet_protocol_evidence"].get("ntp_mode") == 7
        and row["packet_protocol_evidence"].get("format_status") == "INVALID"
    ]

    output_dir.mkdir(parents=True)
    shutil.copyfile(source_dir / "features.jsonl", output_dir / "features.jsonl")
    shutil.copyfile(
        source_dir / "association-census.json", output_dir / "association-census.json"
    )
    write_jsonl(output_dir / "labels.jsonl", labels)
    write_jsonl(output_dir / "sequence-index.jsonl", sequences)
    output_hashes = {
        name: sha256(output_dir / name)
        for name in (
            "features.jsonl",
            "labels.jsonl",
            "sequence-index.jsonl",
            "association-census.json",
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

    audit = {
        "version": "lstm-ntp-mode7-payload-review-v1",
        "references": {
            "rfc9327_appendix_a": MODE7_REFERENCE,
            "ntpdc_uses_mode7": NTPDC_REFERENCE,
            "monlist_security_notice": MONLIST_REFERENCE,
        },
        "policy_axes": {
            "publisher_binary_annotation": "The CIC flow row label is retained as publisher-derived ATTACK/BENIGN annotation, not independent truth.",
            "packet_flow_association": "Requires exact packet tuple and a saved CONCORDANT flow-set result, conditional on the scoped +14400s timestamp coordinate.",
            "protocol_mechanism": "Mode 4 or structurally plausible RFC 9327 Appendix A mode-7 response can support a reference witness only with the other axes; mode alone never labels traffic.",
            "capture_health": "UNKNOWN; packet loss/completeness are not established by CRC or flow-set concordance.",
        },
        "source_archive_sha256_from_prior_inventory": source_manifest["source"][
            "source_packet_archive_sha256"
        ],
        "source_v3_2_input_hashes_sha256": source_hashes,
        "member_scans": member_scans,
        "samples_inspected": packet_review,
        "sample_summary": {
            "all_saved_attack_representative_records": len(attack_examples),
            "mode7_response_shape_and_flow_witness_records": len(witness_examples),
            "invalid_mode7_shape_counterexamples": len(rejected_mode7),
            "source_benign_udp_counterexamples": sum(
                row["sample_class"] == "SOURCE_BENIGN_COUNTEREXAMPLE"
                for row in packet_review
            ),
            "attack_witness_bins": sorted(
                {
                    (row["interval_id"], row["group_id"], row["bin_index"])
                    for row in witness_examples
                }
            ),
        },
        "interpretation": {
            "request_code_semantics": "Unresolved: RFC 9327 specifies these codes as implementation-specific; the matching NTP daemon implementation/version is unavailable.",
            "monlist_claim": False,
            "amplification_factor_inferred": False,
            "nonstandard_ports": "All sampled positive mode-7 response witnesses use source ports 634/657/660 and destination ephemeral ports; port 123 is absent. Ports are recorded, not treated as a hard protocol exclusion.",
            "tcp80_warning": "Preserved: DrDoS_NTP annotations on TCP/80 include HTTP GET/response samples and remain excluded/UNKNOWN.",
            "scoped_clock_mapping": "+14400 seconds is used only for these already audited flow/capture intervals; it is not a global timezone or capture identity correction.",
        },
    }
    (output_dir / "ntp-mode7-review.json").write_text(
        json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    manifest = {
        "version": VERSION,
        "source_version": "lstm-reference-label-pilot-v3.2",
        "target": "publisher-derived attack activity directed to 192.168.50.1 in the current 50 ms bin",
        "scope": source_manifest["scopes"],
        "groups": source_manifest["groups"],
        "independent_ground_truth": "NOT_ESTABLISHED",
        "capture_health": "UNKNOWN",
        "observation_coverage": "UNKNOWN",
        "raw_timestamps_changed": False,
        "feature_rows_changed": False,
        "train_validation_test_assignments": None,
        "source": {
            "v3_2_artifact_directory": str(source_dir),
            "v3_2_artifact_sha256": source_hashes,
            "packet_archive_sha256_from_prior_inventory": source_manifest["source"][
                "source_packet_archive_sha256"
            ],
            "flow_member": source_manifest["source"]["flow_member"],
            "flow_member_sha256": source_manifest["source"]["flow_member_sha256"],
        },
        "label_policy": {
            "ATTACK": "Publisher DrDoS_NTP binary annotation plus exact tuple, inbound protected-group direction, saved CONCORDANT flow-set association, and either plausible NTPv4 mode-4 shape or successful RFC 9327 Appendix A mode-7 response shape. The label is a publisher-derived reference, not independent ground truth; subtype/mechanism are separate and may remain unresolved.",
            "BENIGN": "Existing v3.2 complete-group-accounted source-BENIGN rule, unchanged.",
            "UNKNOWN": "Empty, conflicting, unsupported, not-inspected, or protocol-shape-contradicted bins. A contradicted DrDoS_NTP annotation does not become BENIGN.",
            "mode7_request_code": "Do not map implementation/request code to monlist or another attack operation without the matching pinned daemon implementation.",
            "mode7_ports": "Record nonstandard ports; do not infer an amplification factor from victim-side packets alone.",
            "tcp80_DrDoS_NTP": "Remain excluded/UNKNOWN; source-family annotation conflicts with observed TCP/80 and HTTP examples.",
        },
        "review_artifact": "ntp-mode7-review.json",
        "counts": {
            "bins_by_label": {
                name: bin_counts[name] for name in ("BENIGN", "ATTACK", "UNKNOWN")
            },
            "candidate_publisher_attack_bins": candidate_bins,
            "promoted_reference_attack_bins": promoted_bins,
            "protocol_contradicted_candidate_bins": contradicted_bins,
            "eligible_known_target_sequences": sum(
                count
                for (label, eligible), count in sequence_counts.items()
                if eligible and label in {"BENIGN", "ATTACK"}
            ),
            "sequences_total": len(sequences),
            "sequences_by_label_and_eligibility": {
                f"{label}|eligible={eligible}": count
                for (label, eligible), count in sorted(sequence_counts.items())
            },
            "strata": strata,
        },
        "split_assignments": None,
        "train_run": False,
        "feature_order_unchanged": True,
        "association_census_unchanged": True,
        "output_hashes_sha256": output_hashes,
        "output_limit_bytes": max_output_bytes,
    }
    (output_dir / "label-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    report = {
        "version": VERSION,
        "type": "selective publisher-reference relabeling after bounded NTP mode-7 format review; not independent ground truth or a trained detector",
        "bins_by_label": manifest["counts"]["bins_by_label"],
        "candidate_publisher_attack_bins": candidate_bins,
        "promoted_reference_attack_bins": promoted_bins,
        "protocol_contradicted_candidate_bins": contradicted_bins,
        "unreviewed_candidate_attack_bins_left_unknown": candidate_bins
        - promoted_bins
        - contradicted_bins,
        "sequences_total": len(sequences),
        "eligible_known_target_sequences": manifest["counts"][
            "eligible_known_target_sequences"
        ],
        "strata": strata,
        "member_scans": member_scans,
        "sample_summary": audit["sample_summary"],
        "feature_order_unchanged": True,
        "source_v3_2_inputs_unchanged": all(
            sha256(source_dir / name) == digest
            for name, digest in source_hashes.items()
        ),
        "train_run": False,
        "split_assignments": None,
        "runtime_seconds": time.perf_counter() - started,
        "capture_health": "UNKNOWN",
        "independent_ground_truth": "NOT_ESTABLISHED",
    }
    (output_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    size = sum(path.stat().st_size for path in output_dir.iterdir() if path.is_file())
    if size > max_output_bytes:
        raise RuntimeError(f"Output budget exceeded: {size} > {max_output_bytes}")
    manifest["output_bytes"] = size
    (output_dir / "label-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    size = sum(path.stat().st_size for path in output_dir.iterdir() if path.is_file())
    if size > max_output_bytes:
        raise RuntimeError(
            f"Output budget exceeded after manifest update: {size} > {max_output_bytes}"
        )
    print(json.dumps({**report, "output_bytes": size}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--pcap-archive", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if not 1_048_576 <= args.max_output_bytes <= 32 * 1024 * 1024:
        parser.error("Output capacity must be between 1 MiB and 32 MiB")
    revise(args.source_dir, args.pcap_archive, args.output_dir, args.max_output_bytes)


if __name__ == "__main__":
    main()
