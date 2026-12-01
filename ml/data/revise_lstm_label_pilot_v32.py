"""Conservatively revise v3.1 NTP labels after protocol-semantics review.

This reuses the complete v3.1 record census and unchanged feature rows. It does
not rescan captures, assign train/validation/test partitions, or train a model.
"""

import argparse
import collections
import hashlib
import json
import shutil
from pathlib import Path

ATTACK_REVIEW_REASON = (
    "The source flow annotation and flow-set concordance remain evidence, but "
    "the retained packet examples use NTP mode 7. RFC 1305 reserves mode 7 for "
    "private use and permits arbitrary following payload; this capture has no "
    "implementation-specific mode-7 format. The complete v3.1 census did not "
    "persist a per-packet mode histogram, so no candidate attack bin can be "
    "promoted from the saved evidence alone. Keep the current-bin target UNKNOWN."
)
NTP_MODE7_REFERENCE = "https://www.rfc-editor.org/rfc/rfc1305"
NTP_V4_REFERENCE = "https://www.rfc-editor.org/rfc/rfc5905"
OFFICIAL_DATASET_REFERENCE = "https://www.unb.ca/cic/datasets/ddos-2019.html"
SCOPES = (
    {
        "interval_id": "early-source-benign-candidate",
        "start_iso": "2018-12-01T13:17:11Z",
        "end_exclusive_iso": "2018-12-01T13:18:41Z",
        "bin_width_ms": 50,
        "bin_count_per_group": 1800,
    },
    {
        "interval_id": "inspected-prototype-minute",
        "start_iso": "2018-12-01T14:35:30Z",
        "end_exclusive_iso": "2018-12-01T14:36:30Z",
        "bin_width_ms": 50,
        "bin_count_per_group": 1200,
    },
)
GROUPS = (
    {
        "group_id": "protected-50-1-tcp-any",
        "protected_destination": "192.168.50.1",
        "protocol": 6,
        "service_ports": "ANY",
        "directions": ["inbound", "outbound"],
    },
    {
        "group_id": "protected-50-1-udp-any",
        "protected_destination": "192.168.50.1",
        "protocol": 17,
        "service_ports": "ANY",
        "directions": ["inbound", "outbound"],
    },
)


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


def summarize(labels, sequences):
    bins = collections.Counter()
    bins_by_level = collections.Counter()
    seq = collections.Counter()
    for row in labels:
        bins[(row["interval_id"], row["group_id"], row["label"])] += 1
        bins_by_level[
            (
                row["interval_id"],
                row["group_id"],
                row["label"],
                row["evidence_level"],
            )
        ] += 1
    for row in sequences:
        seq[
            (
                row["interval_id"],
                row["group_id"],
                row["target_label"],
                row["target_evidence_level"],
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
                "bins": {
                    label: bins[(interval_id, group_id, label)]
                    for label in ("BENIGN", "ATTACK", "UNKNOWN")
                },
                "bins_by_evidence_level": {
                    f"{label}|{level}": count
                    for (iid, gid, label, level), count in sorted(bins_by_level.items())
                    if (iid, gid) == (interval_id, group_id)
                },
                "sequence_count": sum(
                    count
                    for (iid, gid, _, _, _), count in seq.items()
                    if (iid, gid) == (interval_id, group_id)
                ),
                "eligible_sequence_count": sum(
                    count
                    for (iid, gid, _, _, eligible), count in seq.items()
                    if (iid, gid) == (interval_id, group_id) and eligible
                ),
                "eligible_sequences_by_label_and_evidence_level": {
                    f"{label}|{level}": count
                    for (iid, gid, label, level, eligible), count in sorted(seq.items())
                    if (iid, gid) == (interval_id, group_id) and eligible
                },
            }
        )
    return strata


def revise(source_dir, output_dir, max_output_bytes):
    source_dir, output_dir = Path(source_dir), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError(f"Refusing to overwrite {output_dir}")
    raw_dir = Path(__file__).resolve().parents[2] / "data" / "raw"
    if output_dir.resolve().is_relative_to(raw_dir.resolve()):
        raise ValueError("Label revision outputs must stay outside data/raw")
    required = (
        "features.jsonl",
        "labels.jsonl",
        "sequence-index.jsonl",
        "association-census.json",
        "label-manifest.json",
        "report.json",
    )
    if any(not (source_dir / name).is_file() for name in required):
        raise FileNotFoundError("Input is not a complete v3.1 pilot directory")
    input_hashes = {name: sha256(source_dir / name) for name in required}
    report = json.loads((source_dir / "report.json").read_text(encoding="utf-8"))
    association = json.loads(
        (source_dir / "association-census.json").read_text(encoding="utf-8")
    )
    if report.get("version") != "lstm-reference-label-pilot-v3.1":
        raise ValueError("Expected the immutable v3.1 census report")
    positive_examples = [
        sample
        for example in association["representative_evidence"]
        if example["label"] == "ATTACK"
        for sample in example["record_examples"]
    ]
    if not positive_examples or any(
        sample["packet"]["detail"].get("ntp_mode") != 7 for sample in positive_examples
    ):
        raise ValueError("Saved deterministic attack examples do not match review")

    features = read_jsonl(source_dir / "features.jsonl")
    labels = read_jsonl(source_dir / "labels.jsonl")
    sequences = read_jsonl(source_dir / "sequence-index.jsonl")
    if len(features) != len(labels):
        raise ValueError("Feature and label row counts differ")
    label_by_key = {
        (row["interval_id"], row["group_id"], row["bin_index"]): row for row in labels
    }
    revised_bins = 0
    candidate_attack_records = 0
    for row in labels:
        if row["label"] != "ATTACK":
            continue
        candidate_attack_records += row.get("attack_supported_records", 0)
        row["candidate_attack_annotation_present"] = True
        row["candidate_reference_attack_family"] = row.get(
            "reference_attack_family", "DrDoS_NTP"
        )
        row["candidate_attack_evidence_flow_ids"] = list(
            row.get("evidence_flow_ids", [])
        )
        row["candidate_attack_association_evidence_counts"] = dict(
            row.get("record_evidence_counts", {})
        )
        row["attack_annotation_records_unverified"] = row.get(
            "attack_supported_records", 0
        )
        row["attack_supported_records"] = 0
        row["label"] = "UNKNOWN"
        row["label_valid"] = False
        row["evidence_level"] = "ATTACK_ANNOTATION_PACKET_SEMANTICS_UNRESOLVED"
        row["reason"] = ATTACK_REVIEW_REASON
        row["reference_attack_family"] = None
        unresolved = dict(row.get("unresolved_records", {}))
        if row["attack_annotation_records_unverified"]:
            unresolved["ATTACK_ANNOTATION_PACKET_SEMANTICS_UNRESOLVED"] = row[
                "attack_annotation_records_unverified"
            ]
        row["unresolved_records"] = unresolved
        row["record_evidence_counts"] = {
            "ATTACK_ANNOTATION_PACKET_SEMANTICS_UNRESOLVED": row.get(
                "attack_annotation_records_unverified", 0
            )
        }
        revised_bins += 1

    sequence_eligible = 0
    for row in sequences:
        key = (row["interval_id"], row["group_id"], row["target_bin"])
        current = label_by_key[key]
        row["target_label"] = current["label"]
        row["target_evidence_level"] = current["evidence_level"]
        row["eligible_current_target"] = bool(current["label_valid"])
        sequence_eligible += row["eligible_current_target"]
    strata = summarize(labels, sequences)
    bin_counts = collections.Counter(row["label"] for row in labels)
    evidence_counts = collections.Counter(row["evidence_level"] for row in labels)
    sequence_counts = collections.Counter(
        (row["target_label"], row["eligible_current_target"]) for row in sequences
    )

    output_dir.mkdir(parents=True)
    shutil.copyfile(source_dir / "features.jsonl", output_dir / "features.jsonl")
    shutil.copyfile(
        source_dir / "association-census.json", output_dir / "association-census.json"
    )
    write_jsonl(output_dir / "labels.jsonl", labels)
    write_jsonl(output_dir / "sequence-index.jsonl", sequences)
    inputs_unchanged = all(
        sha256(source_dir / name) == digest for name, digest in input_hashes.items()
    )
    if not inputs_unchanged:
        raise RuntimeError("Source v3.1 artifact changed during revision")
    output_hashes = {
        name: sha256(output_dir / name)
        for name in (
            "features.jsonl",
            "labels.jsonl",
            "sequence-index.jsonl",
            "association-census.json",
        )
    }
    if output_hashes["features.jsonl"] != input_hashes["features.jsonl"]:
        raise RuntimeError("Feature rows changed during label-only revision")
    if (
        output_hashes["association-census.json"]
        != input_hashes["association-census.json"]
    ):
        raise RuntimeError("Association census changed during label-only revision")

    manifest = {
        "version": "lstm-reference-label-pilot-v3.2",
        "target": "reference-derived attack activity directed to 192.168.50.1 during current 50ms bin",
        "scopes": list(SCOPES),
        "groups": list(GROUPS),
        "independent_ground_truth": "NOT_ESTABLISHED",
        "collection_health": "UNKNOWN",
        "observation_coverage": "UNKNOWN",
        "raw_timestamps_changed": False,
        "feature_rows_changed": False,
        "train_validation_test_assignments": None,
        "source": {
            "v3_1_artifact_directory": str(source_dir),
            "source_artifact_sha256": input_hashes,
            "source_packet_archive_sha256": report["source_archives"]["packet_sha256"],
            "source_flow_archive_sha256": report["source_archives"][
                "flow_archive_sha256"
            ],
            "flow_member": report["source_archives"]["flow_member"],
            "flow_member_sha256": report["source_archives"]["flow_member_sha256"],
        },
        "annotation_and_protocol_references": {
            "official_dataset_description": OFFICIAL_DATASET_REFERENCE,
            "rfc_1305_ntpv3_mode_7_private_use": NTP_MODE7_REFERENCE,
            "rfc_5905_ntpv4_mode_definitions": NTP_V4_REFERENCE,
        },
        "label_policy": {
            "ATTACK": "Require concordant source DrDoS_NTP association, inbound UDP, and captured packet behavior interpretable as standard NTP server mode 4; a mode 7 first octet alone is insufficient. A nonstandard port remains explicitly flagged.",
            "BENIGN": "Retain only nonempty bins where every configured-group record is accounted by flow-set-concordant source BENIGN annotations, with no conflict or relevant unresolved record.",
            "UNKNOWN": "Empty bins, conflicting or incomplete evidence, and source attack annotations whose packet semantics cannot be verified.",
            "v3_1_positive_review": "The retained deterministic first/middle/last examples for every v3.1 ATTACK stratum use mode 7. RFC 1305 reserves mode 7 for private use and permits arbitrary following packet content. The saved full census has no per-packet mode histogram or capture-specific private-mode definition. Therefore all v3.1 ATTACK bins are conservatively UNKNOWN in this revision; this does not assert that no mode-4 packet existed, only that the saved evidence cannot establish one for each bin.",
            "candidate_attack_annotation_bins_downgraded": revised_bins,
            "candidate_attack_associated_records_unverified": candidate_attack_records,
            "TCP_80_DrDoS_NTP": "Excluded from attack transfer because source family annotation is DrDoS_NTP while observed transport is TCP/80 and sampled payloads include HTTP methods/responses; those records remain UNKNOWN.",
        },
        "clock_policy": report["clock_policy"],
        "candidate_attack_deterministic_examples": len(positive_examples),
        "counts": {
            "bins_by_label": {
                label: bin_counts[label] for label in ("BENIGN", "ATTACK", "UNKNOWN")
            },
            "bins_by_evidence_level": dict(evidence_counts),
            "sequences_total": len(sequences),
            "sequences_by_target_label_and_eligibility": {
                f"{label}|eligible={eligible}": count
                for (label, eligible), count in sorted(sequence_counts.items())
            },
            "eligible_known_target_sequences": sequence_eligible,
            "strata": strata,
        },
        "limitations": [
            "These are source-reference labels, not independently verified ground truth.",
            "Only the NTP source flow member was used for the bounded local intervals; unmatched or unsupported packets remain UNKNOWN.",
            "The v3.1 complete capture census collapsed packets by tuple/flow-set signatures and did not persist full per-record NTP mode counts; this revision cannot recover that omitted detail without another capture scan.",
            "Official CIC documentation describes NTP as a second-day attack and identifies 192.168.50.4 as the second-day server, while this selected local group is 192.168.50.1. The local source timestamp correspondence and scenario-day identity are not independently resolved, adding context ambiguity to NTP annotations.",
            "Collection health and completeness remain UNKNOWN; CRC and flow count/time concordance do not prove no packet loss.",
            "Overlapping 40-bin sequences are correlated examples, not independent sessions. No split or training was performed.",
            "The v3.1 and all earlier prototype/tree-model artifacts remain unchanged.",
        ],
        "source_inputs_unchanged": inputs_unchanged,
        "output_hashes_sha256": output_hashes,
        "max_output_bytes": max_output_bytes,
    }
    (output_dir / "label-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    report_v32 = {
        "version": "lstm-reference-label-pilot-v3.2",
        "type": "label-semantics revision over preserved v3.1 complete census; not independent ground truth or a trained detector",
        "source_v3_1_report": str(source_dir / "report.json"),
        "label_manifest": "label-manifest.json",
        "feature_order_unchanged": True,
        "association_census_unchanged": True,
        "bins_by_label": {
            label: bin_counts[label] for label in ("BENIGN", "ATTACK", "UNKNOWN")
        },
        "strata": strata,
        "candidate_attack_bins_downgraded_to_unknown": revised_bins,
        "candidate_attack_associated_records_unverified": candidate_attack_records,
        "sequences_total": len(sequences),
        "eligible_known_target_sequences": sequence_eligible,
        "overlapping_sequences_are_correlated": True,
        "split_assignments": None,
        "train_run": False,
        "source_inputs_unchanged": inputs_unchanged,
    }
    (output_dir / "report.json").write_text(
        json.dumps(report_v32, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    manifest_path = output_dir / "label-manifest.json"
    for _ in range(3):
        size = sum(
            path.stat().st_size for path in output_dir.iterdir() if path.is_file()
        )
        if size > max_output_bytes:
            raise RuntimeError(f"Output budget exceeded: {size} > {max_output_bytes}")
        if manifest.get("output_bytes") == size:
            break
        manifest["output_bytes"] = size
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    else:
        raise RuntimeError("Output size did not stabilize after manifest update")
    size = sum(path.stat().st_size for path in output_dir.iterdir() if path.is_file())
    if size != manifest["output_bytes"] or size > max_output_bytes:
        raise RuntimeError("Final output size check failed")
    print(json.dumps({**report_v32, "output_bytes": size}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if not 1_048_576 <= args.max_output_bytes <= 32 * 1024 * 1024:
        parser.error("Output capacity must be between 1 MiB and 32 MiB")
    revise(args.source_dir, args.output_dir, args.max_output_bytes)


if __name__ == "__main__":
    main()
