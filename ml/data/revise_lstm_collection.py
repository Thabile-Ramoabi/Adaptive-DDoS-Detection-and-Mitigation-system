"""Version-2 recorded-trace view: separate inactivity, missing data and labels."""

import argparse
import collections
import itertools
import json
import shutil
from pathlib import Path

try:
    from data.build_lstm_bins import Budget, sha256
except ModuleNotFoundError:
    from build_lstm_bins import Budget, sha256

LABELS = {"ATTACK", "BENIGN", "UNKNOWN"}
BREAK_TYPES = {
    "DOCUMENTED_MISSING",
    "DOCUMENTED_CORRUPT",
    "INCOMPATIBLE_BOUNDARY",
    "UNRESOLVED_ORDERING",
}


def label_current_bin(group, start, end, entries):
    relevant = [
        entry
        for entry in entries
        if entry["group_id"] == group
        and entry["start_ns"] < end
        and entry["end_ns_exclusive"] > start
    ]
    if not relevant:
        return "UNKNOWN", False, "No reviewed current-bin evidence", []
    approved = [
        e
        for e in relevant
        if e["label"] != "UNKNOWN" and e["review_status"] == "APPROVED"
    ]
    if len({entry["label"] for entry in approved}) > 1:
        return "UNKNOWN", False, "Conflicting reviewed current-bin assertions", []
    complete = [
        e for e in approved if e["start_ns"] <= start and e["end_ns_exclusive"] >= end
    ]
    if not complete:
        return (
            "UNKNOWN",
            False,
            "Evidence unresolved or does not cover the complete current bin",
            [],
        )
    if any(e["label"] == "UNKNOWN" for e in relevant):
        return "UNKNOWN", False, "Unresolved evidence overlaps current bin", []
    return (
        complete[0]["label"],
        True,
        complete[0]["confidence"],
        sorted({reference for e in complete for reference in e["evidence_refs"]}),
    )


def validate_manifest(manifest, base):
    source_ids = set()
    for source in manifest["sources"]:
        if source["id"] in source_ids:
            raise ValueError("Duplicate evidence ID")
        source_ids.add(source["id"])
        path = Path(source["path"])
        if not path.is_absolute():
            path = base / path
        if sha256(path) != source["sha256"]:
            raise ValueError("Label evidence hash mismatch")
    for entry in manifest["entries"]:
        if (
            entry["label"] not in LABELS
            or entry["end_ns_exclusive"] <= entry["start_ns"]
        ):
            raise ValueError("Invalid label interval/vocabulary")
        if (
            not entry["derivation"]
            or not entry["confidence"]
            or not set(entry["evidence_refs"]) <= source_ids
        ):
            raise ValueError("Missing/invalid label evidence or derivation")
        if entry["label"] != "UNKNOWN" and (
            entry["review_status"] != "APPROVED" or not entry["evidence_refs"]
        ):
            raise ValueError(
                "Positive/BENIGN assertions require explicit evidence-backed review"
            )


def sequence_rows(rows, length, breaks):
    for index in range(max(0, len(rows) - length + 1)):
        window = rows[index : index + length]
        width = window[0]["end_ns_exclusive"] - window[0]["start_ns"]
        if width <= 0 or any(
            row["end_ns_exclusive"] - row["start_ns"] != width for row in window
        ):
            continue
        if len({row["group_id"] for row in window}) != 1:
            continue
        if any(
            left["end_ns_exclusive"] != right["start_ns"]
            for left, right in itertools.pairwise(window)
        ):
            continue
        if any(row["capture_edge_uncertain"] for row in window):
            continue
        first, last = window[0]["start_ns"], window[-1]["end_ns_exclusive"]
        if any(
            segment["start_ns"] < last and segment["end_ns_exclusive"] > first
            for segment in breaks
        ):
            continue
        # Historical attack labels never replace the label of this final/current bin.
        yield index, window[-1]


def validate_chronological_blocks(blocks, purge_ns):
    ordered = sorted(blocks, key=lambda block: block["start_ns"])
    for left, right in itertools.pairwise(ordered):
        if right["start_ns"] - left["end_ns_exclusive"] < purge_ns:
            raise ValueError(
                "Chronological blocks overlap or lack required history purge"
            )
    return ordered


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prototype-dir", type=Path, required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--capture-breaks", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if not 65536 <= args.max_output_bytes <= 8 * 1024 * 1024:
        parser.error("Revision output cap must be 64 KiB..8 MiB")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    budget = Budget(args.output_dir, args.max_output_bytes)
    source_files = {
        p.name: sha256(p) for p in sorted(args.prototype_dir.iterdir()) if p.is_file()
    }
    plan = json.loads((args.prototype_dir / "export-plan.json").read_text())
    original_report = json.loads((args.prototype_dir / "report.json").read_text())
    manifest = json.loads(args.labels.read_text())
    validate_manifest(manifest, args.labels.parent)
    breaks_manifest = json.loads(args.capture_breaks.read_text())
    if breaks_manifest["archive_sha256"] != plan["archive_sha256"]:
        raise ValueError("Break manifest references different capture")
    for segment in breaks_manifest["segments"]:
        if (
            segment["type"] not in BREAK_TYPES
            or not segment.get("evidence")
            or not segment.get("evidence_sha256")
            or segment["end_ns_exclusive"] <= segment["start_ns"]
        ):
            raise ValueError(
                "Documented break needs a type, interval and evidence/hash"
            )
    if (
        original_report["timestamp_reversals"]
        or original_report["cross_member_overlaps"]
    ):
        raise ValueError("Source prototype ordering unresolved; revision refused")
    rows = [
        json.loads(line)
        for line in (args.prototype_dir / "bins.jsonl").read_text().splitlines()
    ]
    if len(rows) > 10_000:
        raise ValueError("Revision row budget exceeded")
    grouped = collections.defaultdict(list)
    coverage = collections.defaultdict(collections.Counter)
    for row_index, original in enumerate(rows):
        row = dict(original)
        row["source_row_index"] = row_index
        row["observed_inactivity_over_threshold"] = row.pop("observed_gap_uncertain")
        row["collection_health"] = "UNKNOWN"
        row["documented_capture_break"] = any(
            segment["start_ns"] < row["end_ns_exclusive"]
            and segment["end_ns_exclusive"] > row["start_ns"]
            for segment in breaks_manifest["segments"]
        )
        label, valid, confidence, refs = label_current_bin(
            row["group_id"],
            row["start_ns"],
            row["end_ns_exclusive"],
            manifest["entries"],
        )
        row.update(
            label=label,
            label_valid=valid,
            label_confidence=confidence,
            label_evidence_refs=refs,
            observation_coverage="UNKNOWN",
            view_version="recorded-trace-v2",
        )
        grouped[row["group_id"]].append(row)
        coverage[row["group_id"]][label] += 1
    budget.file(
        "provenance.json",
        {
            "version": "recorded-trace-v2",
            "source_prototype": str(args.prototype_dir.resolve()),
            "source_file_sha256": source_files,
            "feature_order": plan["feature_order"],
            "features_changed": False,
            "labels_manifest_sha256": sha256(args.labels),
            "capture_breaks_sha256": sha256(args.capture_breaks),
            "gap_policy": "Observed record inactivity retained; exclude only documented missing/corrupt, incompatible or ordering breaks and source edges. Health stays UNKNOWN.",
            "target": manifest["target"],
            "temporal_inputs": "40 past/current bins ending at target bin; no future bins",
            "disk_before": shutil.disk_usage(args.output_dir)._asdict(),
        },
    )
    budget.file("labels-manifest.json", manifest)
    budget.file("capture-breaks.json", breaks_manifest)
    counts = {}
    with (
        (args.output_dir / "bins.jsonl").open("xb") as bins_file,
        (args.output_dir / "sequences.jsonl").open("xb") as sequences_file,
    ):
        for group, group_rows in grouped.items():
            for row in group_rows:
                budget.write(bins_file, row)
            n = 0
            for index, current in sequence_rows(
                group_rows, plan["sequence_bins"], breaks_manifest["segments"]
            ):
                budget.write(
                    sequences_file,
                    {
                        "group_id": group,
                        "row_start": group_rows[index]["source_row_index"],
                        "row_count": plan["sequence_bins"],
                        "start_bin": group_rows[index]["bin_index"],
                        "end_bin_exclusive": current["bin_index"] + 1,
                        "target_bin": current["bin_index"],
                        "target_start_ns": current["start_ns"],
                        "target_end_ns_exclusive": current["end_ns_exclusive"],
                        "label": current["label"],
                        "label_valid": current["label_valid"],
                        "collection_health": "UNKNOWN",
                        "supervised_target_available": current["label_valid"],
                        "split": None,
                    },
                )
                n += 1
            counts[group] = n
    for name, expected in source_files.items():
        if sha256(args.prototype_dir / name) != expected:
            raise ValueError("Original prototype changed")
    report = {
        "version": "recorded-trace-v2",
        "sequence_counts": counts,
        "original_conservative_counts": original_report["sequence_counts"],
        "bin_label_counts": {
            group: {label: value[label] for label in sorted(LABELS)}
            for group, value in coverage.items()
        },
        "bin_count": len(rows),
        "documented_break_count": len(breaks_manifest["segments"]),
        "collection_health": "UNKNOWN",
        "original_prototype_preserved": True,
        "no_splits_or_training": True,
        "disk_after": shutil.disk_usage(args.output_dir)._asdict(),
        "output_bytes_before_report": budget.used,
        "output_cap_bytes": args.max_output_bytes,
    }
    budget.file("report.json", report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
