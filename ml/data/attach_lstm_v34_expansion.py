"""Attach unchanged v3.4 references to an expanded, same-source bin export.

Only the exact already-reviewed 60-second interval inherits v3.4 labels. All
surrounding bins remain UNKNOWN; this command does not extend its clock map.
"""

import argparse
import collections
import json
import time
from pathlib import Path

try:
    from data.build_lstm_bins import Budget, sha256
except ModuleNotFoundError:
    try:
        from build_lstm_bins import Budget, sha256
    except ModuleNotFoundError:
        from ml.data.build_lstm_bins import Budget, sha256

CORE_START_NS = 1_543_674_930_000_000_000  # 2018-12-01T14:35:30Z
CORE_END_NS = 1_543_674_990_000_000_000  # 2018-12-01T14:36:30Z
WIDTH_NS = 50_000_000
SEQUENCE_BINS = 40
V34_VERSION = "lstm-reference-label-pilot-v3.4"
LABELS = {"ATTACK", "BENIGN", "UNKNOWN"}


def read_jsonl(path):
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON at {path}:{line_number}") from exc


def contiguous_episodes(rows, value):
    episodes, current = [], []
    prior_end = None
    for row in rows:
        if row["label"] == value and (
            prior_end is None or row["start_ns"] == prior_end
        ):
            current.append(row)
        else:
            if current:
                episodes.append(current)
            current = [row] if row["label"] == value else []
        prior_end = row["end_ns_exclusive"]
    if current:
        episodes.append(current)
    return episodes


def resolve_reference_label(group, start_ns, central_labels):
    """Return an exact v3.4 row only inside the already reviewed interval."""
    if not CORE_START_NS <= start_ns < CORE_END_NS:
        return None
    row = central_labels.get((group, start_ns))
    if row is None:
        raise ValueError("v3.4 review does not cover this central-minute bin")
    return row


def copied_label_fields(label_row):
    if label_row is None:
        return {
            "label": "UNKNOWN",
            "evidence_level": "NO_REVIEWED_V3_4_EVIDENCE_OUTSIDE_CORE_INTERVAL",
            "reason": "The scoped v3.4 label review covers only 2018-12-01T14:35:30Z through 14:36:30Z; no clock-map extension was made.",
            "label_valid": False,
            "label_evidence_refs": [],
            "reference_attack_family": None,
        }
    result = dict(label_row)
    result["source_v3_4_row_index"] = label_row.get("row_index")
    result["label_evidence_refs"] = label_row.get("evidence_flow_ids", [])
    return result


def run(args):
    started = time.perf_counter()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    export_plan = json.loads((args.export_dir / "export-plan.json").read_text())
    export_report = json.loads((args.export_dir / "report.json").read_text())
    v34_manifest = json.loads((args.v34_dir / "label-manifest.json").read_text())
    if v34_manifest.get("version") != V34_VERSION:
        raise ValueError("Expected the frozen v3.4 label manifest")
    if (
        export_plan["archive_sha256"]
        != v34_manifest["source_packet_archive_sha256_from_prior_inventory"]
    ):
        raise ValueError(
            "Expanded export and v3.4 references use different PCAP archives"
        )
    if (
        export_plan["bin_width_ns"] != WIDTH_NS
        or export_plan["sequence_bins"] != SEQUENCE_BINS
    ):
        raise ValueError(
            "Bin width/sequence length differs from the reference contract"
        )
    if export_report["timestamp_reversals"] or export_report["cross_member_overlaps"]:
        raise ValueError("Expanded export ordering is unresolved")
    if not export_report["selected_members_scanned_to_eof"]:
        raise ValueError("Selected PCAP members were not read through EOF")

    central_features = {}
    for row in read_jsonl(args.v34_dir / "features.jsonl"):
        if CORE_START_NS <= row["start_ns"] < CORE_END_NS:
            key = row["group_id"], row["start_ns"]
            if key in central_features:
                raise ValueError("Duplicate v3.4 feature key")
            central_features[key] = row
    central_labels = {}
    for row in read_jsonl(args.v34_dir / "labels.jsonl"):
        if CORE_START_NS <= row["start_ns"] < CORE_END_NS:
            key = row["group_id"], row["start_ns"]
            if key in central_labels:
                raise ValueError("Duplicate v3.4 label key")
            if row["label"] not in LABELS:
                raise ValueError("Unknown v3.4 label vocabulary")
            central_labels[key] = row

    group_order = [group["id"] for group in export_plan["groups"]]
    width = export_plan["bin_width_ns"]
    bins_per_group = export_plan["bin_count_per_group"]
    raw_rows = list(read_jsonl(args.export_dir / "bins.jsonl"))
    if len(raw_rows) != bins_per_group * len(group_order):
        raise ValueError("Expanded bin row count differs from the export plan")
    rows_by_group = {group: [] for group in group_order}
    seen = set()
    for position, raw in enumerate(raw_rows):
        group = raw["group_id"]
        if group not in rows_by_group:
            raise ValueError("Unexpected group in expanded export")
        if raw["end_ns_exclusive"] - raw["start_ns"] != width:
            raise ValueError("Expanded bins do not have the declared width")
        key = group, raw["start_ns"]
        if key in seen:
            raise ValueError("Duplicate expanded bin")
        seen.add(key)
        label_row = resolve_reference_label(group, raw["start_ns"], central_labels)
        if label_row is not None:
            reference_feature = central_features.get(key)
            if reference_feature is None:
                raise ValueError("v3.4 central minute does not cover an expanded bin")
            if (
                raw["features"] != reference_feature["features"]
                or raw["computable"] != reference_feature["computable"]
            ):
                raise ValueError("Central-minute features differ from frozen v3.4 rows")
            source = V34_VERSION
        else:
            source = "none; clock mapping not extended"
        label = copied_label_fields(label_row)
        annotated = {
            "group_id": group,
            "bin_index": raw["bin_index"],
            "start_ns": raw["start_ns"],
            "end_ns_exclusive": raw["end_ns_exclusive"],
            **label,
            "label_source": source,
            "independent_ground_truth": "NOT_ESTABLISHED",
            "collection_health": "UNKNOWN",
            "observation_coverage": "UNKNOWN",
            "capture_edge_uncertain": raw["capture_edge_uncertain"],
            "observed_inactivity_over_threshold": raw["observed_gap_uncertain"],
            "unassigned_group_records": raw["unassigned_group_records"],
            "unsupported_network_records_global": raw[
                "unsupported_network_records_global"
            ],
            "included_truncated_records": raw["included_truncated_records"],
            "included_oversized_records": raw["included_oversized_records"],
            "included_fragmented_records": raw["included_fragmented_records"],
            "included_missing_transport_records": raw[
                "included_missing_transport_records"
            ],
        }
        rows_by_group[group].append((raw, annotated, position))

    if len(central_labels) != 2 * 1200:
        raise ValueError(
            "Expected exactly 2 groups x 1,200 reviewed central-minute bins"
        )
    breaks_path = args.capture_breaks
    breaks = json.loads(breaks_path.read_text())
    if breaks.get("archive_sha256") != export_plan["archive_sha256"]:
        raise ValueError("Capture-break manifest refers to a different archive")
    if breaks.get("segments"):
        # This version handles only the audited empty break set. A later version
        # must implement and test break intervals before accepting any entries.
        raise ValueError("Nonempty capture-break manifest requires explicit review")

    label_counts = collections.defaultdict(collections.Counter)
    evidence_counts = collections.defaultdict(collections.Counter)
    episode_counts = collections.defaultdict(collections.Counter)
    sequence_counts = collections.defaultdict(collections.Counter)
    for group, group_rows in rows_by_group.items():
        if len(group_rows) != bins_per_group:
            raise ValueError("Incomplete per-group bin grid")
        for index, (raw, label, _) in enumerate(group_rows):
            if raw["bin_index"] != index or (
                index
                and group_rows[index - 1][0]["end_ns_exclusive"] != raw["start_ns"]
            ):
                raise ValueError("Expanded per-group bin grid is not consecutive")
            label_counts[group][label["label"]] += 1
            evidence_counts[group][label["evidence_level"]] += 1
        labels_only = [label for _, label, _ in group_rows]
        for value in ("ATTACK", "BENIGN"):
            episode_counts[group][value] = len(contiguous_episodes(labels_only, value))

    budget = Budget(args.output_dir, args.max_output_bytes)
    feature_path = args.output_dir / "features.jsonl"
    label_path = args.output_dir / "labels.jsonl"
    seq_path = args.output_dir / "sequence-index.jsonl"
    sequence_total = 0
    with (
        feature_path.open("xb") as feature_stream,
        label_path.open("xb") as label_stream,
        seq_path.open("xb") as sequence_stream,
    ):
        for group_index, group in enumerate(group_order):
            group_rows = rows_by_group[group]
            for raw, label, _ in group_rows:
                # Predictors and provenance labels are deliberately separate files.
                budget.write(
                    feature_stream,
                    {
                        key: raw[key]
                        for key in (
                            "group_id",
                            "bin_index",
                            "start_ns",
                            "end_ns_exclusive",
                            "features",
                            "computable",
                        )
                    },
                )
                budget.write(label_stream, label)
            group_sequences = 0
            for start in range(max(0, bins_per_group - SEQUENCE_BINS + 1)):
                window = group_rows[start : start + SEQUENCE_BINS]
                if any(row[1]["capture_edge_uncertain"] for row in window):
                    continue
                first = window[0][0]["start_ns"]
                last = window[-1][0]["end_ns_exclusive"]
                if any(
                    segment["start_ns"] < last and segment["end_ns_exclusive"] > first
                    for segment in breaks["segments"]
                ):
                    continue
                target = window[-1][1]
                eligible = (
                    target["label"] in ("ATTACK", "BENIGN") and target["label_valid"]
                )
                sequence_counts[group][target["label"]] += 1
                sequence_counts[group]["eligible_known_targets"] += bool(eligible)
                budget.write(
                    sequence_stream,
                    {
                        "group_id": group,
                        "start_bin": start,
                        "end_bin_exclusive": start + SEQUENCE_BINS,
                        "feature_row_start": group_index * bins_per_group + start,
                        "row_count": SEQUENCE_BINS,
                        "target_bin": start + SEQUENCE_BINS - 1,
                        "target_start_ns": target["start_ns"],
                        "target_label": target["label"],
                        "target_evidence_level": target["evidence_level"],
                        "eligible_current_target": bool(eligible),
                        "collection_health": "UNKNOWN",
                        "split": None,
                    },
                )
                group_sequences += 1
            sequence_total += group_sequences
            sequence_counts[group]["sequence_rows"] = group_sequences

    output_files = [feature_path, label_path, seq_path]
    file_hashes = {path.name: sha256(path) for path in output_files}
    total_rows = sum(len(rows) for rows in rows_by_group.values())
    known = sum(
        label_counts[group]["ATTACK"] + label_counts[group]["BENIGN"]
        for group in group_order
    )
    report = {
        "status": "COMPLETE same-source reference expansion; not an independent dataset or trained detector",
        "version": "lstm-reference-expansion-v3.5",
        "source_export_dir": str(args.export_dir.resolve()),
        "source_export_plan_sha256": sha256(args.export_dir / "export-plan.json"),
        "source_export_report_sha256": sha256(args.export_dir / "report.json"),
        "source_v3_4_dir": str(args.v34_dir.resolve()),
        "source_v3_4_manifest_sha256": sha256(args.v34_dir / "label-manifest.json"),
        "source_v3_4_labels_sha256": sha256(args.v34_dir / "labels.jsonl"),
        "label_attachment_script_sha256": sha256(Path(__file__)),
        "capture_breaks_sha256": sha256(breaks_path),
        "feature_order": export_plan["feature_order"],
        "feature_values_preserved_from_export": True,
        "central_minute_features_equal_v3_4": True,
        "label_policy": "Copy v3.4 current-bin references only on exact group/start_ns matches inside its audited 60-second interval. Flanks remain UNKNOWN. No +4-hour mapping extension.",
        "clock_interpretation": "Encoded UTC unchanged. The +14,400-second correspondence remains scoped to the original v3.4 intervals.",
        "input_provenance": {
            "archive_sha256": export_plan["archive_sha256"],
            "selected_members": len(export_report["members"]),
            "selected_members_scanned_to_eof": export_report[
                "selected_members_scanned_to_eof"
            ],
            "scanned_records": export_report["counters"]["scanned_records"],
            "interval_records": export_report["counters"]["interval_records"],
            "included_records": export_report["counters"]["included_records"],
            "timestamp_reversals": export_report["timestamp_reversals"],
            "cross_member_overlaps": export_report["cross_member_overlaps"],
            "documented_capture_breaks": len(breaks["segments"]),
        },
        "coverage": {
            "bins_total": total_rows,
            "bins_by_group_and_label": {k: dict(v) for k, v in label_counts.items()},
            "bins_by_group_and_evidence_level": {
                k: dict(v) for k, v in evidence_counts.items()
            },
            "annotation_coverage_fraction": known / total_rows,
            "annotation_coverage_percent": 100 * known / total_rows,
            "known_bins": known,
            "unknown_bins": total_rows - known,
            "eligible_known_current_bin_sequences": sum(
                sequence_counts[group]["eligible_known_targets"]
                for group in group_order
            ),
            "sequences_by_group_and_target": {
                k: dict(v) for k, v in sequence_counts.items()
            },
            "distinct_contiguous_label_episodes_by_group": {
                k: dict(v) for k, v in episode_counts.items()
            },
            "sequences_total": sequence_total,
            "splits_assigned": False,
        },
        "independence": "NOT_ESTABLISHED; same CIC source archive and capture session as earlier tree-model and LSTM reference experiments",
        "collection_health": "UNKNOWN for all bins; inactivity retained in sequences; no automatic BENIGN labels for silence or recovery",
        "resource_use": {
            "elapsed_seconds": time.perf_counter() - started,
            "feature_label_index_bytes": sum(
                path.stat().st_size for path in output_files
            ),
            "output_limit_bytes": args.max_output_bytes,
        },
        "output_sha256": file_hashes,
    }
    # Manifest last; keep the artifact budget applying to every output byte.
    budget.file("report.json", report)
    manifest = {
        "version": "lstm-reference-expansion-v3.5",
        "target": "publisher-derived DrDoS_NTP activity directed to 192.168.50.1 in the current 50 ms bin",
        "reference_label_source": "v3.4 CIC publisher-reference labels",
        "scope": "Only the exact original prototype minute. No label transfer to flanking intervals.",
        "bins": "ATTACK/BENIGN only when copied from exact v3.4 group/time row; otherwise UNKNOWN.",
        "input_features": "Separate features.jsonl; label evidence never enters predictor vectors.",
        "label_counts": report["coverage"]["bins_by_group_and_label"],
        "report_sha256": sha256(args.output_dir / "report.json"),
    }
    budget.file("label-manifest.json", manifest)
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-dir", type=Path, required=True)
    parser.add_argument("--v34-dir", type=Path, required=True)
    parser.add_argument("--capture-breaks", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, default=20 * 1024 * 1024)
    args = parser.parse_args()
    if not 1024 * 1024 <= args.max_output_bytes <= 64 * 1024 * 1024:
        parser.error("--max-output-bytes must be 1..64 MiB")
    run(args)


if __name__ == "__main__":
    main()
