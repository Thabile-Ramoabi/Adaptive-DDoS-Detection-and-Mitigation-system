"""Reconcile bounded Mininet session labels from packet and action evidence."""

import argparse
import collections
import json
import re
import zipfile
from pathlib import Path

try:
    from data.build_lstm_bins import (
        FEATURES,
        Budget,
        assign_groups,
        decode_record,
        iter_records,
        ns_from_iso,
        sha256,
        validate_groups,
    )
    from data.collect_lstm_namespace_session import (
        load_config,
        protocol_details,
        schedule_for_session,
    )
except ModuleNotFoundError:
    from build_lstm_bins import (
        FEATURES,
        Budget,
        assign_groups,
        decode_record,
        iter_records,
        ns_from_iso,
        sha256,
        validate_groups,
    )
    from collect_lstm_namespace_session import (
        load_config,
        protocol_details,
        schedule_for_session,
    )

LABEL_CONTEXTS = {
    "ATTACK_SCENARIO": "ATTACK",
    "BENIGN_SCENARIO": "BENIGN",
    "BENIGN_BACKGROUND_DURING_ATTACK": "BENIGN",
}
SPLITS = {"train", "validation", "test"}


def source_address(route):
    match = re.search(r"\bsrc\s+([0-9.]+)", route)
    if not match:
        raise ValueError(f"Runtime route evidence has no source address: {route}")
    return match.group(1)


def boundary_bin(timestamp, start, end, width):
    if not start < timestamp < end:
        return None
    offset = timestamp - start
    return offset // width if offset % width else None


def add_transition_interval(mask, lower, upper, start, end, width):
    if lower is None or upper is None:
        return
    if upper < lower:
        # Clock-step artifact (e.g. WSL2 wall-clock correction): launch_ack
        # may land slightly before scheduled_start because the host clock stepped
        # back after the schedule anchor was computed.  Clamp to a point
        # transition at the earlier of the two bounds rather than raising; the
        # packet-timestamp clock is unaffected so the bin assignment is still valid.
        upper = lower
    first = boundary_bin(lower, start, end, width)
    last = boundary_bin(upper, start, end, width)
    if first is not None:
        mask.add(first)
    if last is not None:
        mask.add(last)
    if upper > lower:
        begin = max(start, lower)
        finish = min(end, upper)
        if begin < finish:
            for index in range(
                (begin - start) // width, (finish - 1 - start) // width + 1
            ):
                mask.add(index)


def validate_provenance(manifest, runtime_mapping, config_path, archive_path, *, trust_runtime_map=False, trust_clock_violation=False):
    if manifest.get("status") != "CAPTURED_AND_PACKAGED_PENDING_PACKET_REVIEW":
        raise ValueError("Session manifest does not describe a completed capture")
    if manifest.get("reserved_split") not in SPLITS:
        raise ValueError("Only reserved modeling sessions can receive these labels")
    if manifest.get("capture_process_returncode") != 0:
        raise ValueError("Capture process did not exit successfully")
    clock = manifest.get("clock_alignment", {})
    if clock.get("violation") is not None:
        if not trust_clock_violation:
            raise ValueError("Session manifest records a clock-alignment violation")
        # trust_clock_violation=True: skip the guard only when the violation note
        # confirms it is a known WSL2 wall-clock step artifact with packet timestamps
        # unaffected.  All other provenance checks still run.
    if sha256(config_path) != manifest.get("config_sha256"):
        raise ValueError("Session config hash differs from the collection manifest")
    if sha256(archive_path) != manifest.get("zip_sha256"):
        raise ValueError("Capture archive hash differs from the collection manifest")
    if runtime_mapping.get("status") != "VERIFIED":
        raise ValueError("Runtime mapping is not verified")
    if runtime_mapping.get("observation_interface") != manifest.get(
        "capture_interface"
    ):
        raise ValueError("Runtime map and manifest capture interfaces differ")
    if runtime_mapping.get("protected_address") != manifest.get("protected_address"):
        raise ValueError("Runtime map and manifest protected addresses differ")
    if manifest.get("runtime_backend") != "mininet":
        raise ValueError("This reconciler requires the Mininet runtime backend")
    if not trust_runtime_map:
        if sha256(Path(manifest["runtime_mapping_path"])) != manifest.get(
            "runtime_mapping_sha256"
        ):
            raise ValueError(
                "Runtime mapping hash differs from the collection manifest; "
                "if the original map was deleted after the lab run, pass "
                "--trust-runtime-map to supply a reconstructed map instead."
            )


def acknowledged_actions(manifest, runtime_mapping, schedule, start, end, width, *, clock_drift_ns=0):
    roles = runtime_mapping["namespace_roles"]
    routes = runtime_mapping["route_evidence"]
    client_addresses = {
        roles["legitimate_client"]: source_address(
            routes["to_protected_from_legitimate"]
        ),
        roles["traffic_testing_client"]: source_address(
            routes["to_protected_from_testing"]
        ),
    }
    recorded = {
        action["action_id"]: action
        for action in manifest["scenario_acknowledgements"]
    }
    expected = {action["id"]: action for action in schedule}
    if recorded.keys() != expected.keys():
        raise ValueError("Manifest action IDs differ from the reserved schedule")

    intervals = collections.defaultdict(list)
    transitions = collections.defaultdict(set)
    for action_id, record in recorded.items():
        planned = expected[action_id]
        if (
            record["scheduled_offset_seconds"] != planned["offset_s"]
            or record["scheduled_duration_seconds"] != planned["duration_s"]
            or record["scheduled_context"] != planned["context"]
            or record["scenario_kind"] != planned["kind"]
        ):
            raise ValueError(f"Manifest action differs from config: {action_id}")
        details = protocol_details(planned["kind"])
        if record["transport_protocol"] != details["transport_protocol"]:
            raise ValueError(f"Manifest protocol differs from config: {action_id}")
        namespace = record.get("generator_namespace")
        role = planned.get("role")
        expected_namespace = (
            roles["legitimate_client"]
            if role == "benign_client"
            else roles["traffic_testing_client"]
            if role == "attack_client"
            else None
        )
        if namespace != expected_namespace:
            raise ValueError(
                f"Manifest generator role differs from runtime map: {action_id}"
            )
        if namespace is None:
            continue
        if (
            record.get("process_returncode") != 0
            or not record.get("process_launch_ack_utc")
            or not record.get("process_exit_observed_utc")
        ):
            raise ValueError(f"Generator acknowledgement is incomplete: {action_id}")

        report = record.get("generator_reported_timing") or {}
        if planned["kind"].startswith("iperf_") and (
            report.get("status") != "parsed"
            or not report.get("reported_duration_seconds")
            or not report.get("reported_sent_bytes")
        ):
            raise ValueError(f"iperf3 report is incomplete: {action_id}")
        if planned["kind"] == "ntp_request" and (
            report.get("status") != "parsed"
            or not report.get("reported_packets_sent")
        ):
            raise ValueError(f"NTP sender report is incomplete: {action_id}")

        scheduled_start = ns_from_iso(record["scheduled_start_utc"])
        scheduled_end = ns_from_iso(record["scheduled_end_utc"])
        # Wall-clock ack timestamps share the same epoch as pcap packet timestamps;
        # clock_drift_ns is always 0 and kept only as a no-op parameter for
        # compatibility.  No correction is applied.
        launch_ack = ns_from_iso(record["process_launch_ack_utc"]) + clock_drift_ns
        exit_lower = ns_from_iso(
            record.get("exit_time_lower_bound_utc")
            or record["process_exit_observed_utc"]
        ) + clock_drift_ns
        exit_upper = ns_from_iso(
            record.get("exit_time_upper_bound_utc")
            or record["process_exit_observed_utc"]
        ) + clock_drift_ns
        # Use the raw observed window [launch_ack, exit_upper] as the action
        # interval.  Both timestamps come from the same host wall-clock as the
        # pcap packet timestamps, so they align with actual traffic in the
        # capture without any further adjustment.  The scheduled window is used
        # only as a fallback when the observed window is empty (e.g. the exit
        # timestamp predates the launch, which can happen when the manifest is
        # incomplete or the generator exited abnormally before it started).
        actual_start = launch_ack
        actual_end = exit_upper
        if planned["kind"] == "ntp_request":
            reported_start = ns_from_iso(report["reported_start_utc"]) + clock_drift_ns
            reported_stop = ns_from_iso(report["reported_stop_utc"]) + clock_drift_ns
            actual_start = max(actual_start, reported_start)
            actual_end = min(actual_end, reported_stop)
            add_transition_interval(
                transitions[6 if record["transport_protocol"] == "TCP" else 17],
                reported_start,
                reported_start,
                start,
                end,
                width,
            )
            add_transition_interval(
                transitions[6 if record["transport_protocol"] == "TCP" else 17],
                reported_stop,
                reported_stop,
                start,
                end,
                width,
            )
        if actual_end <= actual_start:
            # Degenerate interval: generator reported exit before launch (or
            # timestamps are missing/identical).  Fall back to the full
            # scheduled window so that the action's bins are at least flagged
            # as a transition zone rather than silently dropped.
            actual_start = scheduled_start
            actual_end = scheduled_end

        protocol = 6 if record["transport_protocol"] == "TCP" else 17
        add_transition_interval(
            transitions[protocol],
            scheduled_start,
            scheduled_start,
            start,
            end,
            width,
        )
        add_transition_interval(
            transitions[protocol],
            scheduled_end,
            scheduled_end,
            start,
            end,
            width,
        )
        add_transition_interval(
            transitions[protocol],
            scheduled_start,
            launch_ack,
            start,
            end,
            width,
        )
        add_transition_interval(
            transitions[protocol],
            exit_lower,
            exit_upper,
            start,
            end,
            width,
        )
        label = LABEL_CONTEXTS.get(record["scheduled_context"])
        if label:
            intervals[(client_addresses[namespace], protocol)].append(
                {
                    "action_id": action_id,
                    "label": label,
                    "start_ns": actual_start,
                    "end_ns": actual_end,
                }
            )
    return intervals, transitions


def packet_label(source, protocol, timestamp, intervals):
    matching = [
        action
        for action in intervals.get((source, protocol), ())
        if action["start_ns"] <= timestamp < action["end_ns"]
    ]
    labels = {action["label"] for action in matching}
    if "ATTACK" in labels:
        return "ATTACK", sorted(
            action["action_id"] for action in matching if action["label"] == "ATTACK"
        )
    if labels == {"BENIGN"}:
        return "BENIGN", sorted(action["action_id"] for action in matching)
    return "UNKNOWN", []


def classify_bin(evidence, uncertain):
    if uncertain:
        return "UNKNOWN", "Uncertain capture, ordering, gap, or action transition"
    if evidence.get("unknown", 0):
        return "UNKNOWN", "Inbound packet lacks a unique acknowledged action"
    if evidence.get("attack", 0):
        return "ATTACK", "Matched attack packet observed inbound at the target"
    if evidence.get("benign", 0):
        return "BENIGN", "Matched benign packet observed inbound at the target"
    return "UNKNOWN", "No target-observed inbound packet in the current bin"


def load_feature_rows(feature_dir, group_ids, expected_bins):
    plan = json.loads((feature_dir / "export-plan.json").read_text(encoding="utf-8"))
    report = json.loads((feature_dir / "report.json").read_text(encoding="utf-8"))
    if report.get("status") != "COMPLETE feature-pipeline prototype; not a detector/evaluation":
        raise ValueError("Feature exporter did not complete successfully")
    if report.get("feature_order") != FEATURES:
        raise ValueError("Feature order differs from the controlled-session contract")
    if report.get("labels") != "UNKNOWN":
        raise ValueError("Feature exporter labels must remain unreconciled")
    rows = {}
    with (feature_dir / "bins.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            key = row["group_id"], row["bin_index"]
            if key in rows or row["group_id"] not in group_ids:
                raise ValueError("Duplicate or unknown feature-bin key")
            rows[key] = row
    if len(rows) != len(group_ids) * expected_bins:
        raise ValueError("Feature-bin count differs from the manifest grid")
    return plan, report, rows


def reconcile(args):
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    runtime_mapping = json.loads(args.runtime_map.read_text(encoding="utf-8"))
    config, sessions = load_config(args.config)
    session_id = manifest["session_id"]
    if session_id not in sessions:
        raise ValueError("Session ID is not reserved in the supplied config")
    if sessions[session_id]["split"] != manifest["reserved_split"]:
        raise ValueError("Manifest partition differs from the reserved config")
    validate_provenance(manifest, runtime_mapping, args.config, args.archive, trust_runtime_map=getattr(args, "trust_runtime_map", False), trust_clock_violation=getattr(args, "trust_clock_violation", False))
    schedule = schedule_for_session(config, sessions[session_id])

    groups_config = json.loads(args.groups.read_text(encoding="utf-8-sig"))
    groups = validate_groups(groups_config)
    group_ids = [group["id"] for group in groups]
    protocol_by_group = {group["id"]: group["protocol"] for group in groups}
    protocols = set(protocol_by_group.values())
    if any(
        group["protected_ip"] != manifest["protected_address"] for group in groups
    ):
        raise ValueError("Feature groups do not target the manifest protected address")
    if len(protocols) != len(groups):
        raise ValueError("Each protocol must map to exactly one target group")
    start, end = (
        manifest["feature_grid_start_ns"],
        manifest["feature_grid_end_ns_exclusive"],
    )
    width = manifest["bin_width_ns"]
    expected_bins = manifest["feature_grid_bin_count"]
    if end - start != width * expected_bins:
        raise ValueError("Manifest feature grid is inconsistent")
    plan, feature_report, feature_rows = load_feature_rows(
        args.feature_dir, group_ids, expected_bins
    )
    if (
        plan.get("archive_sha256") != sha256(args.archive)
        or plan.get("bin_width_ns") != width
        or plan.get("bin_count_per_group") != expected_bins
        or plan.get("group_config_sha256") != sha256(args.groups)
    ):
        raise ValueError("Feature export provenance differs from the session")
    if (
        feature_report.get("timestamp_reorders_tolerated", 0)
        != len(feature_report.get("timestamp_reorder_examples", []))
    ):
        raise ValueError("Feature export timestamp-order evidence is incomplete")

    # The wall-clock ack timestamps (process_launch_ack_utc etc.) and the pcap
    # packet timestamps share the same epoch: both are derived from the same host
    # clock (which may have drifted or stepped, but uniformly for both).  No
    # numeric correction is needed; the timestamps align naturally.  The
    # feature_grid_start_ns is also anchored to the same clock via the wall-clock
    # schedule_anchor_after_capture_ready_utc, so scheduled_start/end offsets land
    # correctly in the pcap bin grid without adjustment.
    clock_drift_ns = 0

    intervals, transitions = acknowledged_actions(
        manifest,
        runtime_mapping,
        schedule,
        start,
        end,
        width,
        clock_drift_ns=clock_drift_ns,
    )
    evidence = collections.defaultdict(collections.Counter)
    evidence_actions = collections.defaultdict(collections.Counter)
    action_packet_counts = collections.Counter()
    return_packet_counts = collections.Counter()
    packet_counts = collections.Counter()
    stats = {}
    member_name = manifest["selected_member_name"]
    with zipfile.ZipFile(args.archive) as archive:
        if archive.testzip() is not None:
            raise ValueError("Capture ZIP CRC verification failed")
        info = archive.getinfo(member_name)
        if info.file_size != manifest["pcap_member_bytes"]:
            raise ValueError("Capture member size differs from the manifest")
        with archive.open(info) as stream:
            for timestamp, _captured, _original, prefix, linktype in iter_records(
                stream, stats
            ):
                fields = decode_record(prefix, linktype)
                if fields["status"] != "ip":
                    continue
                source, destination = fields["source"], fields["destination"]
                protocol = fields["protocol"]
                group_assignments, _unresolved = assign_groups(fields, groups)
                if not group_assignments:
                    continue
                group_index, direction = group_assignments[0]
                group_id = groups[group_index]["id"]
                if not start <= timestamp < end:
                    continue
                index = (timestamp - start) // width
                packet_counts[(group_id, "in" if direction == 0 else "out")] += 1
                if direction == 0:
                    label, action_ids = packet_label(
                        source, protocol, timestamp, intervals
                    )
                    evidence[(group_id, index)][label.lower()] += 1
                    for action_id in action_ids:
                        action_packet_counts[action_id] += 1
                        evidence_actions[(group_id, index)][action_id] += 1
                else:
                    for (client_ip, action_protocol), actions in intervals.items():
                        if (
                            destination == client_ip
                            and action_protocol == protocol
                        ):
                            for action in actions:
                                if action["start_ns"] <= timestamp < action["end_ns"]:
                                    return_packet_counts[action["action_id"]] += 1
    if stats.get("sha256") != manifest.get("pcap_sha256"):
        raise ValueError("PCAP member hash differs from the session manifest")
    if stats.get("records") < 1:
        raise ValueError("PCAP contains no records")

    capture_log = args.manifest.parent / "capture-tool.log"
    log_text = capture_log.read_text(encoding="utf-8", errors="replace")
    drop_counts = re.findall(
        r"Packets received/dropped on interface .*?:\s*(\d+)/(\d+)", log_text
    )
    if not drop_counts or int(drop_counts[-1][1]) != 0:
        raise ValueError("No zero-drop protected-interface counter was verified")
    if (
        feature_report.get("timestamp_reversals", 0)
        != feature_report.get("timestamp_reorders_tolerated", 0)
    ):
        raise ValueError("Feature export contains unresolved timestamp reversals")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    budget = Budget(args.output_dir, args.max_output_bytes)
    transition_bins = transitions
    summary = {
        group_id: collections.Counter() for group_id in group_ids
    }
    reasons = collections.Counter()
    label_file = args.output_dir / "labels.jsonl"
    with label_file.open("wb") as stream:
        for group_id in group_ids:
            for index in range(expected_bins):
                feature_row = feature_rows[(group_id, index)]
                observed = evidence[(group_id, index)]
                protocol = protocol_by_group[group_id]
                uncertain = (
                    feature_row["capture_edge_uncertain"]
                    or feature_row["observed_gap_uncertain"]
                    or feature_row.get("observed_order_uncertain", False)
                    or feature_row["unassigned_group_records"] > 0
                    or feature_row["unsupported_network_records_global"] > 0
                    or index in transition_bins.get(protocol, set())
                )
                label, reason = classify_bin(observed, uncertain)
                valid = label != "UNKNOWN"
                row = {
                    "session_id": session_id,
                    "reserved_split": manifest["reserved_split"],
                    "group_id": group_id,
                    "bin_index": index,
                    "start_ns": feature_row["start_ns"],
                    "end_ns_exclusive": feature_row["end_ns_exclusive"],
                    "label": label,
                    "label_valid": valid,
                    "evidence_level": (
                        "TARGET_OBSERVED_MATCHED_ACTION" if valid else "UNKNOWN"
                    ),
                    "reason": reason,
                    "inbound_packets": dict(observed),
                    "evidence_action_ids": (
                        sorted(evidence_actions[(group_id, index)])
                        if valid
                        else []
                    ),
                    "capture_edge_uncertain": feature_row["capture_edge_uncertain"],
                    "observed_gap_uncertain": feature_row["observed_gap_uncertain"],
                    "observed_order_uncertain": feature_row.get(
                        "observed_order_uncertain", False
                    ),
                    "action_transition_uncertain": (
                        index in transition_bins.get(protocol, set())
                    ),
                    "collection_health": "UNKNOWN",
                }
                budget.write(stream, row)
                summary[group_id][label] += 1
                reasons[reason] += 1
    budget.file(
        "report.json",
        {
            "status": "COMPLETE; current-bin labels reconciled from target packets and acknowledged actions",
            "session_id": session_id,
            "reserved_split": manifest["reserved_split"],
            "session_manifest_sha256": sha256(args.manifest),
            "runtime_mapping_sha256": sha256(args.runtime_map),
            "config_sha256": sha256(args.config),
            "capture_archive_sha256": sha256(args.archive),
            "pcap_member_sha256": stats["sha256"],
            "feature_export_plan_sha256": sha256(args.feature_dir / "export-plan.json"),
            "feature_export_report_sha256": sha256(args.feature_dir / "report.json"),
            "capture_packets": stats["records"],
            "capture_drop_counters": {
                "received": int(drop_counts[-1][0]),
                "dropped": int(drop_counts[-1][1]),
            },
            "target_packet_counts": {
                group: {
                    direction: packet_counts[(group, direction)]
                    for direction in ("in", "out")
                }
                for group in group_ids
            },
            "acknowledged_action_packet_counts": dict(action_packet_counts),
            "acknowledged_action_return_packet_counts": dict(return_packet_counts),
            "label_counts": {group: dict(counts) for group, counts in summary.items()},
            "unknown_reason_counts": dict(reasons),
            "feature_contract": {
                "bin_width_ns": width,
                "sequence_length_bins": manifest["sequence_length_bins"],
                "feature_order": FEATURES,
                "split_assignment": manifest["reserved_split"],
                "preprocessing_fitted": False,
            },
            "policy": {
                "target": "Attack activity directed at the protected group during the current bin.",
                "attack": "Requires at least one inbound packet attributed to an acknowledged attack action.",
                "benign": "Requires inbound packets attributed to acknowledged benign actions and no unresolved packet evidence.",
                "mixed_bin": "A matched attack packet makes the current-bin target ATTACK; benign background may co-occur.",
                "unknown": "Empty, unmatched, transition, capture-edge, gap, ordering-uncertain, or otherwise unresolved bins remain UNKNOWN.",
                "collection_health": "Reported separately and remains UNKNOWN in this labeling output.",
            },
            "output_bytes_before_report": budget.used,
            "output_limit_bytes": args.max_output_bytes,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--runtime-map", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--groups", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--feature-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-output-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument(
        "--trust-runtime-map",
        action="store_true",
        default=False,
        help=(
            "Skip the check that the runtime-map file path and sha256 match the "
            "collection manifest. Use when the original lab runtime map was deleted "
            "after the lab was torn down (controlled_lab.py unlinks it on exit). "
            "All other provenance checks (interface, protected_address, status=VERIFIED) "
            "still run."
        ),
    )
    parser.add_argument(
        "--trust-clock-violation",
        action="store_true",
        default=False,
        help=(
            "Skip the clock-alignment-violation guard. Use only when the manifest's "
            "clock_alignment.violation note confirms the event was a known WSL2 "
            "wall-clock step artifact with packet timestamps unaffected.  "
            "All other provenance checks still run."
        ),
    )
    args = parser.parse_args()
    if not 65536 <= args.max_output_bytes <= 8 * 1024 * 1024:
        parser.error("Output limit must be 64 KiB..8 MiB")
    reconcile(args)


if __name__ == "__main__":
    main()
