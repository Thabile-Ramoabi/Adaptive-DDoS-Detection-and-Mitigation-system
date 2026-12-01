"""Tests for the label-only protocol-semantics revision."""

import json

from data.revise_lstm_label_pilot_v32 import revise


def dump_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def dump_jsonl(path, rows):
    path.write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
    )


def test_mode7_candidate_attack_becomes_unknown_and_features_stay_identical(tmp_path):
    source = tmp_path / "v31"
    output = tmp_path / "v32"
    source.mkdir()
    features = [
        {
            "row_index": 0,
            "interval_id": "early-source-benign-candidate",
            "group_id": "protected-50-1-udp-any",
            "bin_index": 39,
            "start_ns": 0,
            "end_ns_exclusive": 1,
            "features": [0],
            "computable": [True],
        }
    ]
    labels = [
        {
            "row_index": 0,
            "interval_id": "early-source-benign-candidate",
            "group_id": "protected-50-1-udp-any",
            "protocol": 17,
            "bin_index": 39,
            "start_ns": 0,
            "end_ns_exclusive": 1,
            "label": "ATTACK",
            "label_valid": True,
            "evidence_level": "REFERENCE_ATTACK_ASSOCIATION_SUPPORTED",
            "attack_supported_records": 2,
            "unresolved_records": {},
            "record_evidence_counts": {"REFERENCE_ATTACK": 2},
            "reference_attack_family": "DrDoS_NTP",
            "evidence_flow_ids": [7],
            "independent_ground_truth": "NOT_ESTABLISHED",
            "collection_health": "UNKNOWN",
            "observation_coverage": "UNKNOWN",
        }
    ]
    sequences = [
        {
            "interval_id": "early-source-benign-candidate",
            "group_id": "protected-50-1-udp-any",
            "row_start": 0,
            "row_count": 40,
            "target_bin": 39,
            "target_start_ns": 0,
            "target_end_ns_exclusive": 1,
            "target_label": "ATTACK",
            "target_evidence_level": "REFERENCE_ATTACK_ASSOCIATION_SUPPORTED",
            "eligible_current_target": True,
            "collection_health": "UNKNOWN",
            "split": None,
        }
    ]
    dump_jsonl(source / "features.jsonl", features)
    dump_jsonl(source / "labels.jsonl", labels)
    dump_jsonl(source / "sequence-index.jsonl", sequences)
    dump_json(
        source / "association-census.json",
        {
            "representative_evidence": [
                {
                    "label": "ATTACK",
                    "record_examples": [{"packet": {"detail": {"ntp_mode": 7}}}],
                }
            ]
        },
    )
    dump_json(source / "label-manifest.json", {})
    dump_json(
        source / "report.json",
        {
            "version": "lstm-reference-label-pilot-v3.1",
            "source_archives": {
                "packet_sha256": "packet",
                "flow_archive_sha256": "flow",
                "flow_member": "ntp.csv",
                "flow_member_sha256": "member",
            },
            "clock_policy": {"explicit_offset_seconds": 14400},
        },
    )

    revise(source, output, 4 * 1024 * 1024)
    revised = json.loads((output / "labels.jsonl").read_text().splitlines()[0])
    target = json.loads((output / "sequence-index.jsonl").read_text().splitlines()[0])
    manifest = json.loads((output / "label-manifest.json").read_text())
    assert revised["label"] == "UNKNOWN"
    assert revised["candidate_attack_annotation_present"] is True
    assert revised["attack_supported_records"] == 0
    assert revised["attack_annotation_records_unverified"] == 2
    assert target["target_label"] == "UNKNOWN"
    assert target["eligible_current_target"] is False
    assert manifest["source_inputs_unchanged"] is True
    assert manifest["scopes"][0]["start_iso"] == "2018-12-01T13:17:11Z"
    assert manifest["groups"][1]["protocol"] == 17
    assert (output / "features.jsonl").read_bytes() == (
        source / "features.jsonl"
    ).read_bytes()
