import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ml" / "data"))
from revise_lstm_label_pilot_v33 import apply_review


def candidate(interval, bin_index, records=2):
    return {
        "interval_id": interval,
        "group_id": "protected-50-1-udp-any",
        "bin_index": bin_index,
        "label": "UNKNOWN",
        "label_valid": False,
        "evidence_level": "ATTACK_ANNOTATION_PACKET_SEMANTICS_UNRESOLVED",
        "candidate_attack_annotation_present": True,
        "candidate_reference_attack_family": "DrDoS_NTP",
        "observed_group_records": records,
    }


def sample(interval, bin_index, witness, format_status, timestamp):
    return {
        "sample_class": "PUBLISHER_ATTACK_CANDIDATE",
        "interval_id": interval,
        "group_id": "protected-50-1-udp-any",
        "bin_index": bin_index,
        "publisher_attack_witness": witness,
        "timestamp_ns": timestamp,
        "member": "SAT-01-12-2018_0",
        "ordinal": bin_index,
        "flow_row_1based": bin_index,
        "packet_protocol_evidence": {
            "format_status": format_status,
            "mode7": {"response": 1, "error": 0},
            "source_port": 634,
            "destination_port": 44406,
            "standard_ntp_port_present": False,
        },
    }


def test_v33_only_promotes_bins_with_a_full_packet_and_flow_witness():
    labels = [
        candidate("pilot", 4),
        candidate("pilot", 5),
        candidate("pilot", 6),
    ]
    sequences = [
        {
            "interval_id": "pilot",
            "group_id": "protected-50-1-udp-any",
            "target_bin": index,
            "target_label": "UNKNOWN",
            "target_evidence_level": "ATTACK_ANNOTATION_PACKET_SEMANTICS_UNRESOLVED",
            "eligible_current_target": False,
        }
        for index in (4, 5, 6)
    ]
    evidence = [
        sample("pilot", 4, True, "PLAUSIBLE", 4),
        sample("pilot", 5, False, "INVALID", 5),
    ]

    revised_labels, revised_sequences = apply_review(labels, sequences, evidence)

    assert [row["label"] for row in revised_labels] == ["ATTACK", "UNKNOWN", "UNKNOWN"]
    assert revised_labels[0]["reference_attack_family"] is None
    assert revised_labels[0]["attack_subtype_verified"] is False
    assert (
        revised_labels[1]["evidence_level"]
        == "ATTACK_ANNOTATION_PROTOCOL_SHAPE_CONTRADICTED"
    )
    assert [row["eligible_current_target"] for row in revised_sequences] == [
        True,
        False,
        False,
    ]
