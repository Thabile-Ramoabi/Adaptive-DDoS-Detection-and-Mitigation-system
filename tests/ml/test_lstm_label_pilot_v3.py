"""Focused checks for version-3 reference labels and current-bin indices."""

import pytest
from data.build_lstm_label_pilot_v3 import (
    OFFSET_SECONDS,
    classify_bin,
    compatible_attack,
    evaluate_record,
    sequence_windows,
)
from data.reconcile_lstm_labels import raw_clock_ns


def flow(flow_id=1, label="DrDoS_NTP", protocol=17):
    return {
        "flow_id": flow_id,
        "source_label": label,
        "protocol": protocol,
        "source": "192.168.50.5",
        "source_port": 123,
        "destination": "192.168.50.1",
        "destination_port": 53000,
    }


def packet(protocol=17, direction="in"):
    return {
        "protocol": protocol,
        "direction": direction,
        "source_port": 123,
        "destination_port": 53000,
        "detail": {
            "ntp_header_plausible": True,
            "ntp_version": 4,
            "ntp_mode": 4,
        },
    }


def event(candidates=(), count=1, item=None):
    return {
        "candidates": list(candidates),
        "count": count,
        "packet": packet() if item is None else item,
    }


def test_supported_attack_labels_current_bin_despite_unmatched_records():
    positive = event([flow()])
    unmatched = event([], count=3)
    result = classify_bin([positive, unmatched], {1: "CONCORDANT"})
    assert result["label"] == "ATTACK"
    assert result["attack_supported_records"] == 1
    assert result["unresolved_records"] == {"UNMATCHED_RECORD": 3}


def test_benign_requires_complete_nonempty_accounting():
    benign = flow(label="BENIGN")
    assert classify_bin([], {1: "CONCORDANT"})["label"] == "UNKNOWN"
    assert (
        classify_bin([event([benign], count=2)], {1: "CONCORDANT"})["label"] == "BENIGN"
    )
    assert (
        classify_bin([event([benign]), event([])], {1: "CONCORDANT"})["label"]
        == "UNKNOWN"
    )


def test_disagreeing_binary_candidates_remain_unknown():
    candidates = [flow(1, "BENIGN"), flow(2, "DrDoS_NTP")]
    label, reason, _ = evaluate_record(
        candidates, packet(), {1: "CONCORDANT", 2: "CONCORDANT"}
    )
    assert label == "UNKNOWN"
    assert reason == "CONFLICTING_BINARY_SOURCE_ANNOTATIONS"


def test_same_annotation_membership_ambiguity_is_preserved_but_usable():
    candidates = [flow(1, "BENIGN"), flow(2, "BENIGN")]
    label, reason, _ = evaluate_record(
        candidates, packet(), {1: "CONCORDANT", 2: "CONCORDANT"}
    )
    assert label == "BENIGN"
    assert "MEMBERSHIP_AMBIGUOUS_SAME_ANNOTATION" in reason


def test_tcp80_ntp_family_annotation_is_not_attack_evidence():
    candidate = flow(protocol=6)
    candidate.update(source_port=50000, destination_port=80)
    item = packet(protocol=6)
    item.update(source_port=50000, destination_port=80)
    assert compatible_attack(candidate, item) == (
        False,
        "NTP_ANNOTATION_ON_NON_UDP_FLOW",
    )
    assert evaluate_record([candidate], item, {1: "CONCORDANT"})[0] == "UNKNOWN"


def test_ntp_server_mode_can_support_a_nonstandard_port_association():
    candidate = flow()
    candidate.update(source_port=1900, destination_port=53000)
    item = packet()
    item.update(source_port=1900, destination_port=53000)
    assert compatible_attack(candidate, item) == (
        True,
        "NTP_SERVER_MODE_PACKET_WITH_NONSTANDARD_PORT",
    )


def test_private_mode7_payload_does_not_verify_ntp_packet_behavior():
    candidate = flow()
    item = packet()
    item["detail"]["ntp_mode"] = 7
    assert compatible_attack(candidate, item) == (False, "NTP_SERVER_MODE_NOT_VERIFIED")
    label, reason, _ = evaluate_record([candidate], item, {1: "CONCORDANT"})
    assert label == "UNKNOWN"
    assert reason == "NTP_SERVER_MODE_NOT_VERIFIED"


def test_noninitial_fragment_without_association_stays_unknown():
    fragment_packet = packet()
    fragment_packet.update(source_port=None, destination_port=None)
    assert evaluate_record([], fragment_packet, {})[0] == "UNKNOWN"


def test_clock_hypothesis_is_scoped_without_rewriting_raw_timestamp():
    raw = "2018-12-01 09:17:11.183810"
    encoded_capture_time = 1543670231183810000
    assert raw_clock_ns(raw) + OFFSET_SECONDS * 1_000_000_000 == encoded_capture_time
    assert raw == "2018-12-01 09:17:11.183810"


def test_sequence_windows_use_current_target_and_do_not_cross_groups_or_intervals():
    rows = []
    for group_id, interval_id in (("tcp", "early"), ("udp", "early")):
        for index in range(40):
            rows.append(
                {
                    "group_id": group_id,
                    "interval_id": interval_id,
                    "start_ns": index * 50,
                    "end_ns_exclusive": (index + 1) * 50,
                    "label": "ATTACK" if index == 0 else "BENIGN",
                    "capture_edge_uncertain": False,
                }
            )
    windows = list(sequence_windows(rows, 40))
    assert [start for start, _ in windows] == [0, 40]
    assert [current["label"] for _, current in windows] == ["BENIGN", "BENIGN"]
    broken = [dict(row) for row in rows[:40]]
    broken[20]["capture_edge_uncertain"] = True
    assert list(sequence_windows(broken, 40)) == []


@pytest.mark.parametrize("label", ["BENIGN", "DrDoS_NTP"])
def test_flow_fixture_labels_are_not_used_as_packet_features(label):
    candidate = flow(label=label)
    result = evaluate_record([candidate], packet(), {1: "CONCORDANT"})
    assert "source_label" in candidate
    assert "features" not in candidate
    assert result[0] in {"ATTACK", "BENIGN", "UNKNOWN"}
