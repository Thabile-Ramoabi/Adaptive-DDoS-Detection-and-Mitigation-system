from data.reconcile_lstm_session_labels import (
    acknowledged_actions,
    add_transition_interval,
    classify_bin,
    packet_label,
)


def test_packet_labels_require_matched_source_protocol_and_action_window():
    intervals = {
        ("10.10.0.2", 17): [
            {
                "action_id": "udp-attack",
                "label": "ATTACK",
                "start_ns": 10,
                "end_ns": 20,
            }
        ]
    }

    assert packet_label("10.10.0.2", 17, 15, intervals) == (
        "ATTACK",
        ["udp-attack"],
    )
    assert packet_label("10.10.0.2", 6, 15, intervals) == ("UNKNOWN", [])
    assert packet_label("10.10.0.2", 17, 20, intervals) == ("UNKNOWN", [])
    assert packet_label("10.10.0.3", 17, 15, intervals) == ("UNKNOWN", [])


def test_acknowledged_udp_action_uses_numeric_protocol_and_packet_evidence_window():
    record = {
        "action_id": "ntp-attack",
        "scheduled_offset_seconds": 1,
        "scheduled_duration_seconds": 2,
        "scheduled_context": "ATTACK_SCENARIO",
        "scenario_kind": "ntp_request",
        "transport_protocol": "UDP",
        "generator_namespace": "attacker",
        "process_returncode": 0,
        "process_launch_ack_utc": "1970-01-01T00:00:01Z",
        "process_exit_observed_utc": "1970-01-01T00:00:03.100000Z",
        "exit_time_lower_bound_utc": "1970-01-01T00:00:03Z",
        "exit_time_upper_bound_utc": "1970-01-01T00:00:03.100000Z",
        "scheduled_start_utc": "1970-01-01T00:00:01Z",
        "scheduled_end_utc": "1970-01-01T00:00:03Z",
        "generator_reported_timing": {
            "status": "parsed",
            "reported_packets_sent": 10,
            "reported_start_utc": "1970-01-01T00:00:01Z",
            "reported_stop_utc": "1970-01-01T00:00:03Z",
        },
    }
    manifest = {"scenario_acknowledgements": [record]}
    runtime_mapping = {
        "namespace_roles": {
            "legitimate_client": "client",
            "traffic_testing_client": "attacker",
        },
        "route_evidence": {
            "to_protected_from_legitimate": "192.168.50.1 via 10.10.1.1 src 10.10.1.2",
            "to_protected_from_testing": "192.168.50.1 via 10.10.2.1 src 10.10.2.2",
        },
    }
    schedule = [
        {
            "id": "ntp-attack",
            "offset_s": 1,
            "duration_s": 2,
            "context": "ATTACK_SCENARIO",
            "kind": "ntp_request",
            "role": "attack_client",
        }
    ]

    intervals, transitions = acknowledged_actions(
        manifest, runtime_mapping, schedule, 0, 5_000_000_000, 50_000_000
    )

    assert packet_label("10.10.2.2", 17, 1_500_000_000, intervals) == (
        "ATTACK",
        ["ntp-attack"],
    )
    assert ("10.10.2.2", 17) in intervals
    assert transitions[17]


def test_uncertain_and_unmatched_evidence_stays_unknown():
    assert classify_bin({}, uncertain=False) == (
        "UNKNOWN",
        "No target-observed inbound packet in the current bin",
    )
    assert classify_bin({"benign": 1}, uncertain=True)[0] == "UNKNOWN"
    assert classify_bin({"unknown": 1, "attack": 1}, uncertain=False)[0] == "UNKNOWN"
    assert classify_bin({"attack": 1, "benign": 1}, uncertain=False)[0] == "ATTACK"


def test_transition_interval_marks_partial_bins_only():
    marked = set()
    add_transition_interval(
        marked,
        49_000_000,
        51_000_000,
        0,
        200_000_000,
        50_000_000,
    )

    assert marked == {0, 1}
