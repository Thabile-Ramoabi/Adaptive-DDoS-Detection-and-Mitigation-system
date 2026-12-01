from itertools import pairwise

import pytest

from ml.data.attach_lstm_v34_expansion import (
    CORE_END_NS,
    CORE_START_NS,
    copied_label_fields,
    resolve_reference_label,
)
from ml.data.collect_lstm_namespace_session import (
    DEFAULT_CONFIG,
    action_command,
    ipv4_address_owned,
    load_config,
    plan,
    runtime_exec_command,
    schedule_for_session,
    validate_runtime_mapping,
)
from ml.data.lstm_udp_ntp_sender import ntp_v4_client_request, send_requests
from network.mininet.ntp_server import response_for


def test_v34_reference_copy_is_exact_and_outside_scope_stays_unknown():
    row = {
        "label": "ATTACK",
        "evidence_level": "PUBLISHER_ATTACK_PACKET_AND_DIRECT_CONCORDANT_FLOW_WITNESS",
        "reason": "Existing evidence",
        "label_valid": True,
        "evidence_flow_ids": [123],
        "reference_attack_family": "DrDoS_NTP",
        "attack_supported_records": 2,
        "protocol_mechanism_evidence": {"mode7_success_response": 2},
    }
    mapping = {("protected-50-1-udp-any", CORE_START_NS): row}
    assert (
        resolve_reference_label("protected-50-1-udp-any", CORE_START_NS, mapping) is row
    )
    assert (
        resolve_reference_label("protected-50-1-udp-any", CORE_END_NS, mapping) is None
    )
    assert (
        resolve_reference_label("protected-50-1-udp-any", CORE_START_NS - 1, mapping)
        is None
    )
    assert copied_label_fields(None)["label"] == "UNKNOWN"
    copied = copied_label_fields(row)
    assert copied["attack_supported_records"] == 2
    assert copied["protocol_mechanism_evidence"] == {"mode7_success_response": 2}
    with pytest.raises(ValueError, match="does not cover"):
        resolve_reference_label("protected-50-1-tcp-any", CORE_START_NS, mapping)


def test_all_reserved_modeling_sessions_are_paired_and_smoke_is_excluded():
    config, sessions = load_config(DEFAULT_CONFIG)
    for session_id in (
        "lab-train-01",
        "lab-train-02",
        "lab-validation-01",
        "lab-validation-02",
        "lab-test-01",
        "lab-test-02",
    ):
        session = sessions[session_id]
        actions = schedule_for_session(config, session)
        contexts = {action["context"] for action in actions}
        assert {"BENIGN_SCENARIO", "ATTACK_SCENARIO"} <= contexts
    smoke = sessions["lab-smoke-benign-01"]
    assert smoke["split"] == "smoke_only"
    assert "ATTACK_SCENARIO" not in {
        action["context"] for action in schedule_for_session(config, smoke)
    }


def test_iperf3_actions_leave_a_teardown_gap_before_reusing_port_5201():
    config, _ = load_config(DEFAULT_CONFIG)
    schedules = (
        config["action_schedule"],
        config["smoke_action_schedule"],
    )
    for schedule in schedules:
        iperf_actions = sorted(
            (
                action
                for action in schedule
                if action["kind"] in {"iperf_tcp", "iperf_udp"}
            ),
            key=lambda action: action["offset_s"],
        )
        for previous, current in pairwise(iperf_actions):
            assert current["offset_s"] >= (
                previous["offset_s"] + previous["duration_s"] + 2
            )


def test_plan_has_benign_ntp_and_paired_attack_ntp_without_starting_traffic():
    config, sessions = load_config(DEFAULT_CONFIG)
    smoke_plan = plan(
        config, sessions["lab-smoke-benign-01"], "lab-smoke-benign-01", "eth-test"
    )
    assert smoke_plan["traffic_started"] is False
    assert any(
        phase["service_port"] == 123
        and phase["scheduled_context_only"] == "BENIGN_SCENARIO"
        for phase in smoke_plan["phases"]
    )
    paired = plan(config, sessions["lab-test-02"], "lab-test-02", "eth-test")
    benign_ntp = [
        phase
        for phase in paired["phases"]
        if phase["service_port"] == 123
        and phase["scheduled_context_only"] == "BENIGN_BACKGROUND_DURING_ATTACK"
    ]
    attack_ntp = [
        phase
        for phase in paired["phases"]
        if phase["service_port"] == 123
        and phase["scheduled_context_only"] == "ATTACK_SCENARIO"
    ]
    assert benign_ntp and attack_ntp
    assert benign_ntp[0]["transport_protocol"] == attack_ntp[0]["transport_protocol"]
    assert (
        benign_ntp[0]["application_protocol"] == attack_ntp[0]["application_protocol"]
    )
    assert "not a reflection" in attack_ntp[0]["scenario_description"]
    assert (
        attack_ntp[0]["command"][attack_ntp[0]["command"].index("--rate-pps") + 1]
        == "600"
    )


def test_plan_never_uses_unverified_placeholder_runtime_names():
    config, sessions = load_config(DEFAULT_CONFIG)
    smoke_plan = plan(config, sessions["lab-smoke-benign-01"], "lab-smoke-benign-01")
    assert smoke_plan["capture_namespace"] is None
    assert smoke_plan["capture_interface"] is None
    assert all(phase["generator_namespace"] is None for phase in smoke_plan["phases"])
    assert smoke_plan["runtime_mapping_status"] == "NOT_PROVIDED"


def test_unverified_runtime_mapping_cannot_authorize_collection():
    config, _ = load_config(DEFAULT_CONFIG)
    with pytest.raises(ValueError, match="VERIFIED"):
        validate_runtime_mapping(
            {
                "status": "BLOCKED_UNVERIFIED",
                "namespace_roles": {},
            },
            config,
        )


def test_runtime_mapping_must_evidence_both_capture_directions():
    config, _ = load_config(DEFAULT_CONFIG)
    roles = {
        "observation_router": "observe",
        "legitimate_client": "client",
        "traffic_testing_client": "test-client",
        "protected_server": "server",
    }
    subjects = [
        *roles,
        "observation_interface",
        "protected_address",
        "capture_link_type",
    ]
    mapping = {
        "status": "VERIFIED",
        "namespace_roles": roles,
        "protected_address": "192.168.50.1",
        "observation_interface": "eth-test",
        "capture_link_type": "ethernet",
        "bidirectional_capture_verified": True,
        "capture_path_evidence": [
            {"direction": "inbound", "evidence": "observed route and link path"}
        ],
        "isolated_lab_verified": True,
        "isolation_evidence": [{"evidence": "isolated virtual switch"}],
        "mapping_evidence": [
            {"subject": subject, "evidence": "existing namespace inventory"}
            for subject in subjects
        ],
    }
    with pytest.raises(ValueError, match="inbound and outbound"):
        validate_runtime_mapping(mapping, config)


def test_mininet_runtime_mapping_uses_process_owned_node_namespaces():
    config, _ = load_config(DEFAULT_CONFIG)
    roles = {
        "observation_router": "internal-e",
        "legitimate_client": "legitimate-client",
        "traffic_testing_client": "traffic-testing-client",
        "protected_server": "protected-server",
    }
    subjects = [
        *roles,
        "observation_interface",
        "protected_address",
        "capture_link_type",
    ]
    mapping = {
        "status": "VERIFIED",
        "runtime_backend": "mininet",
        "namespace_roles": roles,
        "namespace_process_ids": {
            "internal-e": 120,
            "legitimate-client": 121,
            "traffic-testing-client": 122,
            "protected-server": 123,
        },
        "protected_address": "192.168.50.1",
        "observation_interface": "internal-e-eth2",
        "capture_link_type": "ethernet",
        "bidirectional_capture_verified": True,
        "capture_path_evidence": [
            {"direction": "inbound", "evidence": "verified ingress path"},
            {"direction": "outbound", "evidence": "verified return path"},
        ],
        "isolated_lab_verified": True,
        "isolation_evidence": [{"evidence": "no external interface or route"}],
        "mapping_evidence": [
            {"subject": subject, "evidence": "active Mininet topology"}
            for subject in subjects
        ],
    }
    interface, runtime_roles = validate_runtime_mapping(mapping, config)
    assert interface == "internal-e-eth2"
    assert runtime_roles["capture"] == "internal-e"
    assert runtime_roles["benign_client"] == "legitimate-client"
    assert runtime_exec_command(mapping, "legitimate-client", "ip", "route") == [
        "mnexec",
        "-a",
        "121",
        "ip",
        "route",
    ]

    mapping["namespace_process_ids"].pop("protected-server")
    with pytest.raises(ValueError, match="process ID"):
        validate_runtime_mapping(mapping, config)


def test_syn_generator_command_stays_bounded_and_targets_private_server():
    config, sessions = load_config(DEFAULT_CONFIG)
    attack = next(
        action for action in config["action_schedule"] if action["kind"] == "syn"
    )
    command = action_command(attack, sessions["lab-test-02"], config)
    assert command[0] == "nping"
    assert command[command.index("--count") + 1] == "3000"
    assert command[-1] == "192.168.50.1"


def test_preflight_recognizes_protected_address_with_prefix_length():
    assert ipv4_address_owned(
        "2: eth0 inet 192.168.50.1/24 brd 192.168.50.255", "192.168.50.1"
    )
    assert not ipv4_address_owned("2: eth0 inet 192.168.50.2/24", "192.168.50.1")


def test_udp_ntp_payload_and_sender_bounds_are_explicit():
    payload = ntp_v4_client_request()
    assert len(payload) == 48
    assert payload[0] == 0x23  # NTPv4 client mode
    with pytest.raises(ValueError, match="private target"):
        send_requests("198.51.100.7", 123, 1, 1, 1, 1)
    with pytest.raises(ValueError, match="rate times duration"):
        send_requests("192.168.50.1", 123, 1, 1, 2, 1)


def test_controlled_ntp_responder_returns_a_48_byte_server_packet():
    request = bytearray(ntp_v4_client_request())
    request[40:48] = b"clientts"
    response = response_for(bytes(request), 1_700_000_000.0, 1_700_000_001.0)
    assert response is not None
    assert len(response) == 48
    assert response[0] == 0x24
    assert response[1] == 1
    assert response[24:32] == b"clientts"
    assert response_for(bytes(request[:-1]), 1_700_000_000.0, 1_700_000_001.0) is None
