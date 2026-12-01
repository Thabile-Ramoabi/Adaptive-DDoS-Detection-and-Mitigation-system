from ml.data.census_lstm_ntp_mode7_v34 import classify_candidate


def test_plausible_response_without_direct_flow_match_stays_unknown():
    decision, count = classify_candidate(
        12,
        {"mode7_success_response": 4},
        [],
    )
    assert decision == "NO_DIRECT_CONCORDANT_PACKET_FLOW_WITNESS"
    assert count == 0


def test_mode_bits_or_invalid_mode7_shape_do_not_contradict_protocol():
    decision, count = classify_candidate(
        2,
        {"mode7_invalid": 2},
        [],
    )
    assert decision == "MODE7_CANDIDATE_FORMAT_INVALID_NOT_PROTOCOL_IDENTIFICATION"
    assert count == 0


def test_request_without_successful_response_witness_stays_unknown():
    decision, count = classify_candidate(
        3,
        {"mode7_request": 3},
        [],
    )
    assert decision == "MODE7_NO_SUCCESSFUL_RESPONSE_WITNESS"
    assert count == 0


def test_direct_concordant_attack_flow_and_compatible_packet_support_reference():
    witnesses = [
        {
            "flow_id": 15458,
            "source_label": "DrDoS_NTP",
            "flow_set_quality": "CONCORDANT",
            "packet_flow_associations": 4,
        }
    ]
    decision, count = classify_candidate(
        746,
        {"mode7_success_response": 4, "other_udp": 742},
        witnesses,
    )
    assert decision == "PUBLISHER_ATTACK_DIRECT_PACKET_FLOW_WITNESS_SUPPORTED"
    assert count == 4
