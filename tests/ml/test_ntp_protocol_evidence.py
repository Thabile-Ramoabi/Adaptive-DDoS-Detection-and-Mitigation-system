import struct

from ml.data.ntp_protocol_evidence import (
    parse_ntp_packet,
    publisher_attack_witness,
)


def ipv4_udp_frame(payload, source_port=634, destination_port=44406):
    udp_length = 8 + len(payload)
    ip_length = 20 + udp_length
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = bytearray(20)
    ipv4[0] = 0x45
    ipv4[2:4] = ip_length.to_bytes(2, "big")
    ipv4[6:8] = (0x4000).to_bytes(2, "big")  # DF is not fragmentation.
    ipv4[8] = 64
    ipv4[9] = 17
    ipv4[12:16] = bytes((172, 16, 0, 5))
    ipv4[16:20] = bytes((192, 168, 50, 1))
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, 0)
    return ethernet + bytes(ipv4) + udp + payload


def mode7_response(sequence=0, response=1, more=1, error=0):
    first = (response << 7) | (more << 6) | (2 << 3) | 7
    header = bytes((first, sequence, 3, 42, error << 4, 6, 0, 72))
    return header + bytes(6 * 72)


def mode7_request():
    first = (2 << 3) | 7
    header = bytes((first, 0, 3, 42, 0, 0, 0, 0))
    return header + bytes(40)


def parse_frame(frame):
    return parse_ntp_packet(frame, len(frame), len(frame), linktype=1)


def test_rfc9327_mode7_response_shape_checks_all_header_lengths():
    parsed = parse_frame(ipv4_udp_frame(mode7_response(sequence=17)))

    assert parsed["format_status"] == "PLAUSIBLE"
    assert parsed["protocol_evidence"] == "NTP_MODE7_REMOTE_FACILITY_FORMAT_PLAUSIBLE"
    assert parsed["mode7"] == {
        "header_hex": "d711032a00060048",
        "response": 1,
        "more": 1,
        "authenticated": 0,
        "sequence": 17,
        "implementation": 3,
        "request_code": 42,
        "error": 0,
        "count": 6,
        "must_be_zero": 0,
        "item_size": 72,
        "implementation_semantics": "UNKNOWN",
        "request_code_semantics": "UNKNOWN",
        "data_length": 432,
        "required_item_data_length": 432,
    }
    assert parsed["udp_ip_lengths_match"] is True
    assert parsed["standard_ntp_port_present"] is False


def test_ascii_options_payload_with_mode_bits_seven_is_not_mode7():
    parsed = parse_frame(ipv4_udp_frame(b"OPTIONS " + bytes(402), 65509, 5060))

    assert parsed["ntp_mode"] == 7
    assert parsed["format_status"] == "INVALID"
    assert parsed["reason"] == "MODE7_RESERVED_BITS_NONZERO"


def test_mode7_packet_alone_does_not_pass_publisher_attack_gate():
    parsed = parse_frame(ipv4_udp_frame(mode7_response()))

    assert publisher_attack_witness(
        source_label="BENIGN",
        flow_association="CONCORDANT",
        tuple_matches=True,
        direction="in",
        packet_destination="192.168.50.1",
        protected_destination="192.168.50.1",
        packet_evidence=parsed,
    ) == (False, "NO_PUBLISHER_ATTACK_ANNOTATION")
    assert publisher_attack_witness(
        source_label="DrDoS_NTP",
        flow_association="UNIQUE_INTERVAL",
        tuple_matches=True,
        direction="in",
        packet_destination="192.168.50.1",
        protected_destination="192.168.50.1",
        packet_evidence=parsed,
    ) == (False, "FLOW_PACKET_ASSOCIATION_NOT_CONCORDANT")


def test_only_inbound_successful_response_can_support_mode7_reference_attack():
    request = parse_frame(ipv4_udp_frame(mode7_request()))
    error_response = parse_frame(ipv4_udp_frame(mode7_response(error=3)))

    assert request["format_status"] == "PLAUSIBLE"
    assert publisher_attack_witness(
        source_label="DrDoS_NTP",
        flow_association="CONCORDANT",
        tuple_matches=True,
        direction="in",
        packet_destination="192.168.50.1",
        protected_destination="192.168.50.1",
        packet_evidence=request,
    ) == (False, "MODE7_PACKET_IS_NOT_A_RESPONSE")
    assert publisher_attack_witness(
        source_label="DrDoS_NTP",
        flow_association="CONCORDANT",
        tuple_matches=True,
        direction="in",
        packet_destination="192.168.50.1",
        protected_destination="192.168.50.1",
        packet_evidence=error_response,
    ) == (False, "MODE7_RESPONSE_REPORTS_OPERATION_ERROR")


def test_truncated_packet_and_fragment_are_not_positive_witnesses():
    frame = ipv4_udp_frame(mode7_response())
    truncated = parse_ntp_packet(frame[:100], 100, len(frame), linktype=1)

    fragment = bytearray(frame)
    fragment[20:22] = (0x2000).to_bytes(2, "big")  # IPv4 MF.
    parsed_fragment = parse_frame(bytes(fragment))

    assert truncated["format_status"] == "UNRESOLVED"
    assert truncated["capture_truncated"] is True
    assert parsed_fragment["reason"] == "FRAGMENTED_UDP_DATAGRAM"


def test_standard_mode4_shape_remains_supported_but_needs_annotation_and_flow():
    first = (4 << 3) | 4
    parsed = parse_frame(ipv4_udp_frame(bytes((first,)) + bytes(47), 123, 123))

    assert parsed["protocol_evidence"] == "NTP_V4_MODE4_PACKET_SHAPE_PLAUSIBLE"
    assert publisher_attack_witness(
        source_label="DrDoS_NTP",
        flow_association="CONCORDANT",
        tuple_matches=True,
        direction="in",
        packet_destination="192.168.50.1",
        protected_destination="192.168.50.1",
        packet_evidence=parsed,
    ) == (True, "PUBLISHER_ATTACK_MODE4_SHAPE_AND_FLOWSET_CONCORDANT")
