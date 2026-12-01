"""Bounded NTP packet-shape parsing for reference-label evidence.

Protocol shape is only one part of a publisher-derived label decision. It does
not establish malicious intent, a request-code meaning, or capture completeness.
"""

import ipaddress

MODE7_DATA_MAX = 500
MODE7_REQUEST_DATA_BYTES = 40
SUPPORTED_MODE7_ERRORS = {0, 1, 2, 3, 4, 7}


def parse_ntp_packet(
    frame_prefix: bytes,
    captured_length: int,
    original_length: int,
    linktype: int,
) -> dict:
    """Parse bounded Ethernet/IPv4/UDP NTP evidence from a packet prefix.

    ``frame_prefix`` may be shorter than the complete captured frame, as it is
    when supplied by the bounded PCAP iterator. The capture lengths and IP/UDP
    declarations are checked separately, so a prefix cap is not mistaken for
    a truncated packet.
    """
    result = {
        "format_status": "UNRESOLVED",
        "protocol_evidence": "UNRESOLVED_PACKET_FORMAT",
        "linktype": linktype,
        "captured_length": captured_length,
        "original_length": original_length,
        "capture_truncated": captured_length < original_length,
    }
    if linktype != 1:
        result["reason"] = "UNSUPPORTED_LINKTYPE"
        return result
    if len(frame_prefix) < 14:
        result["reason"] = "SHORT_ETHERNET_HEADER"
        return result

    network_offset = 14
    ethertype = int.from_bytes(frame_prefix[12:14], "big")
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8):
            break
        if len(frame_prefix) < network_offset + 4:
            result["reason"] = "SHORT_VLAN_HEADER"
            return result
        ethertype = int.from_bytes(
            frame_prefix[network_offset + 2 : network_offset + 4], "big"
        )
        network_offset += 4
    if ethertype != 0x0800:
        result["reason"] = "UNSUPPORTED_NETWORK_PROTOCOL"
        return result
    if len(frame_prefix) < network_offset + 20:
        result["reason"] = "SHORT_IPV4_HEADER"
        return result

    ip_start = network_offset
    version_ihl = frame_prefix[ip_start]
    ihl = (version_ihl & 0x0F) * 4
    ip_length = int.from_bytes(frame_prefix[ip_start + 2 : ip_start + 4], "big")
    fragment_bits = int.from_bytes(frame_prefix[ip_start + 6 : ip_start + 8], "big")
    protocol = frame_prefix[ip_start + 9]
    result.update(
        source=str(ipaddress.IPv4Address(frame_prefix[ip_start + 12 : ip_start + 16])),
        destination=str(
            ipaddress.IPv4Address(frame_prefix[ip_start + 16 : ip_start + 20])
        ),
        ip_length=ip_length,
        ip_header_length=ihl,
        ip_fragment_bits=fragment_bits,
        protocol=protocol,
    )
    if ihl < 20 or len(frame_prefix) < ip_start + ihl:
        result.update(reason="INVALID_OR_SHORT_IPV4_HEADER", format_status="INVALID")
        return result
    if protocol != 17:
        result["reason"] = "NOT_UDP"
        return result
    if fragment_bits & 0x2000 or fragment_bits & 0x1FFF:
        result["reason"] = "FRAGMENTED_UDP_DATAGRAM"
        return result
    if ip_length < ihl + 8:
        result.update(reason="IP_LENGTH_TOO_SHORT_FOR_UDP", format_status="INVALID")
        return result
    if captured_length < network_offset + ip_length:
        result["reason"] = "CAPTURED_FRAME_SHORTER_THAN_IP_DECLARATION"
        return result

    udp_start = ip_start + ihl
    if len(frame_prefix) < udp_start + 8:
        result["reason"] = "SHORT_UDP_HEADER_IN_PREFIX"
        return result
    source_port = int.from_bytes(frame_prefix[udp_start : udp_start + 2], "big")
    destination_port = int.from_bytes(
        frame_prefix[udp_start + 2 : udp_start + 4], "big"
    )
    udp_length = int.from_bytes(frame_prefix[udp_start + 4 : udp_start + 6], "big")
    ip_payload_length = ip_length - ihl
    result.update(
        source_port=source_port,
        destination_port=destination_port,
        udp_length=udp_length,
        udp_payload_length=max(0, udp_length - 8),
        udp_ip_lengths_match=udp_length == ip_payload_length,
        standard_ntp_port_present=source_port == 123 or destination_port == 123,
    )
    if udp_length < 8 or udp_length != ip_payload_length:
        result.update(reason="UDP_IP_LENGTH_MISMATCH", format_status="INVALID")
        return result
    if captured_length < original_length:
        result["reason"] = "CAPTURE_RECORD_TRUNCATED"
        return result

    payload_start = udp_start + 8
    if len(frame_prefix) < payload_start + 1:
        result["reason"] = "EMPTY_OR_UNAVAILABLE_UDP_PAYLOAD"
        return result
    first = frame_prefix[payload_start]
    version = (first >> 3) & 0x07
    mode = first & 0x07
    app_length = udp_length - 8
    result.update(ntp_version=version, ntp_mode=mode, ntp_payload_length=app_length)

    if mode == 4 and 1 <= version <= 4:
        if app_length < 48:
            result.update(
                reason="MODE4_SHORTER_THAN_BASE_NTP_HEADER", format_status="INVALID"
            )
            return result
        result.update(
            format_status="PLAUSIBLE",
            protocol_evidence="NTP_V4_MODE4_PACKET_SHAPE_PLAUSIBLE",
            reason="STANDARD_NTP_SERVER_MODE4_SHAPE",
        )
        return result

    if mode != 7:
        result.update(
            format_status="OTHER_UDP",
            protocol_evidence="NOT_NTP_MODE4_OR_MODE7",
            reason="UDP_FIRST_OCTET_NOT_SUPPORTED_NTP_MODE",
        )
        return result
    if not 1 <= version <= 4:
        result.update(reason="MODE7_UNSUPPORTED_VERSION", format_status="INVALID")
        return result
    if app_length < 8 or len(frame_prefix) < payload_start + 8:
        result.update(reason="MODE7_HEADER_TRUNCATED", format_status="INVALID")
        return result

    header = frame_prefix[payload_start : payload_start + 8]
    response = (header[0] >> 7) & 1
    more = (header[0] >> 6) & 1
    authenticated = (header[1] >> 7) & 1
    sequence = header[1] & 0x7F
    implementation = header[2]
    request_code = header[3]
    error = (header[4] >> 4) & 0x0F
    count = ((header[4] & 0x0F) << 8) | header[5]
    must_be_zero = (header[6] >> 4) & 0x0F
    item_size = ((header[6] & 0x0F) << 8) | header[7]
    result.update(
        mode7={
            "header_hex": header.hex(),
            "response": response,
            "more": more,
            "authenticated": authenticated,
            "sequence": sequence,
            "implementation": implementation,
            "request_code": request_code,
            "error": error,
            "count": count,
            "must_be_zero": must_be_zero,
            "item_size": item_size,
            "implementation_semantics": "UNKNOWN",
            "request_code_semantics": "UNKNOWN",
        }
    )

    if implementation == 255:
        result.update(
            reason="MODE7_RESERVED_IMPLEMENTATION", format_status="UNRESOLVED"
        )
        return result
    if error not in SUPPORTED_MODE7_ERRORS:
        result.update(reason="MODE7_UNLISTED_ERROR_CODE", format_status="UNRESOLVED")
        return result
    if must_be_zero != 0:
        result.update(reason="MODE7_RESERVED_BITS_NONZERO", format_status="INVALID")
        return result
    if count > MODE7_DATA_MAX or item_size > MODE7_DATA_MAX:
        result.update(
            reason="MODE7_COUNT_OR_ITEM_SIZE_OUT_OF_RANGE", format_status="INVALID"
        )
        return result
    if response == 0 and (error != 0 or more != 0):
        result.update(
            reason="MODE7_REQUEST_FLAGS_OR_ERROR_INVALID", format_status="INVALID"
        )
        return result
    if authenticated:
        # The RFC makes the authentication trailer implementation-specific.
        # Do not guess its length and accidentally count it as response data.
        result.update(
            reason="MODE7_AUTHENTICATOR_LENGTH_UNRESOLVED", format_status="UNRESOLVED"
        )
        return result

    data_length = app_length - 8
    result["mode7"]["data_length"] = data_length
    result["mode7"]["required_item_data_length"] = count * item_size
    if response == 0:
        if data_length != MODE7_REQUEST_DATA_BYTES:
            result.update(
                reason="MODE7_REQUEST_DATA_LENGTH_MISMATCH", format_status="INVALID"
            )
            return result
    elif data_length > MODE7_DATA_MAX:
        result.update(
            reason="MODE7_RESPONSE_DATA_EXCEEDS_500_BYTES", format_status="INVALID"
        )
        return result
    if count * item_size > data_length:
        result.update(
            reason="MODE7_DATA_SHORTER_THAN_COUNT_TIMES_SIZE", format_status="INVALID"
        )
        return result
    result.update(
        format_status="PLAUSIBLE",
        protocol_evidence="NTP_MODE7_REMOTE_FACILITY_FORMAT_PLAUSIBLE",
        reason="RFC9327_APPENDIX_A_SHAPE_AND_LENGTHS_CONSISTENT",
    )
    return result


def publisher_attack_witness(
    *,
    source_label: str,
    flow_association: str,
    tuple_matches: bool,
    direction: str,
    packet_destination: str,
    protected_destination: str,
    packet_evidence: dict,
) -> tuple[bool, str]:
    """Gate a publisher-derived DrDoS_NTP witness using separate evidence axes."""
    if source_label != "DrDoS_NTP":
        return False, "NO_PUBLISHER_ATTACK_ANNOTATION"
    if flow_association != "CONCORDANT":
        return False, "FLOW_PACKET_ASSOCIATION_NOT_CONCORDANT"
    if not tuple_matches:
        return False, "FLOW_PACKET_TUPLE_MISMATCH"
    if direction != "in":
        return False, "NOT_INBOUND_TO_PROTECTED_GROUP"
    if packet_destination != protected_destination:
        return False, "PACKET_NOT_DIRECTED_TO_PROTECTED_DESTINATION"
    if (
        packet_evidence.get("protocol_evidence")
        == "NTP_V4_MODE4_PACKET_SHAPE_PLAUSIBLE"
    ):
        return True, "PUBLISHER_ATTACK_MODE4_SHAPE_AND_FLOWSET_CONCORDANT"
    if (
        packet_evidence.get("protocol_evidence")
        == "NTP_MODE7_REMOTE_FACILITY_FORMAT_PLAUSIBLE"
    ):
        mode7 = packet_evidence.get("mode7", {})
        if mode7.get("response") != 1:
            return False, "MODE7_PACKET_IS_NOT_A_RESPONSE"
        if mode7.get("error") != 0:
            return False, "MODE7_RESPONSE_REPORTS_OPERATION_ERROR"
        return True, "PUBLISHER_ATTACK_MODE7_RESPONSE_SHAPE_AND_FLOWSET_CONCORDANT"
    return False, "PROTOCOL_MECHANISM_NOT_SUPPORTED_BY_PACKET_SHAPE"
