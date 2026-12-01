"""Send bounded standard 48-byte NTPv4 client requests to a private lab host."""

import argparse
import datetime as dt
import ipaddress
import json
import random
import socket
import time

RFC1918 = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def is_rfc1918(address):
    return any(address in network for network in RFC1918)


def ntp_v4_client_request():
    """Return the fixed 48-byte client request used in both rate conditions."""
    return bytes([0x23]) + bytes(47)  # LI=0, VN=4, Mode=3


def send_requests(target, port, rate_pps, duration, max_packets, seed):
    address = ipaddress.ip_address(target)
    if address.version != 4 or not is_rfc1918(address):
        raise ValueError("NTP sender only permits an IPv4 private target")
    if not 1 <= rate_pps <= 600 or not 1 <= duration <= 30:
        raise ValueError("Rate/duration outside the bounded lab profile")
    if not 1 <= port <= 65535 or not 1 <= max_packets <= 6000:
        raise ValueError("Port or packet cap outside allowed limits")
    if max_packets > rate_pps * duration:
        raise ValueError("Packet cap cannot exceed rate times duration")

    rng = random.Random(seed)
    payload = ntp_v4_client_request()
    started_at = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds")
    start = time.monotonic()
    deadline = start + duration
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while sent < max_packets and time.monotonic() < deadline:
            sock.sendto(payload, (str(address), port))
            sent += 1
            next_send = start + sent / rate_pps
            next_send += rng.uniform(-0.05, 0.05) / rate_pps
            remaining = min(next_send, deadline) - time.monotonic()
            if remaining > 0 and sent < max_packets:
                time.sleep(remaining)
    stopped_at = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds")
    return {
        "generator": "lstm_udp_ntp_sender.py",
        "target": str(address),
        "destination_port": port,
        "payload_bytes": len(payload),
        "payload_first_octet_hex": payload[0:1].hex(),
        "rate_cap_pps": rate_pps,
        "duration_cap_s": duration,
        "packet_cap": max_packets,
        "packets_sent": sent,
        "seed": seed,
        "start_ack_utc": started_at,
        "stop_ack_utc": stopped_at,
        "acknowledgement_scope": "sendto calls completed on generator host; destination reception is not verified here",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--port", type=int, default=123)
    parser.add_argument("--rate-pps", type=int, required=True)
    parser.add_argument("--duration", type=int, required=True)
    parser.add_argument("--max-packets", type=int, required=True)
    parser.add_argument("--seed", type=int, required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            send_requests(
                args.target,
                args.port,
                args.rate_pps,
                args.duration,
                args.max_packets,
                args.seed,
            )
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
