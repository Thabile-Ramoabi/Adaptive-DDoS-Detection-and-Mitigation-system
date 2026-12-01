"""Small controlled NTPv4 responder for the isolated collection lab."""

import argparse
import datetime as dt
import json
import signal
import socket
import struct
import time

NTP_EPOCH_OFFSET = 2_208_988_800
REQUEST_SIZE = 48


def ntp_timestamp(moment):
    seconds = int(moment) + NTP_EPOCH_OFFSET
    fraction = int((moment % 1) * (1 << 32))
    return struct.pack("!II", seconds, fraction)


def response_for(request, received_at, transmitted_at):
    if len(request) != REQUEST_SIZE:
        return None
    response = bytearray(REQUEST_SIZE)
    response[0] = 0x24
    response[1] = 1
    response[2] = 4
    response[3] = 0xFA
    response[12:16] = b"LOCL"
    response[24:32] = request[40:48]
    response[32:40] = ntp_timestamp(received_at)
    response[40:48] = ntp_timestamp(transmitted_at)
    return bytes(response)


def serve(address, port):
    running = True
    requests = 0

    def stop(signum, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((address, port))
        sock.settimeout(0.25)
        print(
            json.dumps(
                {
                    "event": "listening",
                    "address": address,
                    "port": port,
                    "protocol": "NTPv4",
                    "started_utc": dt.datetime.now(dt.UTC).isoformat(),
                }
            ),
            flush=True,
        )
        while running:
            try:
                request, peer = sock.recvfrom(2048)
            except TimeoutError:
                continue
            received_at = time.time()
            response = response_for(request, received_at, time.time())
            if response is not None and request[0] & 0x7:
                sock.sendto(response, peer)
                requests += 1
        print(json.dumps({"event": "stopped", "valid_requests": requests}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", default="192.168.50.1")
    parser.add_argument("--port", type=int, default=123)
    args = parser.parse_args()
    serve(args.address, args.port)


if __name__ == "__main__":
    main()
