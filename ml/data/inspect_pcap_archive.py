"""Read-only ZIP/PCAP audit with full record counts and bounded packet sampling."""

import argparse
import collections
import datetime as dt
import hashlib
import json
import shutil
import socket
import struct
import time
import zipfile
from pathlib import Path

MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
BLOCK = 4 * 1024 * 1024
MAX_PACKET = 16 * 1024 * 1024


def save(path, value):
    path.write_text(
        json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )


def iso(ns):
    if ns is None:
        return None
    seconds, fraction = divmod(ns, 1_000_000_000)
    return (
        dt.datetime.fromtimestamp(seconds, dt.UTC).strftime("%Y-%m-%dT%H:%M:%S")
        + f".{fraction:09d}Z"
    )


def decode(packet, linktype):
    if linktype != 1:
        return {"status": "unsupported_linktype"}
    if len(packet) < 14:
        return {"status": "short_ethernet"}
    offset, ethertype = 14, int.from_bytes(packet[12:14], "big")
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8):
            break
        if len(packet) < offset + 4:
            return {"status": "short_vlan"}
        ethertype = int.from_bytes(packet[offset + 2 : offset + 4], "big")
        offset += 4
    if ethertype == 0x0800:
        if len(packet) < offset + 20 or packet[offset] >> 4 != 4:
            return {"status": "short_or_invalid_ipv4"}
        ihl = (packet[offset] & 15) * 4
        if ihl < 20 or len(packet) < offset + ihl:
            return {"status": "invalid_ipv4_ihl"}
        proto = packet[offset + 9]
        source = socket.inet_ntop(socket.AF_INET, packet[offset + 12 : offset + 16])
        destination = socket.inet_ntop(
            socket.AF_INET, packet[offset + 16 : offset + 20]
        )
        fragment = int.from_bytes(packet[offset + 6 : offset + 8], "big") & 0x1FFF
        offset += ihl
    elif ethertype == 0x86DD:
        if len(packet) < offset + 40:
            return {"status": "short_ipv6"}
        proto = packet[offset + 6]
        source = socket.inet_ntop(socket.AF_INET6, packet[offset + 8 : offset + 24])
        destination = socket.inet_ntop(
            socket.AF_INET6, packet[offset + 24 : offset + 40]
        )
        fragment = 0
        offset += 40
    else:
        return {"status": f"ethertype_0x{ethertype:04x}"}
    result = {
        "status": "ip",
        "source": source,
        "destination": destination,
        "protocol": proto,
    }
    # IPv6 extension chains are intentionally not interpreted as transport headers.
    if (
        not fragment
        and proto in (6, 17)
        and len(packet) >= offset + (20 if proto == 6 else 8)
    ):
        source_port, destination_port = struct.unpack_from("!HH", packet, offset)
        result.update(source_port=source_port, destination_port=destination_port)
        if proto == 6:
            result["tcp_flags"] = packet[offset + 13]
    elif fragment:
        result["transport_unavailable"] = "noninitial_fragment"
    else:
        result["transport_unavailable"] = "not_decoded_or_short"
    return result


def scan_pcap(stream, sample_stride=1000):
    digest = hashlib.sha256()

    def read(size):
        value = stream.read(size)
        digest.update(value)
        return value

    header = read(24)
    if len(header) != 24 or header[:4] not in MAGIC:
        while read(BLOCK):
            pass
        return {
            "format": "unsupported",
            "magic_hex": header[:4].hex(),
            "sha256": digest.hexdigest(),
            "zip_crc_verified": True,
        }
    endian, resolution = MAGIC[header[:4]]
    major, minor, zone, sigfigs, snaplen, network = struct.unpack(
        endian + "HHiIII", header[4:]
    )
    record = struct.Struct(endian + "IIII")
    linktype = network & 0xFFFF
    count = captured_total = original_total = truncations = regressions = 0
    cap_min, cap_max, orig_min, orig_max = None, 0, None, 0
    first = last = minimum = maximum = None
    maximum_gap = 0
    per_second = {}
    sampled = collections.Counter()
    sources, destinations, pairs, services, flags = (
        collections.Counter() for _ in range(5)
    )
    examples = []
    tail = b""
    while True:
        chunk = read(BLOCK)
        if not chunk:
            break
        buffer = tail + chunk
        pos = 0
        while len(buffer) - pos >= 16:
            seconds, fraction, captured, original = record.unpack_from(buffer, pos)
            if captured > MAX_PACKET or fraction >= resolution or captured > snaplen:
                raise ValueError(
                    "Invalid/unbounded PCAP record length or timestamp fraction"
                )
            end = pos + 16 + captured
            if end > len(buffer):
                break
            timestamp = seconds * 1_000_000_000 + fraction * (
                1_000_000_000 // resolution
            )
            if first is None:
                first = minimum = maximum = timestamp
            if last is not None:
                regressions += timestamp < last
                maximum_gap = max(maximum_gap, timestamp - last)
            last = timestamp
            minimum, maximum = min(minimum, timestamp), max(maximum, timestamp)
            count += 1
            captured_total += captured
            original_total += original
            truncations += captured < original
            cap_min, cap_max = (
                captured if cap_min is None else min(cap_min, captured),
                max(cap_max, captured),
            )
            orig_min, orig_max = (
                original if orig_min is None else min(orig_min, original),
                max(orig_max, original),
            )
            if seconds not in per_second:
                if len(per_second) >= 100_000:
                    raise ValueError(
                        "Capture exceeds bounded 100,000-second summary capacity"
                    )
                per_second[seconds] = [0, 0]
            per_second[seconds][0] += 1
            per_second[seconds][1] += original
            if (count - 1) % sample_stride == 0:
                fields = decode(buffer[pos + 16 : min(end, pos + 16 + 256)], linktype)
                sampled[fields["status"]] += 1
                if fields["status"] == "ip":
                    source, destination, protocol = (
                        fields["source"],
                        fields["destination"],
                        fields["protocol"],
                    )
                    sources[source] += 1
                    destinations[destination] += 1
                    pairs[(source, destination)] += 1
                    sampled[f"protocol_{protocol}"] += 1
                    if "destination_port" in fields:
                        services[
                            (destination, fields["destination_port"], protocol)
                        ] += 1
                    if "tcp_flags" in fields:
                        flags[fields["tcp_flags"]] += 1
                    if len(examples) < 5:
                        examples.append({"timestamp_utc": iso(timestamp), **fields})
            pos = end
        tail = buffer[pos:]
    if tail:
        raise ValueError("Incomplete final PCAP record")
    # All per-member counters are bounded by at most member_bytes/16/stride samples.
    return {
        "format": "classic-pcap",
        "version": [major, minor],
        "byte_order": endian,
        "timestamp_ticks_per_second": resolution,
        "header_timezone_correction": zone,
        "sigfigs": sigfigs,
        "snaplen": snaplen,
        "linktype": linktype,
        "packet_count_complete": count,
        "captured_bytes": captured_total,
        "original_bytes": original_total,
        "captured_length_min": cap_min,
        "captured_length_max": cap_max,
        "original_length_min": orig_min,
        "original_length_max": orig_max,
        "truncated_packets": truncations,
        "timestamp_regressions": regressions,
        "maximum_observed_forward_gap_seconds": maximum_gap / 1e9,
        "first_timestamp_utc": iso(first),
        "last_timestamp_utc": iso(last),
        "minimum_timestamp_utc": iso(minimum),
        "maximum_timestamp_utc": iso(maximum),
        "sha256": digest.hexdigest(),
        "zip_crc_verified": True,
        "sample_stride": sample_stride,
        "sample_counts": dict(sampled),
        "top_sources_sample": sources.most_common(10),
        "top_destinations_sample": destinations.most_common(10),
        "top_pairs_sample": [[*k, v] for k, v in pairs.most_common(10)],
        "top_services_sample": [[*k, v] for k, v in services.most_common(10)],
        "tcp_flags_sample": dict(flags),
        "packet_examples_sample": examples,
        "per_second_complete": {str(k): v for k, v in sorted(per_second.items())},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    files = sorted(p for p in args.input_dir.rglob("*") if p.is_file())
    inventory = {
        "disk_before": shutil.disk_usage(args.input_dir)._asdict(),
        "files": [],
    }
    for path in files:
        entry = {"path": str(path), "bytes": path.stat().st_size}
        inventory["files"].append(entry)
        if not zipfile.is_zipfile(path):
            raise ValueError(f"Unsupported archive inventory input: {path}")
        with zipfile.ZipFile(path) as archive:
            entry["members"] = [
                {
                    "name": i.filename,
                    "compressed_bytes": i.compress_size,
                    "uncompressed_bytes": i.file_size,
                    "compression": i.compress_type,
                    "crc32": f"{i.CRC:08x}",
                    "encrypted": bool(i.flag_bits & 1),
                }
                for i in archive.infolist()
            ]
        entry["uncompressed_total_bytes"] = sum(
            i["uncompressed_bytes"] for i in entry["members"]
        )
    save(args.output_dir / "inventory.json", inventory)
    for file_index, path in enumerate(files):
        print(f"Hashing {path.name}", flush=True)
        with path.open("rb") as source:
            inventory["files"][file_index]["sha256"] = hashlib.file_digest(
                source, "sha256"
            ).hexdigest()
        save(args.output_dir / "inventory.json", inventory)
        with zipfile.ZipFile(path) as archive:
            summaries = []
            for number, info in enumerate(archive.infolist()):
                if info.is_dir():
                    continue
                begin = time.perf_counter()
                with archive.open(info) as stream:
                    result = scan_pcap(stream)
                result.update(
                    member=info.filename, seconds_to_scan=time.perf_counter() - begin
                )
                save(args.output_dir / f"member-{number:04d}.json", result)
                summary = {
                    k: v for k, v in result.items() if k != "per_second_complete"
                }
                summaries.append(summary)
                save(
                    args.output_dir / "progress.json",
                    {
                        "completed": len(summaries),
                        "total": len(archive.infolist()),
                        "latest": summary,
                    },
                )
                if number % 10 == 0:
                    print(
                        f"Verified/scanned {number + 1}/{len(archive.infolist())}: {info.filename}; packets={result.get('packet_count_complete')}",
                        flush=True,
                    )
            save(
                args.output_dir / "capture-summary.json",
                {
                    "members": summaries,
                    "disk_after": shutil.disk_usage(args.input_dir)._asdict(),
                    "sample_method": "Every 1000th packet starting at first packet per member; protocol/endpoint/flag results are sampled counts, not full totals. No packet labels assigned.",
                    "all_member_crc_verified": True,
                },
            )


if __name__ == "__main__":
    main()
