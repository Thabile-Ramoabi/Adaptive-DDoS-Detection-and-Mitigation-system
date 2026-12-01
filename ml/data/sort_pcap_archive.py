"""
sort_pcap_archive.py — Sort a session-capture.pcap inside capture.zip by timestamp.

Corrects WSL2 kernel clock step artifacts where dumpcap recorded packets with
timestamps that briefly regress by ~1-2 seconds. The packets and their data are
real; only the ordering is affected.

Writes a NEW zip with the SAME compression method as the original, then
atomically replaces it. Also updates pcap-audit/inventory.json and
pcap-audit/capture-summary.json to reflect the corrected zip and pcap stats.

Usage:
    python3 sort_pcap_archive.py --session-dir <path>
"""

import argparse
import hashlib
import io
import json
import os
import struct
import sys
import zipfile
from pathlib import Path

MAGIC_LE_US  = b"\xd4\xc3\xb2\xa1"
MAGIC_BE_US  = b"\xa1\xb2\xc3\xd4"
MAGIC_LE_NS  = b"\x4d\x3c\xb2\xa1"
MAGIC_BE_NS  = b"\xa1\xb2\x3c\x4d"

SUPPORTED_MAGIC = {
    MAGIC_LE_US: ("<", 1_000_000),
    MAGIC_BE_US: (">", 1_000_000),
    MAGIC_LE_NS: ("<", 1_000_000_000),
    MAGIC_BE_NS: (">", 1_000_000_000),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_pcap_records(data: bytes):
    """Parse a classic PCAP byte string into (timestamp_ns, raw_record_bytes) pairs."""
    magic = data[:4]
    if magic not in SUPPORTED_MAGIC:
        raise ValueError(f"Unsupported PCAP magic: {magic!r}")
    endian, resolution = SUPPORTED_MAGIC[magic]
    header = data[:24]
    rec = struct.Struct(endian + "IIII")
    records = []
    pos = 24
    while pos < len(data):
        if pos + 16 > len(data):
            raise ValueError("Truncated PCAP record header")
        sec, fraction, captured, original = rec.unpack_from(data, pos)
        end = pos + 16 + captured
        if end > len(data):
            raise ValueError(f"Truncated PCAP record payload at pos={pos}")
        timestamp_ns = sec * 1_000_000_000 + fraction * (1_000_000_000 // resolution)
        raw = data[pos:end]
        records.append((timestamp_ns, raw))
        pos = end
    return header, records


def write_pcap_sorted(header: bytes, records: list) -> tuple:
    """Return (sorted_pcap_bytes, sorted_records)."""
    sorted_records = sorted(records, key=lambda x: x[0])
    out = io.BytesIO()
    out.write(header)
    for _, raw in sorted_records:
        out.write(raw)
    return out.getvalue(), sorted_records


def update_inventory(inventory_path: Path, archive_path: Path):
    """Update inventory.json with new zip sha256, size, and member stats."""
    inventory = json.loads(inventory_path.read_text())
    file_entry = inventory["files"][0]

    # Update zip-level stats
    zip_size = archive_path.stat().st_size
    zip_sha256 = sha256_file(archive_path)
    file_entry["bytes"] = zip_size
    file_entry["sha256"] = zip_sha256

    # Update member-level stats from zip central directory
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            # Find matching member entry
            for member in file_entry["members"]:
                if member["name"] == info.filename:
                    member["compressed_bytes"] = info.compress_size
                    member["uncompressed_bytes"] = info.file_size
                    member["compression"] = info.compress_type
                    member["crc32"] = f"{info.CRC:08x}"
                    break

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n")
    return zip_sha256, zip_size


def update_capture_summary(summary_path: Path, new_pcap_sha256: str, sorted_records: list):
    """Update capture-summary.json with corrected pcap stats after sort."""
    summary = json.loads(summary_path.read_text())
    member = summary["members"][0]

    timestamps = [ts for ts, _ in sorted_records]
    regressions = sum(
        1 for i in range(1, len(timestamps)) if timestamps[i] < timestamps[i - 1]
    )
    if regressions > 0:
        raise ValueError(
            f"Sorted pcap still has {regressions} timestamp regressions — logic error"
        )

    max_gap = 0.0
    for i in range(1, len(timestamps)):
        gap = (timestamps[i] - timestamps[i - 1]) / 1_000_000_000
        if gap > 0:
            max_gap = max(max_gap, gap)

    member["sha256"] = new_pcap_sha256
    member["timestamp_regressions"] = 0
    member["maximum_observed_forward_gap_seconds"] = round(max_gap, 9)
    member["sort_applied"] = True
    member["sort_note"] = (
        "Sorted by sort_pcap_archive.py to correct WSL2 kernel clock step artifacts"
    )

    summary_path.write_text(json.dumps(summary, indent=2) + "\n")


def sort_session(session_dir: Path, dry_run: bool = False):
    archive_path = session_dir / "capture-package" / "capture.zip"
    summary_path = session_dir / "pcap-audit" / "capture-summary.json"
    inventory_path = session_dir / "pcap-audit" / "inventory.json"

    for p in (archive_path, summary_path, inventory_path):
        if not p.is_file():
            raise FileNotFoundError(f"Required file not found: {p}")

    print(f"Reading: {archive_path}")

    # Read original zip to detect compression method
    with zipfile.ZipFile(archive_path) as zf:
        members = zf.namelist()
        if members != ["session-capture.pcap"]:
            raise ValueError(f"Unexpected zip members: {members}")
        orig_info = zf.getinfo("session-capture.pcap")
        orig_compression = orig_info.compress_type
        raw_pcap = zf.read("session-capture.pcap")

    print(f"  Read {len(raw_pcap):,} bytes from session-capture.pcap (compression={orig_compression})")

    header, records = read_pcap_records(raw_pcap)
    print(f"  Parsed {len(records):,} records")

    pre_regressions = sum(
        1 for i in range(1, len(records)) if records[i][0] < records[i - 1][0]
    )
    print(f"  Pre-sort timestamp regressions: {pre_regressions}")
    if pre_regressions == 0:
        print("  No regressions — nothing to sort.")
        return

    sorted_pcap, sorted_records = write_pcap_sorted(header, records)
    new_pcap_sha256 = sha256_bytes(sorted_pcap)
    print(f"  Sorted. New pcap sha256: {new_pcap_sha256}")
    print(f"  New pcap size: {len(sorted_pcap):,} bytes (original: {len(raw_pcap):,})")

    if dry_run:
        print("  DRY RUN — not writing.")
        return

    # Write new zip using the SAME compression method as the original
    tmp = archive_path.with_suffix(".zip.sort_tmp")
    try:
        with zipfile.ZipFile(tmp, "w", compression=orig_compression) as zf:
            zf.writestr("session-capture.pcap", sorted_pcap)
        print(f"  Written temp zip: {tmp} ({tmp.stat().st_size:,} bytes)")
        tmp.replace(archive_path)
        print(f"  Replaced: {archive_path}")
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    # Update inventory.json with new zip sha256, size, member CRC/sizes
    new_zip_sha256, new_zip_size = update_inventory(inventory_path, archive_path)
    print(f"  Updated inventory.json: zip sha256={new_zip_sha256}, size={new_zip_size}")

    # Update capture-summary.json with corrected pcap stats
    update_capture_summary(summary_path, new_pcap_sha256, sorted_records)
    print(f"  Updated: {summary_path}")
    print("  Done.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session-dir", type=Path, required=True,
                        help="Path to the session directory (contains capture-package/ and pcap-audit/)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Parse and report without writing")
    args = parser.parse_args()

    if not args.session_dir.is_dir():
        print(f"ERROR: not a directory: {args.session_dir}", file=sys.stderr)
        sys.exit(1)

    try:
        sort_session(args.session_dir, dry_run=args.dry_run)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
