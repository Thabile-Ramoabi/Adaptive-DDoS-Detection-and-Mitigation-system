"""Create a conservative, auditable CIC-DDoS-2019 working copy."""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import math
import os
import sys
from collections import Counter
from pathlib import Path
from typing import TextIO

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = PROJECT_ROOT / "data" / "raw" / "cic-ddos-2019" / "cic-ddos-2019.csv"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "processed" / "cic-ddos-2019" / "cleaned.csv.gz"
DUPLICATE_COLUMN = "Fwd Header Length.1"
DUPLICATE_SOURCE = "Fwd Header Length"
NONNEGATIVE_COLUMNS = (
    "Fwd Header Length",
    "Bwd Header Length",
    "min_seg_size_forward",
)
NONFINITE_COLUMNS = ("Flow Bytes/s", "Flow Packets/s")
WINDOW_COLUMNS = ("Init_Win_bytes_forward", "Init_Win_bytes_backward")
ROW_INDEX_COLUMN = "Unnamed: 0"


def open_text(path: Path, mode: str) -> TextIO:
    """Open UTF-8 text, using gzip when the path ends in .gz."""
    if path.suffix.lower() == ".gz":
        gzip_mode = "rt" if "r" in mode else "wt"
        return gzip.open(path, gzip_mode, encoding="utf-8-sig" if "r" in mode else "utf-8", newline="")
    return path.open(mode, encoding="utf-8-sig" if "r" in mode else "utf-8", newline="")


def parse_number(value: str) -> float | None:
    try:
        return float(value)
    except ValueError:
        return None


def clean_csv(input_path: Path, output_path: Path) -> dict[str, object]:
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must differ so the source CSV remains untouched")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_suffix = ".tmp.gz" if output_path.suffix.lower() == ".gz" else ".tmp"
    temporary_path = output_path.with_name(output_path.name + temporary_suffix)
    audit: dict[str, object] = {
        "input_file": str(input_path),
        "output_file": str(output_path),
        "rows_written": 0,
        "input_columns": 0,
        "output_columns": 0,
        "dropped_columns": {},
        "duplicate_check": {
            "source_column": DUPLICATE_SOURCE,
            "duplicate_column": DUPLICATE_COLUMN,
            "compared_rows": 0,
            "mismatches": 0,
        },
        "blanked_negative_values": Counter(),
        "blanked_nonfinite_values": Counter(),
        "blanked_non_numeric_values": Counter(),
        "negative_init_window_values_preserved": Counter(),
        "negative_init_window_breakdown": [],
        "malformed_rows": 0,
        "policies": [
            f"Drop {DUPLICATE_COLUMN} only after verifying exact row-wise agreement with {DUPLICATE_SOURCE}.",
            f"Drop {ROW_INDEX_COLUMN} as a source row index when present.",
            "Replace negative header-length and minimum-segment-size values with blanks in the processed copy.",
            "Replace non-finite or non-numeric Flow Bytes/s and Flow Packets/s values with blanks.",
            "Preserve negative Init_Win_bytes_forward/backward values unchanged pending protocol-specific review.",
            "Trim surrounding whitespace from cell values; preserve labels without relabeling.",
            "Preserve all well-formed rows; do not impute, resample, or drop rows.",
        ],
    }
    counters = {
        "blanked_negative_values": Counter(),
        "blanked_nonfinite_values": Counter(),
        "blanked_non_numeric_values": Counter(),
        "negative_init_window_values_preserved": Counter(),
        "negative_init_window_breakdown": Counter(),
    }
    duplicate_check = audit["duplicate_check"]
    assert isinstance(duplicate_check, dict)

    try:
        with open_text(input_path, "r") as source:
            reader = csv.reader(source)
            try:
                raw_header = next(reader)
            except StopIteration as exc:
                raise ValueError("Input CSV is empty") from exc
            header = [name.strip() for name in raw_header]
            if len(header) != len(set(header)):
                raise ValueError("Header contains duplicate names after trimming whitespace")
            missing_required = sorted(
                set(NONNEGATIVE_COLUMNS + NONFINITE_COLUMNS + WINDOW_COLUMNS + ("Label", "Protocol")) - set(header)
            )
            if missing_required:
                raise ValueError(f"Missing required columns: {', '.join(missing_required)}")
            if DUPLICATE_COLUMN not in header or DUPLICATE_SOURCE not in header:
                raise ValueError(
                    f"Expected both {DUPLICATE_SOURCE!r} and {DUPLICATE_COLUMN!r}; "
                    "inspect the header before cleaning this file."
                )

            duplicate_index = header.index(DUPLICATE_COLUMN)
            source_index = header.index(DUPLICATE_SOURCE)
            dropped = [DUPLICATE_COLUMN]
            if ROW_INDEX_COLUMN in header:
                dropped.append(ROW_INDEX_COLUMN)
            output_header = [name for name in header if name not in dropped]
            output_indices = [index for index, name in enumerate(header) if name not in dropped]
            column_indices = {name: index for index, name in enumerate(header)}
            audit["input_columns"] = len(header)
            audit["output_columns"] = len(output_header)
            audit["dropped_columns"] = {name: "verified duplicate" if name == DUPLICATE_COLUMN else "source row index" for name in dropped}

            # Do not leave a misleading partial output on header or row-validation failure.
            with open_text(temporary_path, "w") as destination:
                writer = csv.writer(destination)
                writer.writerow(output_header)
                for line_number, row in enumerate(reader, start=2):
                    if not row:
                        continue
                    if len(row) != len(header):
                        audit["malformed_rows"] = int(audit["malformed_rows"]) + 1
                        raise ValueError(
                            f"Malformed row at CSV line {line_number}: expected {len(header)} fields, got {len(row)}"
                        )

                    values = [value.strip() for value in row]
                    duplicate_check["compared_rows"] += 1
                    if values[source_index] != values[duplicate_index]:
                        duplicate_check["mismatches"] += 1
                        raise ValueError(
                            f"Duplicate-column mismatch at CSV line {line_number}: "
                            f"{DUPLICATE_SOURCE}={values[source_index]!r}, "
                            f"{DUPLICATE_COLUMN}={values[duplicate_index]!r}"
                        )

                    for column in NONNEGATIVE_COLUMNS:
                        index = column_indices[column]
                        number = parse_number(values[index])
                        if number is not None and number < 0:
                            counters["blanked_negative_values"][column] += 1
                            values[index] = ""

                    for column in NONFINITE_COLUMNS:
                        index = column_indices[column]
                        number = parse_number(values[index])
                        if number is None:
                            if values[index]:
                                counters["blanked_non_numeric_values"][column] += 1
                                values[index] = ""
                        elif not math.isfinite(number):
                            counters["blanked_nonfinite_values"][column] += 1
                            values[index] = ""

                    for column in WINDOW_COLUMNS:
                        index = column_indices[column]
                        number = parse_number(values[index])
                        if number is not None and number < 0:
                            counters["negative_init_window_values_preserved"][column] += 1
                            counters["negative_init_window_breakdown"][(
                                column,
                                values[column_indices["Protocol"]],
                                values[column_indices["Label"]],
                                values[index],
                            )] += 1

                    writer.writerow([values[index] for index in output_indices])
                    audit["rows_written"] = int(audit["rows_written"]) + 1

        os.replace(temporary_path, output_path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    for key, counter in counters.items():
        if key == "negative_init_window_breakdown":
            audit[key] = [
                {
                    "column": column,
                    "protocol": protocol,
                    "label": label,
                    "value": value,
                    "rows": count,
                }
                for (column, protocol, label, value), count in sorted(counter.items())
            ]
        else:
            audit[key] = dict(counter)
    audit_path = output_path.with_name(output_path.name.removesuffix(".gz").removesuffix(".csv") + "-audit.json")
    audit["audit_file"] = str(audit_path)
    audit_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    return audit


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Stream a conservative CIC-DDoS-2019 cleaned copy and write an audit report."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="Source CSV file")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Processed CSV or .csv.gz path")
    args = parser.parse_args()
    if not args.input.is_file():
        print(f"Input CSV not found: {args.input}", file=sys.stderr)
        return 2
    try:
        audit = clean_csv(args.input, args.output)
    except (OSError, csv.Error, ValueError) as exc:
        print(f"Cleaning failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(audit, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
