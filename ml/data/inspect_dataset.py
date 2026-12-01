"""Stream basic schema and data-quality statistics for local CIC-DDoS CSV files."""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = PROJECT_ROOT / "data" / "raw"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "interim" / "cic-ddos-2019" / "profile-audit.json"
TEXT_COLUMNS = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "SimillarHTTP",
    "Label",
}


def profile_csv(path: Path) -> dict[str, Any]:
    with path.open("r", newline="", encoding="utf-8-sig") as source:
        reader = csv.reader(source)
        try:
            header = [name.strip() for name in next(reader)]
        except StopIteration as exc:
            raise ValueError("CSV is empty") from exc

        if not header:
            raise ValueError("CSV has no header")

        blank_counts = [0] * len(header)
        non_numeric_counts = [0] * len(header)
        non_finite_counts = [0] * len(header)
        numeric_min: list[float | None] = [None] * len(header)
        numeric_max: list[float | None] = [None] * len(header)
        labels: Counter[str] = Counter()
        label_index = header.index("Label") if "Label" in header else None
        row_count = 0
        malformed_rows = 0
        duplicate_comparisons = []
        for index, name in enumerate(header):
            base = re.sub(r"\.\d+$", "", name)
            if base != name and base in header:
                duplicate_comparisons.append({
                    "column": name, "base_column": base,
                    "column_index": index, "base_index": header.index(base),
                    "compared_rows": 0, "mismatch_rows": 0, "examples": [],
                })
        negative_counts = [0] * len(header)
        negative_examples: list[list[dict[str, Any]]] = [[] for _ in header]
        extreme_examples: list[dict[str, Any]] = [{} for _ in header]

        for row in reader:
            if not row:
                continue
            row_count += 1
            if len(row) != len(header):
                malformed_rows += 1

            for comparison in duplicate_comparisons:
                left_index, right_index = comparison["column_index"], comparison["base_index"]
                left = row[left_index].strip() if left_index < len(row) else None
                right = row[right_index].strip() if right_index < len(row) else None
                comparison["compared_rows"] += 1
                equal = left == right and left is not None
                if not equal and left is not None and right is not None:
                    try:
                        equal = float(left) == float(right)
                    except ValueError:
                        pass
                if not equal:
                    comparison["mismatch_rows"] += 1
                    if len(comparison["examples"]) < 5:
                        comparison["examples"].append({"row": row_count, "column_value": left, "base_value": right})

            for index, name in enumerate(header):
                value = row[index].strip() if index < len(row) else ""
                if not value:
                    blank_counts[index] += 1
                    continue
                if name in TEXT_COLUMNS:
                    continue
                try:
                    number = float(value)
                except ValueError:
                    non_numeric_counts[index] += 1
                    continue
                if not math.isfinite(number):
                    non_finite_counts[index] += 1
                    continue
                example = {"row": row_count, "value": value}
                if number < 0:
                    negative_counts[index] += 1
                    if len(negative_examples[index]) < 5:
                        negative_examples[index].append(example)
                if numeric_min[index] is None or number < numeric_min[index]:
                    numeric_min[index] = number
                    extreme_examples[index]["minimum"] = example
                if numeric_max[index] is None or number > numeric_max[index]:
                    numeric_max[index] = number
                    extreme_examples[index]["maximum"] = example

            if label_index is not None and label_index < len(row):
                label = row[label_index].strip()
                labels[label or "<blank>"] += 1

    normalized_counts = Counter(header)
    exact_duplicates = sorted(name for name, count in normalized_counts.items() if count > 1)
    duplicate_bases: dict[str, list[str]] = {}
    for name in header:
        base = re.sub(r"\.\d+$", "", name)
        if base != name:
            duplicate_bases.setdefault(base, [base]).append(name)

    columns = []
    for index, name in enumerate(header):
        item: dict[str, Any] = {
            "name": name,
            "blank_rows": blank_counts[index],
            "non_numeric_rows": non_numeric_counts[index],
            "non_finite_rows": non_finite_counts[index],
        }
        if numeric_min[index] is not None:
            item["min"] = numeric_min[index]
            item["max"] = numeric_max[index]
        columns.append(item)

    return {
        "file": path.name,
        "size_bytes": path.stat().st_size,
        "row_count": row_count,
        "column_count": len(header),
        "header": header,
        "exact_duplicate_headers_after_trim": exact_duplicates,
        "possible_suffix_duplicate_columns": duplicate_bases,
        "malformed_row_count": malformed_rows,
        "label_column_present": label_index is not None,
        "label_counts": dict(labels.most_common()),
        "columns": columns,
        "candidate_duplicate_value_comparisons": [
            {key: value for key, value in item.items() if key not in {"column_index", "base_index"}}
            for item in duplicate_comparisons
        ],
        "selected_negative_value_audit": {
            name: {"negative_rows": negative_counts[index], "examples": negative_examples[index]}
            for index, name in enumerate(header) if numeric_min[index] is not None
        },
        "numeric_extreme_value_examples": {
            name: extreme_examples[index] for index, name in enumerate(header) if extreme_examples[index]
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Profile CIC-DDoS CSV files without loading them into memory."
    )
    parser.add_argument("--input-dir", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    files = sorted(args.input_dir.rglob("*.csv")) if args.input_dir.exists() else []
    if not files:
        print(f"No CSV files found under: {args.input_dir}", file=sys.stderr)
        print("Extract the dataset CSV files into the raw-data folder first.", file=sys.stderr)
        return 2

    profiles = []
    for path in files:
        try:
            profiles.append(profile_csv(path))
        except (OSError, UnicodeError, csv.Error, ValueError) as exc:
            profiles.append({"file": path.name, "error": str(exc)})

    valid_profiles = [item for item in profiles if "header" in item]
    reference_header = valid_profiles[0]["header"] if valid_profiles else None
    for item in valid_profiles:
        item["matches_first_file_schema"] = item["header"] == reference_header

    report = {
        "input_directory": str(args.input_dir.resolve()),
        "files_found": len(files),
        "files": profiles,
        "notes": [
            "This is an inspection report only; no source CSV is modified.",
            "Columns named Unnamed: 0, Flow ID, IP addresses, Timestamp, and SimillarHTTP are reported but not removed.",
            "Possible suffix duplicates such as Fwd Header Length.1 require value comparison before any removal.",
            "The original Label values are preserved; no binary labels or train/test split are created.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Profiled {len(files)} CSV file(s).")
    for item in profiles:
        if "error" in item:
            print(f"  {item['file']}: ERROR: {item['error']}")
        else:
            print(
                f"  {item['file']}: {item['row_count']:,} rows, "
                f"{item['column_count']} columns, "
                f"{len(item['label_counts'])} labels"
            )
            for comparison in item["candidate_duplicate_value_comparisons"]:
                print(f"    {comparison['column']} vs base column {comparison['base_column']}: "
                      f"{comparison['mismatch_rows']:,} mismatches / {comparison['compared_rows']:,} rows")
            negatives = item["selected_negative_value_audit"]
            print("    Negative-value counts (finite numeric values):")
            for name, audit in negatives.items():
                if audit["negative_rows"]:
                    print(f"      {name}: {audit['negative_rows']:,}")
            if not any(audit["negative_rows"] for audit in negatives.values()):
                print("      None")
    print(f"Report saved to: {args.output}")
    return 0 if valid_profiles else 1


if __name__ == "__main__":
    raise SystemExit(main())
