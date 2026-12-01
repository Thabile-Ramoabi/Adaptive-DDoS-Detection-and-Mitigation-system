"""Complete bounded censuses with reference-derived, current-bin labels only."""

import argparse
import collections
import csv
import io
import json
import shutil
import sqlite3
import sys
import time
import zipfile
from array import array
from pathlib import Path

try:
    from data.build_lstm_bins import (
        FEATURES,
        Budget,
        Direction,
        assign_groups,
        bin_index,
        decode_record,
        iter_records,
        memory_snapshot,
        ns_from_iso,
        sha256,
    )
    from data.reconcile_lstm_labels import canonical_tuple, raw_clock_ns
except ModuleNotFoundError:
    from build_lstm_bins import (
        FEATURES,
        Budget,
        Direction,
        assign_groups,
        bin_index,
        decode_record,
        iter_records,
        memory_snapshot,
        ns_from_iso,
        sha256,
    )
    from reconcile_lstm_labels import canonical_tuple, raw_clock_ns

INDEX_RESERVE = 64 * 1024 * 1024
MAX_FLOWS = 250_000
MAX_CACHE_KEYS = 8192


def packet_details(prefix, fields):
    """Small header/behaviour indicators; never persist HTTP queries or payloads."""
    result = {
        "http_request": False,
        "http_control_path": False,
        "ntp_monlist_response": False,
    }
    if fields.get("status") != "ip" or len(prefix) < 34 or prefix[12:14] != b"\x08\x00":
        return result
    offset = 14 + (prefix[14] & 15) * 4
    result["ipv4_id"] = int.from_bytes(prefix[18:20], "big")
    if fields.get("transport_unavailable") == "noninitial_fragment":
        return result
    if fields.get("protocol") == 6 and "tcp_flags" in fields:
        result.update(
            tcp_seq=int.from_bytes(prefix[offset + 4 : offset + 8], "big"),
            tcp_ack=int.from_bytes(prefix[offset + 8 : offset + 12], "big"),
            tcp_flags=fields["tcp_flags"],
        )
        payload = prefix[offset + (prefix[offset + 12] >> 4) * 4 :]
        result["http_request"] = payload.startswith((b"GET ", b"POST ", b"HEAD "))
        result["http_control_path"] = payload.startswith(
            (b"GET /c.php ", b"GET /c.php?")
        )
    elif (
        fields.get("protocol") == 17
        and "source_port" in fields
        and len(prefix) >= offset + 16
    ):
        payload = prefix[offset + 8 :]
        udp_length = int.from_bytes(prefix[offset + 4 : offset + 6], "big")
        count = int.from_bytes(payload[4:6], "big") & 0xFFF
        item_size = int.from_bytes(payload[6:8], "big") & 0xFFF
        valid = (
            (payload[0] & 7) == 7
            and ((payload[0] >> 3) & 7) == 2
            and bool(payload[0] & 0x80)
            and payload[2] == 3
            and payload[3] == 42
            and (payload[4] >> 4) == 0
            and (payload[6] >> 4) == 0
            and 0 < count <= 500
            and 0 < item_size <= 500
            and count * item_size <= 500
            and udp_length - 8 >= 8 + count * item_size
        )
        result["ntp_monlist_response"] = valid
        if valid:
            result["ntp_mode7_header_hex"] = payload[:8].hex()
    return result


def reference_record(candidates, anchored, complete, protocol, direction, behaviour):
    """Local candidate disagreement cannot label a record; source consensus can."""
    # Candidate tuple: id,start,end,binary/source-label-code,source-is-key-first,row,expected-fwd,expected-rev.
    if not candidates:
        return "UNKNOWN", "UNMATCHED", 0, False
    labels = {row[3] for row in candidates}
    if len(labels) > 1:
        return "UNKNOWN", "CONFLICTING_REFERENCE_ANNOTATIONS", 0, True
    label = next(iter(labels))
    if label == 1 and protocol != 17:
        return "UNKNOWN", "EXCLUDED_NTP_ANNOTATION_ON_TCP", 0, len(candidates) > 1
    credible = [row for row in candidates if anchored[row[0]]]
    if not credible:
        return "UNKNOWN", "INTERVAL_ONLY_NO_START_ANCHOR", 0, len(candidates) > 1
    level = 3 if any(complete[row[0]] for row in credible) else 2
    ambiguous = len(candidates) > 1
    if label == 0:
        return (
            "BENIGN",
            "REFERENCE_BENIGN_CONSENSUS" if ambiguous else "REFERENCE_BENIGN",
            level,
            ambiguous,
        )
    if direction != 0:
        return "UNKNOWN", "ATTACK_SCENARIO_OUTBOUND_NOT_INGRESS_POSITIVE", 0, ambiguous
    if not behaviour.get("ntp_monlist_response"):
        return "UNKNOWN", "REFERENCE_ATTACK_BEHAVIOUR_UNSUPPORTED", 0, ambiguous
    return "ATTACK", "REFERENCE_NTP_MODE7_AND_SOURCE", level, ambiguous


def current_bin_label(counts, possible_relevant_network=0):
    if counts["ATTACK"]:
        return "ATTACK", "SUPPORTED_REFERENCE_ATTACK_PRESENT"
    if not sum(counts[label] for label in ("ATTACK", "BENIGN", "UNKNOWN")):
        return "UNKNOWN", "NO_OBSERVED_GROUP_TRAFFIC"
    if counts["UNKNOWN"] or possible_relevant_network:
        return "UNKNOWN", "RELEVANT_OBSERVED_RECORDS_UNRESOLVED"
    if counts["BENIGN"]:
        return "BENIGN", "ALL_OBSERVED_GROUP_RECORDS_REFERENCE_BENIGN"
    return "UNKNOWN", "INSUFFICIENT_EVIDENCE"


def key_for(fields):
    key = canonical_tuple(
        fields["source"],
        fields["source_port"],
        fields["destination"],
        fields["destination_port"],
        fields["protocol"],
    )
    return f"{key[0][0]}:{key[0][1]}|{key[1][0]}:{key[1][1]}|{key[2]}", (
        fields["source"],
        fields["source_port"],
    ) == key[0]


class Matcher:
    def __init__(self, database):
        self.database, self.cache = database, collections.OrderedDict()

    def candidates(self, key, timestamp):
        if key not in self.cache:
            rows = self.database.execute(
                "SELECT id,s,e,label,forward_first,source_row,nf,nb FROM flows WHERE k=?",
                (key,),
            ).fetchall()
            if len(rows) > 128:
                raise ValueError("Per-tuple candidate cap exceeded")
            self.cache[key] = rows
            if len(self.cache) > MAX_CACHE_KEYS:
                self.cache.popitem(last=False)
        else:
            self.cache.move_to_end(key)
        return [row for row in self.cache[key] if row[1] <= timestamp <= row[2]]


def build_index(database, archive, flow_summary, intervals, offset):
    database.execute("PRAGMA page_size=4096")
    database.execute("PRAGMA max_page_count=16384")
    database.execute("PRAGMA cache_size=-2048")
    database.execute("PRAGMA journal_mode=OFF")
    database.execute("PRAGMA synchronous=OFF")
    database.execute(
        "CREATE TABLE flows(id INTEGER PRIMARY KEY,k TEXT,s INTEGER,e INTEGER,label INTEGER,forward_first INTEGER,source_row INTEGER,nf INTEGER,nb INTEGER)"
    )
    database.execute("CREATE INDEX tuple_lookup ON flows(k)")
    member = "01-12/DrDoS_NTP.csv"
    known = next(m for m in flow_summary["members"] if m["member"] == member)
    n, scanned = 0, 0
    batch = []
    with archive.open(member) as stream:
        reader = csv.reader(io.TextIOWrapper(stream, encoding="utf-8-sig", newline=""))
        header = {name.strip(): index for index, name in enumerate(next(reader))}
        for source_row, row in enumerate(reader, 1):
            scanned += 1
            if scanned > 1_250_000:
                raise ValueError("Source flow row cap exceeded")
            source, destination = (
                row[header["Source IP"]],
                row[header["Destination IP"]],
            )
            if "192.168.50.1" not in (source, destination):
                continue
            start = raw_clock_ns(row[header["Timestamp"]]) + offset * 10**9
            duration = int(row[header["Flow Duration"]])
            end = start + duration * 1000
            if duration < 0:
                raise ValueError("Invalid flow duration")
            if not any(start < i["end_ns"] and end >= i["start_ns"] for i in intervals):
                continue
            annotation = row[header["Label"]].strip()
            if annotation not in ("BENIGN", "DrDoS_NTP"):
                raise ValueError("Source annotation not covered by declared policy")
            fields = {
                "source": source,
                "destination": destination,
                "source_port": int(row[header["Source Port"]]),
                "destination_port": int(row[header["Destination Port"]]),
                "protocol": int(row[header["Protocol"]]),
            }
            key, first = key_for(fields)
            n += 1
            if n > MAX_FLOWS:
                raise ValueError("Reference flow capacity exceeded")
            batch.append(
                (
                    n,
                    key,
                    start,
                    end,
                    int(annotation != "BENIGN"),
                    int(first),
                    source_row,
                    int(row[header["Total Fwd Packets"]]),
                    int(row[header["Total Backward Packets"]]),
                )
            )
            if len(batch) >= 1000:
                database.executemany(
                    "INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?)", batch
                )
                batch.clear()
    if batch:
        database.executemany("INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?)", batch)
    database.commit()
    if scanned != known["rows"]:
        raise ValueError("Flow index did not cover complete known source member")
    return n, scanned, known


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "packet-archive",
        "flow-archive",
        "audit-dir",
        "flow-summary",
        "v2-dir",
        "groups",
        "output-dir",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--clock-offset-seconds", type=int, required=True)
    parser.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if (
        args.clock_offset_seconds != 14400
        or not 80 * 1024**2 <= args.max_output_bytes <= 128 * 1024**2
    ):
        parser.error(
            "This scoped policy requires explicit 14400-second comparison and 80..128 MiB budget"
        )
    args.output_dir.mkdir(parents=True, exist_ok=False)
    budget = Budget(args.output_dir, args.max_output_bytes - INDEX_RESERVE)
    started, memory_before = time.perf_counter(), memory_snapshot()
    inventory = json.loads((args.audit_dir / "inventory.json").read_text())
    audit = json.loads((args.audit_dir / "capture-summary.json").read_text())
    flow_summary = json.loads(args.flow_summary.read_text())
    if (
        sha256(args.packet_archive) != inventory["files"][0]["sha256"]
        or sha256(args.flow_archive) != flow_summary["archive_sha256"]
    ):
        raise ValueError("Source archive hash changed")
    groups = json.loads(args.groups.read_text())["groups"]
    if [(g["protected_ip"], g["protocol"], g["service_port"]) for g in groups] != [
        ("192.168.50.1", 6, None),
        ("192.168.50.1", 17, None),
    ]:
        raise ValueError("Policy is scoped to existing .1 TCP/UDP wildcard groups")
    intervals = [
        {
            "id": "early90",
            "start": "2018-12-01T13:17:11Z",
            "end": "2018-12-01T13:18:41Z",
        },
        {
            "id": "prototype60",
            "start": "2018-12-01T14:35:30Z",
            "end": "2018-12-01T14:36:30Z",
        },
    ]
    for interval in intervals:
        interval.update(
            start_ns=ns_from_iso(interval["start"]), end_ns=ns_from_iso(interval["end"])
        )
        interval["bins"] = (interval["end_ns"] - interval["start_ns"]) // 50_000_000
    budget.file(
        "policy.json",
        {
            "version": "reference-current-bin-v3",
            "command": sys.orig_argv,
            "script_sha256": sha256(Path(__file__)),
            "source_annotation_policy": "BENIGN is accepted only as anchored reference annotation. DrDoS_NTP on TCP excluded as family/context contamination; UDP positive additionally requires ingress and NTP mode7 MONLIST-compatible response header. Payload alone is not maliciousness.",
            "bin_policy": "Independent supported reference positive survives other unresolved records. BENIGN requires nonempty completely accounted observed group traffic; empty/uncertain bins UNKNOWN. Opposing candidate binaries make that association UNKNOWN, not all other bins.",
            "evidence_levels": {
                "R3": "Exact start/end and forward/reverse count concordance with source flow",
                "R2": "Observed forward start anchor; unique or binary-consensus plausible flow association",
            },
            "clock": "Explicit +14400s source-coordinate comparison scoped to this NTP export/two census intervals. Encoded UTC and raw strings unchanged.",
            "ground_truth": "UNKNOWN; these are reference-derived labels, never independently verified truth",
            "intervals": intervals,
            "groups": groups,
            "feature_order": FEATURES,
            "output_cap_bytes": args.max_output_bytes,
            "packet_archive_sha256": inventory["files"][0]["sha256"],
            "flow_archive_sha256": flow_summary["archive_sha256"],
            "v2_inputs_sha256": {
                p.name: sha256(p) for p in sorted(args.v2_dir.iterdir()) if p.is_file()
            },
            "bounds": {
                "flow_rows": 1_250_000,
                "indexed_flows": MAX_FLOWS,
                "cache_keys": MAX_CACHE_KEYS,
                "flows_per_key": 128,
                "index_bytes": INDEX_RESERVE,
            },
            "split_assignments": None,
            "collection_health": "UNKNOWN",
            "disk_before": shutil.disk_usage(args.output_dir)._asdict(),
        },
    )
    database = sqlite3.connect(args.output_dir / "reference-index.sqlite")
    with zipfile.ZipFile(args.flow_archive) as archive:
        flow_count, rows_scanned, source_info = build_index(
            database, archive, flow_summary, intervals, args.clock_offset_seconds
        )
    print(
        f"Indexed {flow_count} relevant source flows from {rows_scanned} rows",
        flush=True,
    )
    members = sorted(
        [
            m
            for m in audit["members"]
            if any(
                ns_from_iso(m["minimum_timestamp_utc"]) < i["end_ns"]
                and ns_from_iso(m["maximum_timestamp_utc"]) >= i["start_ns"]
                for i in intervals
            )
        ],
        key=lambda m: m["minimum_timestamp_utc"],
    )
    fwd, rev = array("Q", [0]) * (flow_count + 1), array("Q", [0]) * (flow_count + 1)
    min_ts, max_ts = (
        array("Q", [2**64 - 1]) * (flow_count + 1),
        array("Q", [0]) * (flow_count + 1),
    )
    anchored, complete = bytearray(flow_count + 1), bytearray(flow_count + 1)
    matcher = Matcher(database)
    boundary_samples, contamination_samples = [], []
    previous = None
    # Pass 1 associates flow windows/anchors/counts; no target labels are emitted yet.
    with zipfile.ZipFile(args.packet_archive) as archive:
        for member in members:
            stats = {}
            with archive.open(member["member"]) as stream:
                for ordinal, (timestamp, _cap, _orig, prefix, linktype) in enumerate(
                    iter_records(stream, stats), 1
                ):
                    if previous is not None and timestamp < previous:
                        raise ValueError("Unresolved source ordering")
                    previous = timestamp
                    fields = decode_record(prefix, linktype)
                    if member["member"].endswith("_0") and ordinal in (
                        2701,
                        2702,
                        6671,
                        6672,
                        6677,
                        6678,
                    ):
                        boundary_samples.append(
                            {
                                "member": member["member"],
                                "ordinal": ordinal,
                                "timestamp_ns": timestamp,
                                "fields": fields,
                                "tcp": packet_details(prefix, fields),
                            }
                        )
                    if "source_port" not in fields or "192.168.50.1" not in (
                        fields.get("source"),
                        fields.get("destination"),
                    ):
                        continue
                    key, forward_first = key_for(fields)
                    candidates = matcher.candidates(key, timestamp)
                    for row in candidates:
                        identifier = row[0]
                        is_forward = forward_first == bool(row[4])
                        (fwd if is_forward else rev)[identifier] += 1
                        min_ts[identifier] = min(min_ts[identifier], timestamp)
                        max_ts[identifier] = max(max_ts[identifier], timestamp)
                        if is_forward and timestamp == row[1]:
                            anchored[identifier] = 1
                    if (
                        candidates
                        and fields["protocol"] == 6
                        and len(contamination_samples) < 12
                    ):
                        behaviour = packet_details(prefix, fields)
                        if behaviour["http_request"] and any(
                            row[3] == 1 for row in candidates
                        ):
                            contamination_samples.append(
                                {
                                    "member": member["member"],
                                    "ordinal": ordinal,
                                    "timestamp_ns": timestamp,
                                    "source_flow_rows": [row[5] for row in candidates],
                                    "behaviour": behaviour,
                                    "decision": "EXCLUDE source DrDoS_NTP/TCP mapping; HTTP behaviour is not NTP and not automatically BENIGN",
                                }
                            )
            if (
                stats["sha256"] != member["sha256"]
                or stats["records"] != member["packet_count_complete"]
            ):
                raise ValueError("Selected member differs from prior audit")
            print(f"Pass 1 verified {member['member']}", flush=True)
    flow_quality = collections.Counter()
    database.execute(
        "CREATE TABLE flow_evidence(id INTEGER PRIMARY KEY,anchored INTEGER,count_concordant INTEGER,observed_nf INTEGER,observed_nb INTEGER,first_ns INTEGER,last_ns INTEGER)"
    )
    batch = []
    for row in database.execute(
        "SELECT id,s,e,label,forward_first,source_row,nf,nb FROM flows"
    ):
        identifier = row[0]
        if (
            anchored[identifier]
            and min_ts[identifier] == row[1]
            and max_ts[identifier] == row[2]
            and fwd[identifier] == row[6]
            and rev[identifier] == row[7]
        ):
            complete[identifier] = 1
        flow_quality[
            "R3_complete"
            if complete[identifier]
            else "R2_anchor"
            if anchored[identifier]
            else "UNANCHORED"
        ] += 1
        batch.append(
            (
                identifier,
                int(anchored[identifier]),
                int(complete[identifier]),
                fwd[identifier],
                rev[identifier],
                min_ts[identifier] if fwd[identifier] + rev[identifier] else None,
                max_ts[identifier] if fwd[identifier] + rev[identifier] else None,
            )
        )
        if len(batch) >= 1000:
            database.executemany(
                "INSERT INTO flow_evidence VALUES(?,?,?,?,?,?,?)", batch
            )
            batch.clear()
    if batch:
        database.executemany("INSERT INTO flow_evidence VALUES(?,?,?,?,?,?,?)", batch)
    database.commit()
    budget.file(
        "annotation-investigation.json",
        {
            "source_member": source_info,
            "flow_quality": dict(flow_quality),
            "http_NTP_annotation_examples": contamination_samples,
            "boundary_packet_examples": boundary_samples,
            "boundary_policy": "30/153 excluded NTP/TCP mapping; 309/310 and 311/312 source BENIGN consensus can be used without pretending unique membership, but their .7 endpoint is outside these groups.",
        },
    )
    cells = [
        [[collections.Counter() for _ in range(i["bins"])] for _ in groups]
        for i in intervals
    ]
    levels = [[[0 for _ in range(i["bins"])] for _ in groups] for i in intervals]
    network_unknown = [[0] * i["bins"] for i in intervals]
    early_states = [
        [(Direction(), Direction()) for _ in range(intervals[0]["bins"])]
        for _ in groups
    ]
    accounting = [collections.Counter() for _ in intervals]
    quality = collections.defaultdict(collections.Counter)
    samples, sample_limits = [], collections.Counter()
    first_evidence = {}
    matcher.cache.clear()
    # Pass 2 is the complete observed-record census. Historical labels do not enter features.
    with zipfile.ZipFile(args.packet_archive) as archive:
        for member in members:
            stats = {}
            with archive.open(member["member"]) as stream:
                for ordinal, (
                    timestamp,
                    captured,
                    original,
                    prefix,
                    linktype,
                ) in enumerate(iter_records(stream, stats), 1):
                    interval_index = next(
                        (
                            j
                            for j, i in enumerate(intervals)
                            if i["start_ns"] <= timestamp < i["end_ns"]
                        ),
                        None,
                    )
                    if interval_index is None:
                        continue
                    interval = intervals[interval_index]
                    index = bin_index(
                        timestamp, interval["start_ns"], interval["end_ns"], 50_000_000
                    )
                    accounting[interval_index]["observed_records"] += 1
                    fields = decode_record(prefix, linktype)
                    if fields.get("status") != "ip":
                        accounting[interval_index]["excluded_network"] += 1
                        if fields.get("status") not in (
                            "ethertype_0x0806",
                            "ethertype_0x88cc",
                        ):
                            network_unknown[interval_index][index] += 1
                        continue
                    matched, _uncertain = assign_groups(fields, groups)
                    if not matched:
                        accounting[interval_index]["excluded_other_group"] += 1
                        continue
                    group_index, direction = matched[0]
                    cell = cells[interval_index][group_index][index]
                    accounting[interval_index]["group_records"] += 1
                    if interval_index == 0:
                        early_states[group_index][index][direction].add(
                            timestamp, captured, original, fields, 1518
                        )
                    if "source_port" not in fields:
                        candidates, result = (
                            [],
                            (
                                "UNKNOWN",
                                "FRAGMENT_OR_MISSING_TRANSPORT_UNRESOLVED",
                                0,
                                False,
                            ),
                        )
                    else:
                        key, _forward = key_for(fields)
                        candidates = matcher.candidates(key, timestamp)
                        behaviour = packet_details(prefix, fields)
                        result = reference_record(
                            candidates,
                            anchored,
                            complete,
                            fields["protocol"],
                            direction,
                            behaviour,
                        )
                    label, reason, level, ambiguous = result
                    cell[label] += 1
                    cell[f"{label}_R{level}"] += 1
                    cell[f"direction_{direction}_{label}"] += 1
                    cell["membership_ambiguous"] += ambiguous
                    cell["fragmented_records"] += bool(fields.get("fragmented"))
                    cell["conflicting_reference_records"] += (
                        reason == "CONFLICTING_REFERENCE_ANNOTATIONS"
                    )
                    cell["excluded_contaminated_annotation"] += (
                        reason == "EXCLUDED_NTP_ANNOTATION_ON_TCP"
                    )
                    levels[interval_index][group_index][index] = (
                        max(levels[interval_index][group_index][index], level)
                        if label == "ATTACK"
                        else levels[interval_index][group_index][index]
                    )
                    quality[
                        (
                            interval["id"],
                            groups[group_index]["id"],
                            "in" if direction == 0 else "out",
                        )
                    ][reason] += 1
                    key_sample = (
                        interval_index,
                        group_index,
                        label,
                        level,
                        direction,
                        reason,
                    )
                    if sample_limits[key_sample] < 3:
                        proof = {
                            "interval": interval["id"],
                            "group": groups[group_index]["id"],
                            "bin": index,
                            "member": member["member"],
                            "ordinal": ordinal,
                            "timestamp_ns": timestamp,
                            "fields": fields,
                            "label": label,
                            "reason": reason,
                            "evidence_level": level,
                            "behaviour": packet_details(prefix, fields),
                            "candidate_flow_rows": [row[5] for row in candidates[:8]],
                            "candidate_evidence": [
                                {
                                    "id": row[0],
                                    "start_ns": row[1],
                                    "end_ns": row[2],
                                    "source_binary": row[3],
                                    "anchored": bool(anchored[row[0]]),
                                    "count_concordant": bool(complete[row[0]]),
                                    "forward_hits": fwd[row[0]],
                                    "reverse_hits": rev[row[0]],
                                    "source_forward": row[6],
                                    "source_reverse": row[7],
                                }
                                for row in candidates[:8]
                            ],
                            "independent_ground_truth": "UNKNOWN",
                        }
                        samples.append(proof)
                        sample_limits[key_sample] += 1
                    if label != "UNKNOWN":
                        proof_key = (interval_index, group_index, index, label)
                        if (
                            proof_key not in first_evidence
                            or level > first_evidence[proof_key]["level"]
                        ):
                            first_evidence[proof_key] = {
                                "member": member["member"],
                                "ordinal": ordinal,
                                "timestamp_ns": timestamp,
                                "flow_rows": [row[5] for row in candidates[:8]],
                                "level": level,
                            }
            if stats["sha256"] != member["sha256"]:
                raise ValueError("Source member changed between passes")
            print(f"Pass 2 verified {member['member']}", flush=True)
    # Preserve existing v2 features; only produce new features for the compact early interval.
    v2_rows = [
        json.loads(line)
        for line in (args.v2_dir / "bins.jsonl").read_text().splitlines()
    ]
    for group_index, group in enumerate(groups):
        for index in range(1200):
            cell = cells[1][group_index][index]
            old = v2_rows[group_index * 1200 + index]
            if (
                sum(
                    cell[f"direction_0_{label}"]
                    for label in ("ATTACK", "BENIGN", "UNKNOWN")
                )
                != old["features"][0]
                or sum(
                    cell[f"direction_1_{label}"]
                    for label in ("ATTACK", "BENIGN", "UNKNOWN")
                )
                != old["features"][15]
            ):
                raise ValueError("Census and preserved v2 feature counts disagree")
    with (args.output_dir / "early-features.jsonl").open("xb") as stream:
        for group_index, group in enumerate(groups):
            for index, directions in enumerate(early_states[group_index]):
                values, masks = [], []
                for state in directions:
                    v, m = state.output(group["protocol"])
                    values.extend(v)
                    masks.extend(m)
                budget.write(
                    stream,
                    {
                        "group_id": group["id"],
                        "bin_index": index,
                        "start_ns": intervals[0]["start_ns"] + index * 50_000_000,
                        "end_ns_exclusive": intervals[0]["start_ns"]
                        + (index + 1) * 50_000_000,
                        "features": values,
                        "computable": masks,
                        "collection_health": "UNKNOWN",
                    },
                )
    label_counts, sequence_counts, evidence_counts, sequence_evidence_counts = (
        {},
        {},
        {},
        {},
    )
    labels = {}
    with (args.output_dir / "bin-labels.jsonl").open("xb") as stream:
        for j, interval in enumerate(intervals):
            for g, group in enumerate(groups):
                counts = collections.Counter()
                count_levels = collections.Counter()
                for index, cell in enumerate(cells[j][g]):
                    label, reason = current_bin_label(cell, network_unknown[j][index])
                    level = (
                        levels[j][g][index]
                        if label == "ATTACK"
                        else (3 if cell["BENIGN_R3"] == cell["BENIGN"] else 2)
                        if label == "BENIGN"
                        else 0
                    )
                    evidence = first_evidence.get((j, g, index, label))
                    row = {
                        "interval": interval["id"],
                        "group_id": group["id"],
                        "protocol": group["protocol"],
                        "bin_index": index,
                        "start_ns": interval["start_ns"] + index * 50_000_000,
                        "end_ns_exclusive": interval["start_ns"]
                        + (index + 1) * 50_000_000,
                        "reference_label": label,
                        "evidence_level": f"R{level}" if level else "UNRESOLVED",
                        "reason": reason,
                        "reference_counts": dict(cell),
                        "potentially_relevant_network_records": network_unknown[j][
                            index
                        ],
                        "representative_evidence": evidence,
                        "ground_truth_label": "UNKNOWN",
                        "ground_truth_valid": False,
                        "collection_health": "UNKNOWN",
                    }
                    budget.write(stream, row)
                    labels[(j, g, index)] = (label, row["evidence_level"])
                    counts[label] += 1
                    count_levels[f"{label}/{row['evidence_level']}"] += 1
                label_counts[f"{interval['id']}/{group['id']}"] = {
                    label: counts[label] for label in ("BENIGN", "ATTACK", "UNKNOWN")
                }
                evidence_counts[f"{interval['id']}/{group['id']}"] = dict(count_levels)
    with (args.output_dir / "sequence-index.jsonl").open("xb") as stream:
        for j, interval in enumerate(intervals):
            for g, group in enumerate(groups):
                counts = collections.Counter()
                count_levels = collections.Counter()
                for index in range(interval["bins"] - 39):
                    target = index + 39
                    label, level = labels[(j, g, target)]
                    budget.write(
                        stream,
                        {
                            "interval": interval["id"],
                            "group_id": group["id"],
                            "start_bin": index,
                            "row_count": 40,
                            "target_bin": target,
                            "features_file": str(
                                (args.output_dir / "early-features.jsonl").resolve()
                            )
                            if j == 0
                            else str((args.v2_dir / "bins.jsonl").resolve()),
                            "row_start": g * interval["bins"] + index,
                            "reference_label": label,
                            "evidence_level": level,
                            "reference_target_available": label != "UNKNOWN",
                            "ground_truth_label": "UNKNOWN",
                            "collection_health": "UNKNOWN",
                            "split": None,
                        },
                    )
                    counts[label] += 1
                    count_levels[f"{label}/{level}"] += 1
                sequence_counts[f"{interval['id']}/{group['id']}"] = {
                    label: counts[label] for label in ("BENIGN", "ATTACK", "UNKNOWN")
                }
                sequence_evidence_counts[f"{interval['id']}/{group['id']}"] = dict(
                    count_levels
                )
    budget.file("evidence-samples.json", samples)
    database.close()
    report = {
        "policy_version": "reference-current-bin-v3",
        "label_counts": label_counts,
        "sequence_counts": sequence_counts,
        "label_counts_by_evidence_level": evidence_counts,
        "sequence_counts_by_evidence_level": sequence_evidence_counts,
        "census_accounting": {
            intervals[j]["id"]: dict(value) for j, value in enumerate(accounting)
        },
        "association_quality": [
            {
                "interval": key[0],
                "group": key[1],
                "direction": key[2],
                "counts": dict(value),
            }
            for key, value in quality.items()
        ],
        "source_rows_scanned": rows_scanned,
        "flows_indexed": flow_count,
        "flow_quality": dict(flow_quality),
        "members_scanned_each_pass": [m["member"] for m in members],
        "features_v2_unchanged": True,
        "ground_truth_all_UNKNOWN": True,
        "no_training_or_splits": True,
        "fragment_association": "No unconditional reassembly. Missing-header records remain local UNKNOWN. Report actual fragment counts; only add bounded association if it would change selected labels.",
        "runtime_seconds": time.perf_counter() - started,
        "memory_before": memory_before,
        "memory_after": memory_snapshot(),
        "index_bytes": (args.output_dir / "reference-index.sqlite").stat().st_size,
        "disk_after": shutil.disk_usage(args.output_dir)._asdict(),
    }
    budget.file("report.json", report)
    total = sum(path.stat().st_size for path in args.output_dir.iterdir())
    if total > args.max_output_bytes:
        raise ValueError("Total output cap exceeded")
    print(
        json.dumps(
            {
                "labels": label_counts,
                "sequences": sequence_counts,
                "output_bytes": total,
                "runtime_seconds": report["runtime_seconds"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
