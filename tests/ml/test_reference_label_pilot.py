"""Reference-only target rules; unresolved evidence stays local, not global."""

import csv
import hashlib
import io
import json
import struct
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

from data.build_reference_label_pilot import (
    current_bin_label,
    packet_details,
    reference_record,
)


def flow(identifier=1, label=1):
    return (identifier, 0, 1000, label, 1, 30, 2, 0)


def test_independent_positive_survives_unmatched_and_conflicting_records():
    label, reason = current_bin_label(
        Counter(ATTACK=1, UNKNOWN=100, conflicting_reference_records=2), 4
    )
    assert label == "ATTACK" and reason == "SUPPORTED_REFERENCE_ATTACK_PRESENT"


def test_benign_needs_nonempty_complete_observed_accounting():
    assert current_bin_label(Counter())[0] == "UNKNOWN"
    assert current_bin_label(Counter(BENIGN=2))[0] == "BENIGN"
    assert current_bin_label(Counter(BENIGN=2, UNKNOWN=1))[0] == "UNKNOWN"
    assert current_bin_label(Counter(BENIGN=2), 1)[0] == "UNKNOWN"


def test_source_attack_needs_credible_anchor_and_compatible_ingress_behaviour():
    rows = [flow()]
    assert reference_record(
        rows, [0, 1], [0, 1], 17, 0, {"ntp_monlist_response": True}
    )[:3] == ("ATTACK", "REFERENCE_NTP_MODE7_AND_SOURCE", 3)
    assert (
        reference_record(rows, [0, 0], [0, 0], 17, 0, {"ntp_monlist_response": True})[0]
        == "UNKNOWN"
    )
    assert (
        reference_record(rows, [0, 1], [0, 1], 17, 1, {"ntp_monlist_response": True})[0]
        == "UNKNOWN"
    )
    assert reference_record(rows, [0, 1], [0, 1], 17, 0, {})[0] == "UNKNOWN"


def test_contaminated_TCP_NTP_is_not_attack_or_benign():
    result = reference_record([flow()], [0, 1], [0, 1], 6, 0, {"http_request": True})
    assert result[:2] == ("UNKNOWN", "EXCLUDED_NTP_ANNOTATION_ON_TCP")


def test_binary_disagreement_vs_membership_consensus():
    conflict = reference_record(
        [flow(1, 1), flow(2, 0)],
        [0, 1, 1],
        [0, 1, 1],
        17,
        0,
        {"ntp_monlist_response": True},
    )
    assert conflict[:2] == ("UNKNOWN", "CONFLICTING_REFERENCE_ANNOTATIONS")
    agreed = reference_record([flow(1, 0), flow(2, 0)], [0, 1, 1], [0, 0, 0], 17, 1, {})
    assert agreed == ("BENIGN", "REFERENCE_BENIGN_CONSENSUS", 2, True)


def test_payload_header_check_is_independent_of_filename_and_port_number():
    prefix = bytearray(14 + 20 + 8 + 440)
    prefix[12:14] = b"\x08\x00"
    prefix[14] = 0x45
    prefix[38:40] = (448).to_bytes(2, "big")
    prefix[42:50] = bytes.fromhex("d75e032a00060048")
    fields = {"status": "ip", "protocol": 17, "source_port": 634}
    assert packet_details(prefix, fields)["ntp_monlist_response"]
    prefix[45] = 41
    assert not packet_details(prefix, fields)["ntp_monlist_response"]


def test_prior_attack_does_not_label_current_benign_or_empty_bin():
    history = [Counter(ATTACK=3), Counter(BENIGN=2), Counter()]
    assert [current_bin_label(current)[0] for current in history] == [
        "ATTACK",
        "BENIGN",
        "UNKNOWN",
    ]


def test_complete_small_census_and_current_sequence_target(tmp_path):
    from data.build_lstm_bins import ns_from_iso
    from data.inspect_pcap_archive import scan_pcap

    root = Path(__file__).resolve().parents[2]
    packet_archive, flow_archive = tmp_path / "pcaps.zip", tmp_path / "flows.zip"

    def frame(source, destination, source_port, destination_port, payload):
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, 17
        ip[2:4] = (28 + len(payload)).to_bytes(2, "big")
        ip[12:16], ip[16:20] = (
            bytes(map(int, source.split("."))),
            bytes(map(int, destination.split("."))),
        )
        return (
            b"\0" * 12
            + b"\x08\x00"
            + ip
            + struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0)
            + payload
        )

    early_time = ns_from_iso("2018-12-01T13:17:13Z")
    attack_time = ns_from_iso("2018-12-01T14:35:32Z")
    records = [
        (early_time, frame("192.168.50.1", "192.168.50.255", 8612, 8612, b"benign")),
        (
            attack_time,
            frame(
                "172.16.0.5",
                "192.168.50.1",
                634,
                1234,
                bytes.fromhex("d75e032a00060048") + b"\0" * 432,
            ),
        ),
    ]
    data = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 262144, 1)
    for timestamp, packet in records:
        seconds, ns = divmod(timestamp, 10**9)
        data += (
            struct.pack("<IIII", seconds, ns // 1000, len(packet), len(packet)) + packet
        )
    with zipfile.ZipFile(packet_archive, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("capture", data)
    member = scan_pcap(io.BytesIO(data))
    member["member"] = "capture"
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "inventory.json").write_text(
        json.dumps(
            {
                "files": [
                    {"sha256": hashlib.sha256(packet_archive.read_bytes()).hexdigest()}
                ]
            }
        )
    )
    (audit / "capture-summary.json").write_text(json.dumps({"members": [member]}))
    text = io.StringIO()
    writer = csv.writer(text)
    writer.writerow(
        [
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol",
            "Timestamp",
            "Flow Duration",
            "Label",
            "Total Fwd Packets",
            "Total Backward Packets",
        ]
    )
    writer.writerow(
        [
            "192.168.50.1",
            8612,
            "192.168.50.255",
            8612,
            17,
            "2018-12-01 09:17:13",
            0,
            "BENIGN",
            1,
            0,
        ]
    )
    writer.writerow(
        [
            "172.16.0.5",
            634,
            "192.168.50.1",
            1234,
            17,
            "2018-12-01 10:35:32",
            0,
            "DrDoS_NTP",
            1,
            0,
        ]
    )
    with zipfile.ZipFile(flow_archive, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("01-12/DrDoS_NTP.csv", text.getvalue())
    source = tmp_path / "flow-summary.json"
    source.write_text(
        json.dumps(
            {
                "archive_sha256": hashlib.sha256(flow_archive.read_bytes()).hexdigest(),
                "members": [
                    {
                        "member": "01-12/DrDoS_NTP.csv",
                        "rows": 2,
                        "sha256": hashlib.sha256(text.getvalue().encode()).hexdigest(),
                    }
                ],
            }
        )
    )
    v2 = tmp_path / "v2"
    v2.mkdir()
    with (v2 / "bins.jsonl").open("w") as stream:
        for index in range(2400):
            values = [0] * 30
            if index == 1240:
                values[0] = 1
            stream.write(json.dumps({"features": values}) + "\n")
    out = tmp_path / "output"
    result = subprocess.run(
        [
            sys.executable,
            str(root / "ml/data/build_reference_label_pilot.py"),
            "--packet-archive",
            str(packet_archive),
            "--flow-archive",
            str(flow_archive),
            "--audit-dir",
            str(audit),
            "--flow-summary",
            str(source),
            "--v2-dir",
            str(v2),
            "--groups",
            str(root / "config/lstm-prototype-groups.json"),
            "--clock-offset-seconds",
            "14400",
            "--max-output-bytes",
            str(128 * 1024**2),
            "--output-dir",
            str(out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads((out / "report.json").read_text())
    assert report["label_counts"]["prototype60/protected-50-1-udp-any"] == {
        "BENIGN": 0,
        "ATTACK": 1,
        "UNKNOWN": 1199,
    }
    assert report["label_counts"]["early90/protected-50-1-udp-any"]["BENIGN"] == 1
    seqs = [
        json.loads(line)
        for line in (out / "sequence-index.jsonl").read_text().splitlines()
    ]
    selected = [
        s
        for s in seqs
        if s["interval"] == "prototype60" and s["group_id"] == "protected-50-1-udp-any"
    ]
    assert (
        selected[1]["target_bin"] == 40 and selected[1]["reference_label"] == "ATTACK"
    )
    assert (
        selected[2]["target_bin"] == 41 and selected[2]["reference_label"] == "UNKNOWN"
    )
    assert all(
        s["ground_truth_label"] == "UNKNOWN" and s["split"] is None for s in seqs
    )
