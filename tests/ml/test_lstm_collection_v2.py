"""Current-bin targets, gap classes and bounded correspondence semantics."""

import pytest
from data.reconcile_lstm_labels import canonical_tuple, match_status, raw_clock_ns
from data.revise_lstm_collection import (
    label_current_bin,
    sequence_rows,
    validate_chronological_blocks,
)


def rows(n=6):
    return [
        {
            "group_id": "tcp",
            "start_ns": index * 50,
            "end_ns_exclusive": (index + 1) * 50,
            "capture_edge_uncertain": False,
            "observed_inactivity_over_threshold": index in (1, 2),
            "label": "ATTACK" if index == 0 else "BENIGN",
            "label_valid": True,
            "observation_coverage": "UNKNOWN",
        }
        for index in range(n)
    ]


def entry(label, start, end):
    return {
        "group_id": "tcp",
        "start_ns": start,
        "end_ns_exclusive": end,
        "label": label,
        "review_status": "APPROVED" if label != "UNKNOWN" else "UNRESOLVED",
        "confidence": "synthetic test only",
        "evidence_refs": ["synthetic"],
    }


def test_observed_quiet_is_retained_but_documented_break_is_not():
    data = rows()
    assert len(list(sequence_rows(data, 3, []))) == 4
    documented = [
        {"type": "DOCUMENTED_MISSING", "start_ns": 100, "end_ns_exclusive": 150}
    ]
    assert [index for index, _ in sequence_rows(data, 3, documented)] == [3]
    assert all(
        current["observation_coverage"] == "UNKNOWN"
        for _, current in sequence_rows(data, 3, [])
    )


def test_current_bin_not_history_determines_target():
    data = rows()
    index, current = next(sequence_rows(data, 3, []))
    assert index == 0 and data[0]["label"] == "ATTACK" and current["label"] == "BENIGN"
    evidence = [entry("ATTACK", 0, 50), entry("BENIGN", 100, 150)]
    assert label_current_bin("tcp", 100, 150, evidence)[:2] == ("BENIGN", True)
    assert label_current_bin("tcp", 50, 100, evidence)[:2] == ("UNKNOWN", False)
    assert label_current_bin("tcp", 100, 150, evidence)[
        1
    ]  # Unknown health is not a label veto.


def test_label_conflict_partial_and_cross_group_separation():
    evidence = [entry("ATTACK", 100, 150), entry("BENIGN", 100, 150)]
    assert label_current_bin("tcp", 100, 150, evidence)[:2] == ("UNKNOWN", False)
    assert label_current_bin("tcp", 100, 150, [entry("ATTACK", 110, 150)])[:2] == (
        "UNKNOWN",
        False,
    )
    data = rows()
    data[2]["group_id"] = "udp"
    assert [i for i, _ in sequence_rows(data, 3, [])] == [3]
    data = rows()
    data[2]["start_ns"] += 1
    assert [i for i, _ in sequence_rows(data, 3, [])] == [3]


def test_ambiguous_and_conflicting_flows_do_not_get_unique_match():
    packet = {"timestamp_ns": 100}
    flow = {
        "start_coordinate_ns": 100,
        "duration_us_hypothesis": 1,
        "source_label": "BENIGN",
    }
    assert match_status(packet, [flow], 0)[0] == "UNIQUE_EXACT_START"
    assert (
        match_status(packet, [flow, dict(flow)], 0)[0]
        == "AMBIGUOUS_REPEATED_OR_OVERLAPPING_TUPLE"
    )
    assert (
        match_status(packet, [flow, {**flow, "source_label": "DrDoS_NTP"}], 0)[0]
        == "CONFLICTING_SOURCE_LABELS"
    )
    assert (
        match_status({"timestamp_ns": 2000}, [flow], 0)[0] == "UNMATCHED_BOUNDED_SEARCH"
    )


def test_clock_mapping_explicit_and_tuple_direction_preserved():
    raw = "2018-12-01 09:17:11.183810"
    packet = {"timestamp_ns": raw_clock_ns(raw) + 14400 * 10**9}
    flow = {
        "start_coordinate_ns": raw_clock_ns(raw),
        "duration_us_hypothesis": 0,
        "source_label": "BENIGN",
    }
    assert match_status(packet, [flow], 0)[0] == "UNMATCHED_BOUNDED_SEARCH"
    assert match_status(packet, [flow], 14400)[0] == "UNIQUE_EXACT_START"
    assert raw == "2018-12-01 09:17:11.183810"
    assert canonical_tuple("a", 1, "b", 2, 6) == canonical_tuple("b", 2, "a", 1, 6)
    assert canonical_tuple("a", 1, "b", 2, 6) != canonical_tuple("b", 1, "a", 2, 6)


def test_chronological_partition_requires_purge():
    assert (
        len(
            validate_chronological_blocks(
                [
                    {"start_ns": 0, "end_ns_exclusive": 100},
                    {"start_ns": 140, "end_ns_exclusive": 200},
                ],
                40,
            )
        )
        == 2
    )
    with pytest.raises(ValueError, match="purge"):
        validate_chronological_blocks(
            [
                {"start_ns": 0, "end_ns_exclusive": 100},
                {"start_ns": 139, "end_ns_exclusive": 200},
            ],
            40,
        )
