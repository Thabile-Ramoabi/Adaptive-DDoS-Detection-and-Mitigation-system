"""Small checks for SYN-flow packet evidence decoding."""

from data.reconcile_lstm_syn_samples import initial_observation, packet_flag_summary


def test_syn_ack_flags_are_reported_from_tcp_flags():
    assert packet_flag_summary(0x12) == {
        "syn": True,
        "ack": True,
        "rst": False,
        "fin": False,
    }


def test_reconciliation_keeps_clock_offset_on_each_candidate_observation():
    flow = {"flow_row_1based": 8}
    zero = initial_observation(flow, 0)
    shifted = initial_observation(flow, 14_400)
    assert zero["offset_seconds"] == 0
    assert shifted["offset_seconds"] == 14_400
