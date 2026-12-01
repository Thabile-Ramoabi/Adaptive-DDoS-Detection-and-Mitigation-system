import signal

import pytest

from ml.data.lstm_collection_runtime import (
    CaptureStartError,
    GeneratorDeadlineExceeded,
    SessionDeadlineExceeded,
    cleanup_owned_process_groups,
    clock_alignment_drift_seconds,
    wait_for_capture_ready,
    wait_until_monitored,
)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def utc(self):
        return f"T+{self.now:.3f}s"

    def sleep(self, duration):
        self.now += duration


class FakeProcess:
    def __init__(self, pid, clock, exit_at=None, returncode=0):
        self.pid = pid
        self.clock = clock
        self.exit_at = exit_at
        self.exit_code = returncode
        self.returncode = None

    def poll(self):
        if (
            self.returncode is None
            and self.exit_at is not None
            and self.clock.now >= self.exit_at
        ):
            self.returncode = self.exit_code
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            raise TimeoutError("still running")
        return self.returncode


def child_entry(process, deadline, scheduled_end, clock):
    return {
        "action_id": "generator",
        "process": process,
        "process_launch_ack_utc": clock.utc(),
        "last_process_poll_monotonic": clock.monotonic(),
        "last_process_poll_utc": clock.utc(),
        "action_deadline_monotonic": deadline,
        "scheduled_end_monotonic": scheduled_end,
    }


def test_early_finishing_generator_is_observed_while_waiting_for_later_action():
    clock = FakeClock()
    capture = FakeProcess(100, clock)
    generator = FakeProcess(101, clock, exit_at=0.35)
    entry = child_entry(generator, deadline=5.0, scheduled_end=1.0, clock=clock)

    wait_until_monitored(
        2.0,
        capture_process=capture,
        entries=[entry],
        overall_deadline_monotonic=10.0,
        poll_interval_s=0.1,
        monotonic_fn=clock.monotonic,
        utc_fn=clock.utc,
        sleep_fn=clock.sleep,
    )

    assert entry["process_exit_observed_utc"] == "T+0.400s"
    assert entry["exit_relative_to_schedule"] == "EARLY"
    assert 0 <= entry["exit_time_uncertainty_seconds"] <= 0.1


def test_monitored_wait_checks_clock_alignment_at_each_poll():
    clock = FakeClock()
    checked_times = []
    wait_until_monitored(
        0.3,
        capture_process=None,
        entries=[],
        overall_deadline_monotonic=1.0,
        poll_interval_s=0.1,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
        clock_check=checked_times.append,
    )
    assert checked_times == pytest.approx([0.0, 0.1, 0.2, 0.3])


def test_wall_clock_alignment_detects_divergence_from_monotonic_time():
    drift = clock_alignment_drift_seconds(
        "2026-11-09T18:00:00Z",
        10.0,
        "2026-11-09T18:00:02.500000Z",
        12.0,
    )
    assert drift == pytest.approx(0.5)


def test_stalled_generator_is_terminated_at_its_action_deadline():
    clock = FakeClock()
    capture = FakeProcess(200, clock)
    generator = FakeProcess(201, clock)
    entry = child_entry(generator, deadline=0.2, scheduled_end=0.1, clock=clock)
    signals = []

    def terminate(process, sig):
        signals.append((process.pid, sig))
        process.returncode = -sig

    with pytest.raises(GeneratorDeadlineExceeded, match="generator"):
        wait_until_monitored(
            2.0,
            capture_process=capture,
            entries=[entry],
            overall_deadline_monotonic=10.0,
            poll_interval_s=0.1,
            monotonic_fn=clock.monotonic,
            utc_fn=clock.utc,
            sleep_fn=clock.sleep,
            terminate_group=terminate,
        )

    assert signals == [(201, signal.SIGTERM)]
    assert entry["deadline_termination_signal"] == "SIGTERM"


def test_overall_deadline_terminates_owned_generator():
    clock = FakeClock()
    capture = FakeProcess(250, clock)
    generator = FakeProcess(251, clock)
    entry = child_entry(generator, deadline=5.0, scheduled_end=4.0, clock=clock)
    signals = []

    def terminate(process, sig):
        signals.append((process.pid, sig))
        process.returncode = -sig

    with pytest.raises(SessionDeadlineExceeded, match="Overall session"):
        wait_until_monitored(
            0.2,
            capture_process=capture,
            entries=[entry],
            overall_deadline_monotonic=0.2,
            poll_interval_s=0.1,
            monotonic_fn=clock.monotonic,
            utc_fn=clock.utc,
            sleep_fn=clock.sleep,
            terminate_group=terminate,
        )
    assert signals == [(251, signal.SIGTERM)]


def test_capture_start_failure_prevents_generator_start():
    clock = FakeClock()
    capture = FakeProcess(300, clock, exit_at=0.0, returncode=2)
    launches = []

    with pytest.raises(CaptureStartError, match="before readiness"):
        wait_for_capture_ready(
            capture,
            ready=lambda: False,
            deadline_monotonic=5.0,
            poll_interval_s=0.1,
            monotonic_fn=clock.monotonic,
            utc_fn=clock.utc,
            sleep_fn=clock.sleep,
        )
    assert launches == []


def test_capture_readiness_returns_detection_uncertainty_interval():
    clock = FakeClock()
    capture = FakeProcess(350, clock)
    ready_mono, ready_utc, lower_mono, lower_utc = wait_for_capture_ready(
        capture,
        ready=lambda: clock.now >= 0.2,
        deadline_monotonic=1.0,
        poll_interval_s=0.1,
        monotonic_fn=clock.monotonic,
        utc_fn=clock.utc,
        sleep_fn=clock.sleep,
        earliest_ready_monotonic=0.0,
        earliest_ready_utc="T+0.000s",
    )
    assert ready_mono == pytest.approx(0.2)
    assert ready_utc == "T+0.200s"
    assert lower_mono == pytest.approx(0.1)
    assert lower_utc == "T+0.100s"


def test_capture_ready_monotonic_anchor_follows_a_slow_readiness_check():
    clock = FakeClock()

    def slow_ready_check():
        clock.now += 0.5
        return True

    ready_mono, ready_utc, _, _ = wait_for_capture_ready(
        FakeProcess(375, clock),
        ready=slow_ready_check,
        deadline_monotonic=1.0,
        poll_interval_s=0.1,
        monotonic_fn=clock.monotonic,
        utc_fn=clock.utc,
        earliest_ready_monotonic=0.0,
        earliest_ready_utc="T+0.000s",
    )
    assert ready_mono == pytest.approx(0.5)
    assert ready_utc == "T+0.500s"


def test_interruption_cleanup_signals_only_owned_process_groups():
    clock = FakeClock()
    capture = FakeProcess(400, clock)
    generator = FakeProcess(401, clock)
    entry = child_entry(generator, deadline=10, scheduled_end=5, clock=clock)
    signals = []

    def group_signal(process, sig):
        signals.append((process.pid, sig))
        process.returncode = -sig

    def group_exists(process):
        return process.poll() is None

    try:
        raise KeyboardInterrupt
    except KeyboardInterrupt:
        cleanup_owned_process_groups(
            capture,
            [entry],
            signal_group=group_signal,
            group_exists=group_exists,
            monotonic_fn=clock.monotonic,
            sleep_fn=clock.sleep,
            grace_s=0,
        )

    assert (400, signal.SIGINT) in signals
    assert (401, signal.SIGTERM) in signals
    assert all(pid in {400, 401} for pid, _ in signals)
