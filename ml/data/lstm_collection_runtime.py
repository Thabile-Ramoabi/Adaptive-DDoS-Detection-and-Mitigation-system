"""Deadline and process-group helpers for the bounded LSTM lab collector."""

import datetime as dt
import os
import signal
import subprocess
import time


class CaptureStartError(RuntimeError):
    pass


class CaptureStartTimeout(TimeoutError):
    pass


class GeneratorDeadlineExceeded(TimeoutError):
    pass


class SessionDeadlineExceeded(TimeoutError):
    pass


def clock_alignment_drift_seconds(
    anchor_utc, anchor_monotonic, current_utc, current_monotonic
):
    """Measure wall-clock drift against a monotonic schedule anchor."""
    anchor = dt.datetime.fromisoformat(anchor_utc)
    current = dt.datetime.fromisoformat(current_utc)
    expected = anchor + dt.timedelta(seconds=current_monotonic - anchor_monotonic)
    return (current - expected).total_seconds()


def signal_owned_process_group(process, sig):
    """Signal only the process group created by Popen(start_new_session=True)."""
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        return False
    return True


def owned_process_group_exists(process):
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def observe_generators(entries, *, monotonic_fn=time.monotonic, utc_fn=None):
    """Record a bounded exit-observation interval for each completed child."""
    current = monotonic_fn()
    current_utc = utc_fn() if utc_fn else None
    for entry in entries:
        process = entry["process"]
        if entry.get("process_exit_observed_utc") is not None:
            continue
        returncode = process.poll()
        if returncode is None:
            entry["last_process_poll_monotonic"] = current
            if utc_fn:
                entry["last_process_poll_utc"] = current_utc
            continue
        lower_mono = entry.get("last_process_poll_monotonic", current)
        upper_mono = current
        lower_utc = entry.get("last_process_poll_utc", entry["process_launch_ack_utc"])
        entry.update(
            process_returncode=returncode,
            process_exit_observed_utc=current_utc,
            process_exit_observed_monotonic=current,
            exit_time_lower_bound_utc=lower_utc,
            exit_time_upper_bound_utc=current_utc,
            exit_time_uncertainty_seconds=max(0.0, upper_mono - lower_mono),
            exit_relative_to_schedule=classify_exit_interval(
                lower_mono,
                upper_mono,
                entry["scheduled_end_monotonic"],
            ),
        )
        entry["early_exit_observed"] = entry["exit_relative_to_schedule"] == "EARLY"
    return current


def classify_exit_interval(lower_mono, upper_mono, scheduled_end_mono):
    if upper_mono < scheduled_end_mono:
        return "EARLY"
    if lower_mono >= scheduled_end_mono:
        return "LATE"
    return "UNCERTAIN_AT_SCHEDULE_BOUNDARY"


def check_generator_deadlines(
    entries,
    *,
    now,
    terminate_group=signal_owned_process_group,
    utc_fn=None,
):
    """Terminate an overdue owned group and fail the session explicitly."""
    for entry in entries:
        process = entry["process"]
        if entry.get("process_exit_observed_utc") is not None:
            if entry["process_returncode"]:
                raise RuntimeError(
                    f"Generator failed for {entry['action_id']}: "
                    f"{entry['process_returncode']}"
                )
            continue
        if process.poll() is None and now >= entry["action_deadline_monotonic"]:
            entry["deadline_exceeded_utc"] = utc_fn() if utc_fn else None
            entry["deadline_termination_signal"] = "SIGTERM"
            terminate_group(process, signal.SIGTERM)
            raise GeneratorDeadlineExceeded(
                f"Generator deadline exceeded for {entry['action_id']}"
            )


def wait_until_monitored(
    deadline_monotonic,
    *,
    capture_process,
    entries,
    overall_deadline_monotonic,
    poll_interval_s,
    monotonic_fn=time.monotonic,
    utc_fn=None,
    sleep_fn=time.sleep,
    terminate_group=signal_owned_process_group,
    clock_check=None,
):
    """Wait while checking capture, every active generator and both deadlines."""
    if deadline_monotonic > overall_deadline_monotonic:
        raise SessionDeadlineExceeded("Scheduled wait exceeds overall session deadline")
    while True:
        now = monotonic_fn()
        if clock_check is not None:
            clock_check(now)
        observe_generators(entries, monotonic_fn=lambda now=now: now, utc_fn=utc_fn)
        check_generator_deadlines(
            entries, now=now, terminate_group=terminate_group, utc_fn=utc_fn
        )
        if capture_process is not None and capture_process.poll() is not None:
            raise RuntimeError(
                "Capture process exited while session schedule was active: "
                f"{capture_process.returncode}"
            )
        if now >= overall_deadline_monotonic:
            live = [
                entry
                for entry in entries
                if entry.get("process_exit_observed_utc") is None
                and entry["process"].poll() is None
            ]
            for entry in live:
                entry["deadline_termination_signal"] = "SIGTERM"
                terminate_group(entry["process"], signal.SIGTERM)
            raise SessionDeadlineExceeded("Overall session deadline exceeded")
        if now >= deadline_monotonic:
            return now
        sleep_fn(min(poll_interval_s, deadline_monotonic - now))


def wait_for_capture_ready(
    capture_process,
    ready,
    deadline_monotonic,
    *,
    poll_interval_s,
    monotonic_fn=time.monotonic,
    utc_fn=None,
    sleep_fn=time.sleep,
    earliest_ready_monotonic=None,
    earliest_ready_utc=None,
):
    """Wait for a valid capture header and return its readiness clock pair."""
    lower_mono = (
        monotonic_fn() if earliest_ready_monotonic is None else earliest_ready_monotonic
    )
    lower_utc = earliest_ready_utc
    if lower_utc is None and utc_fn:
        lower_utc = utc_fn()
    while True:
        now = monotonic_fn()
        if capture_process.poll() is not None:
            raise CaptureStartError(
                f"Capture process exited before readiness: {capture_process.returncode}"
            )
        if ready():
            upper_utc = utc_fn() if utc_fn else None
            upper_mono = monotonic_fn()
            return upper_mono, upper_utc, lower_mono, lower_utc
        if now >= deadline_monotonic:
            raise CaptureStartTimeout("Timed out waiting for capture readiness")
        lower_mono = now
        lower_utc = utc_fn() if utc_fn else None
        sleep_fn(min(poll_interval_s, deadline_monotonic - now))


def cleanup_owned_process_groups(
    capture_process,
    entries,
    *,
    signal_group=signal_owned_process_group,
    group_exists=owned_process_group_exists,
    monotonic_fn=time.monotonic,
    sleep_fn=time.sleep,
    grace_s=3.0,
):
    """Stop only process groups this run created, escalating after a grace."""
    owned = []
    if capture_process is not None:
        owned.append((capture_process, signal.SIGINT))
    owned.extend((entry["process"], signal.SIGTERM) for entry in entries)
    unique = []
    seen = set()
    for process, initial_signal in owned:
        if process.pid in seen:
            continue
        seen.add(process.pid)
        unique.append((process, initial_signal))
        signal_group(process, initial_signal)

    deadline = monotonic_fn() + grace_s
    while monotonic_fn() < deadline and any(
        group_exists(process) for process, _ in unique
    ):
        sleep_fn(min(0.05, max(0.0, deadline - monotonic_fn())))

    for process, _ in unique:
        if group_exists(process):
            signal_group(process, signal.SIGKILL)
    for process, _ in unique:
        try:
            process.wait(timeout=max(0.1, grace_s))
        except subprocess.TimeoutExpired:
            signal_group(process, signal.SIGKILL)
            try:
                process.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
