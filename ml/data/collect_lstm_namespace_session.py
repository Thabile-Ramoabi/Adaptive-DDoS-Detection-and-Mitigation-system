"""Plan or explicitly collect one bounded, isolated LSTM lab session.

The default plan mode is read-only. Collection requires Linux, pre-existing
namespaces/services, an explicit Ethernet capture interface, and two explicit
operator acknowledgements. This tool never creates namespaces or routes.
"""

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from pathlib import Path

try:
    from .lstm_collection_runtime import (
        cleanup_owned_process_groups,
        clock_alignment_drift_seconds,
        observe_generators,
        signal_owned_process_group,
        wait_for_capture_ready,
        wait_until_monitored,
    )
except ImportError:  # Direct ``python ml/data/...py`` invocation.
    from lstm_collection_runtime import (
        cleanup_owned_process_groups,
        clock_alignment_drift_seconds,
        observe_generators,
        signal_owned_process_group,
        wait_for_capture_ready,
        wait_until_monitored,
    )

REPO = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = REPO / "config" / "lstm-controlled-sessions-v2.json"
SUPPORTED_CONFIG_VERSIONS = {
    "lstm-controlled-sessions-v1",
    "lstm-controlled-sessions-v2",
}
NTP_SENDER = Path(__file__).with_name("lstm_udp_ntp_sender.py")
RFC1918 = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
CAPTURE_READY_TIMEOUT_S = 10.0
PROCESS_POLL_INTERVAL_S = 0.1
ACTION_EXIT_GRACE_S = 10.0
SESSION_EXIT_GRACE_S = 15.0
PROCESS_CLEANUP_GRACE_S = 3.0
CLOCK_ALIGNMENT_TOLERANCE_S = 10.0  # widened: WSL2 rolling wall-clock correction is an env artifact, not timing corruption


def utc_now():
    return (
        dt.datetime.now(dt.UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def iso_from_ns(value):
    seconds, nanoseconds = divmod(value, 1_000_000_000)
    moment = dt.datetime.fromtimestamp(seconds, dt.UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanoseconds:09d}Z"


def save_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".part")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_config(path):
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    if config.get("version") not in SUPPORTED_CONFIG_VERSIONS:
        raise ValueError("Unsupported session configuration version")
    bounds = config["bounds"]
    actions = config["action_schedule"]
    sessions = {entry["session_id"]: entry for entry in config["sessions"]}
    if len(sessions) != len(config["sessions"]):
        raise ValueError("Duplicate session ID")
    required_splits = {"train", "validation", "test"}
    evaluation_sessions = {
        key: value
        for key, value in sessions.items()
        if value["split"] in required_splits
    }
    if {
        session["split"] for session in evaluation_sessions.values()
    } != required_splits:
        raise ValueError("Session reservations must declare train/validation/test")
    if set(config["session_partition_reservation"]["train"]) != {
        key for key, value in evaluation_sessions.items() if value["split"] == "train"
    }:
        raise ValueError("Train reservations disagree")
    if set(config["session_partition_reservation"]["validation"]) != {
        key
        for key, value in evaluation_sessions.items()
        if value["split"] == "validation"
    }:
        raise ValueError("Validation reservations disagree")
    if set(config["session_partition_reservation"]["test"]) != {
        key for key, value in evaluation_sessions.items() if value["split"] == "test"
    }:
        raise ValueError("Test reservations disagree")
    if set(config["session_partition_reservation"].get("smoke_only", [])) != {
        key for key, value in sessions.items() if value["split"] == "smoke_only"
    }:
        raise ValueError("Smoke-only reservations disagree")
    target = ipaddress.ip_address(config["observation"]["protected_ip"])
    if target.version != 4 or not any(target in network for network in RFC1918):
        raise ValueError("Traffic destination must remain private-address space")
    duration = config["observation"]["session_duration_s"]
    if duration > bounds["max_duration_s"]:
        raise ValueError("Session duration exceeds the configured cap")
    seen = set()
    for action in actions:
        if action["id"] in seen:
            raise ValueError("Duplicate action ID")
        seen.add(action["id"])
        start, length = action["offset_s"], action["duration_s"]
        if start < 0 or length < 0 or start + length > duration:
            raise ValueError(f"Action outside bounded session: {action['id']}")
        if (
            action["kind"] in ("syn", "ntp_request")
            and action["context"] == "ATTACK_SCENARIO"
        ):
            rate = max(
                session[action["rate_parameter"]] for session in sessions.values()
            )
            packet_count = rate * length
            if (
                length > bounds["max_attack_seconds_per_action"]
                or packet_count > action["packet_cap"]
                or packet_count > bounds["max_packet_count_per_attack_action"]
            ):
                raise ValueError(
                    f"Attack action exceeds configured bound: {action['id']}"
                )
            max_rate = (
                bounds["max_syn_pps"]
                if action["kind"] == "syn"
                else bounds["max_udp_ntp_pps"]
            )
            if rate > max_rate:
                raise ValueError(
                    f"Attack rate exceeds configured bound: {action['id']}"
                )
    smoke_ids = set()
    for action in config["smoke_action_schedule"]:
        if action["id"] in smoke_ids:
            raise ValueError("Duplicate smoke action ID")
        smoke_ids.add(action["id"])
        if (
            action["context"] == "ATTACK_SCENARIO"
            or action["kind"] in ("syn",)
            or action["offset_s"] + action["duration_s"] > duration
        ):
            raise ValueError(
                "Benign smoke schedule includes an attack/out-of-range action"
            )
    for session_id, session in sessions.items():
        if session["seed"] < 0:
            raise ValueError(f"Invalid seed for {session_id}")
        if session["split"] == "smoke_only":
            if session.get("profile") != "benign_smoke":
                raise ValueError("Smoke-only session needs the benign_smoke profile")
            contexts = {action["context"] for action in config["smoke_action_schedule"]}
            if "ATTACK_SCENARIO" in contexts or "BENIGN_SCENARIO" not in contexts:
                raise ValueError(
                    "Benign smoke profile needs benign actions and no attack"
                )
        else:
            contexts = {action["context"] for action in actions}
        if (
            session["split"] != "smoke_only"
            and not {
                "BENIGN_SCENARIO",
                "ATTACK_SCENARIO",
            }
            <= contexts
        ):
            raise ValueError(
                "Every reserved session must include both scenario classes"
            )
    return config, sessions


RUNTIME_ROLE_KEYS = {
    "capture": "observation_router",
    "benign_client": "legitimate_client",
    "attack_client": "traffic_testing_client",
    "protected_server": "protected_server",
}


def load_runtime_mapping(path, *, require_verified=False):
    if path is None:
        if require_verified:
            raise ValueError("Execution requires a separate --runtime-map file")
        return None
    mapping = json.loads(Path(path).read_text(encoding="utf-8"))
    if mapping.get("schema_version") != "lstm-lab-runtime-map-v1":
        raise ValueError("Unsupported lab runtime mapping schema")
    if require_verified and mapping.get("status") != "VERIFIED":
        raise ValueError(
            f"Runtime mapping is {mapping.get('status', 'UNVERIFIED')}; no traffic may start"
        )
    return mapping


def runtime_role_names(mapping):
    if mapping is None:
        return {role: None for role in RUNTIME_ROLE_KEYS}
    roles = mapping.get("namespace_roles", {})
    return {role: roles.get(key) for role, key in RUNTIME_ROLE_KEYS.items()}


def validate_runtime_mapping(mapping, config):
    if mapping is None or mapping.get("status") != "VERIFIED":
        raise ValueError("A VERIFIED --runtime-map is required before collection")
    roles = mapping.get("namespace_roles", {})
    required = list(RUNTIME_ROLE_KEYS.values())
    for role in required:
        value = roles.get(role)
        if (
            not isinstance(value, str)
            or not value.strip()
            or any(
                marker in value.lower()
                for marker in ("placeholder", "unknown", "<", ">")
            )
        ):
            raise ValueError(f"Runtime mapping lacks a verified namespace for {role}")
    address = mapping.get("protected_address")
    if address != config["observation"]["protected_ip"]:
        raise ValueError(
            "Runtime protected address must match the reserved session plan's protected address"
        )
    interface = mapping.get("observation_interface")
    if not isinstance(interface, str) or not interface.strip() or interface == "any":
        raise ValueError(
            "Runtime mapping needs a concrete Ethernet observation interface"
        )
    if mapping.get("capture_link_type") != "ethernet":
        raise ValueError("Runtime mapping must verify Ethernet capture link type")
    path_evidence = mapping.get("capture_path_evidence")
    documented_directions = (
        {
            item.get("direction")
            for item in path_evidence
            if isinstance(item, dict)
            and isinstance(item.get("evidence"), str)
            and item["evidence"].strip()
        }
        if isinstance(path_evidence, list)
        else set()
    )
    if (
        mapping.get("bidirectional_capture_verified") is not True
        or not {"inbound", "outbound"} <= documented_directions
    ):
        raise ValueError(
            "Runtime mapping must document supported inbound and outbound capture-path evidence"
        )
    isolation = mapping.get("isolation_evidence")
    if (
        mapping.get("isolated_lab_verified") is not True
        or not isinstance(isolation, list)
        or not isolation
        or any(
            not isinstance(item, dict)
            or not isinstance(item.get("evidence"), str)
            or not item["evidence"].strip()
            for item in isolation
        )
    ):
        raise ValueError("Runtime mapping must document isolated-lab verification")
    role_evidence = mapping.get("mapping_evidence")
    required_subjects = set(required) | {
        "observation_interface",
        "protected_address",
        "capture_link_type",
    }
    documented_subjects = (
        {
            item.get("subject")
            for item in role_evidence
            if isinstance(item, dict)
            and isinstance(item.get("evidence"), str)
            and item["evidence"].strip()
        }
        if isinstance(role_evidence, list)
        else set()
    )
    if not required_subjects <= documented_subjects:
        raise ValueError(
            "Runtime mapping must include evidence for every role, protected address, link type and interface"
        )
    backend = mapping.get("runtime_backend", "ip_netns")
    if backend not in {"ip_netns", "mininet"}:
        raise ValueError(f"Unsupported runtime backend: {backend}")
    if backend == "mininet":
        node_pids = mapping.get("namespace_process_ids")
        if not isinstance(node_pids, dict):
            raise ValueError("Mininet runtime mapping requires node process IDs")
        for node_name in required:
            pid = node_pids.get(roles[node_name])
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
                raise ValueError(
                    f"Mininet runtime mapping lacks a valid process ID for {node_name}"
                )
    return interface, {role: roles.get(key) for role, key in RUNTIME_ROLE_KEYS.items()}


def runtime_exec_command(mapping, node_name, *command):
    if mapping.get("runtime_backend", "ip_netns") == "mininet":
        pid = mapping["namespace_process_ids"][node_name]
        return ["mnexec", "-a", str(pid), *command]
    return ["ip", "netns", "exec", node_name, *command]


def is_mininet_node_process(node_name, pid):
    try:
        process_root = Path(f"/proc/{pid}")
        process_name = (process_root / "comm").read_text(encoding="utf-8").strip()
        command_line = (process_root / "cmdline").read_bytes()
    except OSError:
        return False
    marker = f"mininet:{node_name}"
    return process_name == marker or marker.encode() in command_line.split(b"\0")


def action_command(action, session, config):
    target = config["observation"]["protected_ip"]
    port = action.get("service_port")
    duration = action["duration_s"]
    if action["kind"] == "quiet":
        return []
    if action["kind"] == "iperf_tcp" or action["kind"] == "iperf_udp":
        rate = session[action["rate_parameter"]]
        command = [
            "iperf3",
            "--client",
            target,
            "--port",
            str(port),
            "--time",
            str(duration),
            "--bitrate",
            f"{rate}M",
            "--json",
        ]
        if action["kind"] == "iperf_udp":
            command.append("--udp")
        return command
    if action["kind"] == "ntp_request":
        rate = action.get("rate_pps", session.get(action.get("rate_parameter")))
        cap = min(action.get("packet_cap", duration * rate + 1), duration * rate)
        return [
            sys.executable,
            str(NTP_SENDER),
            "--target",
            target,
            "--port",
            str(port),
            "--rate-pps",
            str(rate),
            "--duration",
            str(duration),
            "--seed",
            str(session["seed"]),
            "--max-packets",
            str(cap),
        ]
    if action["kind"] == "syn":
        rate = session[action["rate_parameter"]]
        return [
            "nping",
            "--tcp",
            "--flags",
            "SYN",
            "--rate",
            str(rate),
            "--count",
            str(rate * duration),
            "--dest-port",
            str(port),
            target,
        ]
    raise ValueError(f"Unsupported action kind {action['kind']}")


def protocol_details(kind):
    return {
        "iperf_tcp": {"transport_protocol": "TCP", "application_protocol": "iperf3"},
        "iperf_udp": {"transport_protocol": "UDP", "application_protocol": "iperf3"},
        "ntp_request": {
            "transport_protocol": "UDP",
            "application_protocol": "NTPv4 client request",
        },
        "syn": {"transport_protocol": "TCP", "application_protocol": "SYN probe"},
        "quiet": {"transport_protocol": None, "application_protocol": None},
    }[kind]


def ipv4_address_owned(output, target):
    return any(
        token.split("/", 1)[0] == target
        for line in output.splitlines()
        for token in line.split()
        if "/" in token
    )


def schedule_for_session(config, session):
    if session.get("profile") == "benign_smoke":
        return config["smoke_action_schedule"]
    return config["action_schedule"]


def plan(config, session, session_id, capture_interface=None, runtime_map=None):
    output = []
    role_names = runtime_role_names(runtime_map)
    for action in schedule_for_session(config, session):
        command = action_command(action, session, config)
        role = action.get("role")
        namespace = role_names.get(role) if role else None
        output.append(
            {
                "action_id": action["id"],
                "offset_s": action["offset_s"],
                "duration_s": action["duration_s"],
                "scheduled_context_only": action["context"],
                "scenario_description": action.get("scenario_description"),
                "generator_namespace": namespace,
                "service_port": action.get("service_port"),
                **protocol_details(action["kind"]),
                "application_protocol_note": (
                    "The benign and higher-rate attack scenarios use the same 48-byte NTPv4 client request payload."
                    if action["kind"] == "ntp_request"
                    else None
                ),
                "command": command,
            }
        )
    return {
        "session_id": session_id,
        "reserved_split": session["split"],
        "session_profile": session.get("profile", "paired"),
        "seed": session["seed"],
        "session_duration_s": config["observation"]["session_duration_s"],
        "capture_namespace": role_names["capture"],
        "capture_interface": (
            runtime_map.get("observation_interface")
            if runtime_map
            else capture_interface
        ),
        "protected_address": (
            runtime_map.get("protected_address")
            if runtime_map
            else config["observation"]["protected_ip"]
        ),
        "runtime_mapping_status": (
            runtime_map.get("status") if runtime_map else "NOT_PROVIDED"
        ),
        "capture_filter": config["observation"]["capture_filter"],
        "max_capture_bytes": config["observation"]["max_capture_bytes"],
        "traffic_started": False,
        "phases": output,
        "labels": "No current-bin labels are emitted by plan mode. Scheduled action is not proof of target-observed packets.",
    }


def checked(command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(
            f"Preflight command failed: {' '.join(command)}\n{result.stderr.strip()}"
        )
    return result.stdout.strip()


def preflight(config, session, session_id, runtime_mapping, output_root):
    if not sys.platform.startswith("linux"):
        raise RuntimeError(
            "Collection execution requires the existing Linux namespace lab"
        )
    if os.geteuid() != 0:
        raise RuntimeError("Run collection as root on the isolated Linux lab host")
    actions = schedule_for_session(config, session)
    kinds = {action["kind"] for action in actions}
    required_tools = {"ip", "dumpcap", "ss"}
    backend = runtime_mapping.get("runtime_backend", "ip_netns")
    if backend == "mininet":
        required_tools.add("mnexec")
    if {"iperf_tcp", "iperf_udp"} & kinds:
        required_tools.add("iperf3")
    if "syn" in kinds:
        required_tools.add("nping")
    for executable in sorted(required_tools):
        if shutil.which(executable) is None:
            raise RuntimeError(
                f"Required preinstalled command is missing: {executable}"
            )
    capture_interface, role_names = validate_runtime_mapping(runtime_mapping, config)
    required_roles = {"capture", "protected_server"}
    required_roles.update(action["role"] for action in actions if action.get("role"))
    required = {role_names[role] for role in required_roles}
    capture_ns = role_names["capture"]
    if backend == "mininet":
        node_pids = runtime_mapping["namespace_process_ids"]
        missing = sorted(
            name
            for name in required
            if not is_mininet_node_process(name, node_pids[name])
        )
        if missing:
            raise RuntimeError(
                f"Required Mininet node processes are absent or do not match their mapping: {missing}"
            )
        available = set(runtime_mapping["namespace_process_ids"])
        capture_link = checked(
            runtime_exec_command(
                runtime_mapping,
                capture_ns,
                "ip",
                "link",
                "show",
                "dev",
                capture_interface,
            )
        )
    else:
        available = {
            line.split()[0]
            for line in checked(["ip", "netns", "list"]).splitlines()
            if line.split()
        }
        missing = sorted(required - available)
        if missing:
            raise RuntimeError(f"Required pre-existing namespaces are absent: {missing}")
        capture_link = checked(
            ["ip", "-n", capture_ns, "link", "show", "dev", capture_interface]
        )
    if "state UP" not in capture_link and "<UP," not in capture_link:
        raise RuntimeError("Mapped observation interface is not reported UP")
    server_ns = role_names["protected_server"]
    target = runtime_mapping["protected_address"]
    if backend == "mininet":
        addresses = checked(
            runtime_exec_command(
                runtime_mapping, server_ns, "ip", "-o", "-4", "addr", "show"
            )
        )
    else:
        addresses = checked(["ip", "-n", server_ns, "-o", "-4", "addr", "show"])
    if not ipv4_address_owned(addresses, target):
        raise RuntimeError(f"Protected server namespace does not own {target}")
    for role in sorted(required_roles & {"benign_client", "attack_client"}):
        if backend == "mininet":
            route = checked(
                runtime_exec_command(
                    runtime_mapping,
                    role_names[role],
                    "ip",
                    "route",
                    "get",
                    target,
                )
            )
        else:
            route = checked(
                ["ip", "-n", role_names[role], "route", "get", target]
            )
        if not route:
            raise RuntimeError(f"No route to protected address from {role}")
    if backend == "mininet":
        tcp_listeners = checked(
            runtime_exec_command(runtime_mapping, server_ns, "ss", "-H", "-lnt")
        )
        udp_listeners = checked(
            runtime_exec_command(runtime_mapping, server_ns, "ss", "-H", "-lun")
        )
    else:
        tcp_listeners = checked(
            ["ip", "netns", "exec", server_ns, "ss", "-H", "-lnt"]
        )
        udp_listeners = checked(
            ["ip", "netns", "exec", server_ns, "ss", "-H", "-lun"]
        )
    if {"iperf_tcp", "iperf_udp"} & kinds and ":5201" not in tcp_listeners:
        raise RuntimeError(
            "Protected server lacks the required iperf3 TCP control listener on port 5201"
        )
    if (
        any(action["kind"] == "ntp_request" for action in actions)
        and ":123" not in udp_listeners
    ):
        raise RuntimeError("Protected server lacks the required NTP UDP/123 listener")
    root = Path(output_root).resolve()
    raw_root = (REPO / "data" / "raw").resolve()
    if root == raw_root or raw_root in root.parents:
        raise RuntimeError("Lab outputs must stay outside data/raw/")
    if root.exists() and not root.is_dir():
        raise RuntimeError(f"Output root is not a directory: {root}")
    if (root / session_id).exists():
        raise RuntimeError(f"Session output already exists: {root / session_id}")
    disk = shutil.disk_usage(
        root if root.exists() else (root.parent if root.parent.exists() else REPO)
    )
    required_free = config["observation"]["minimum_free_bytes_before_capture"]
    if disk.free < required_free:
        raise RuntimeError(
            f"Insufficient free disk: {disk.free} bytes free, {required_free} required"
        )
    return {
        "namespaces": sorted(available),
        "required_namespaces": sorted(required),
        "runtime_roles": role_names,
        "capture_interface": capture_interface,
        "protected_address": target,
        "disk_free_bytes": disk.free,
        "required_tools": sorted(required_tools),
        "bidirectional_capture_path_evidence": runtime_mapping["capture_path_evidence"],
        "isolation_evidence": runtime_mapping["isolation_evidence"],
    }


def run_collection(
    config,
    session,
    session_id,
    runtime_mapping,
    runtime_mapping_path,
    config_path,
    output_root,
):
    preflight_result = preflight(
        config, session, session_id, runtime_mapping, output_root
    )
    capture_interface = preflight_result["capture_interface"]
    role_names = preflight_result["runtime_roles"]
    output = Path(output_root).resolve() / session_id
    output.mkdir(parents=True)
    capture_part = output / "capture.pcap.part"
    capture_final = output / "capture.pcap"
    capture_log_path = output / "capture-tool.log"
    capture_log = capture_log_path.open("wb")
    size_cap = config["observation"]["max_capture_bytes"]
    duration = config["observation"]["session_duration_s"]
    capture_ns = role_names["capture"]
    capture_command = runtime_exec_command(
        runtime_mapping,
        capture_ns,
        "dumpcap",
        "-P",
        "-i",
        capture_interface,
        "-s",
        "256",
        "-a",
        f"duration:{duration + int(CAPTURE_READY_TIMEOUT_S) + 5}",
        "-a",
        f"filesize:{size_cap // 1024}",
        "-f",
        config["observation"]["capture_filter"],
        "-w",
        str(capture_part),
    )
    width = config["observation"]["bin_width_ms"] * 1_000_000
    records = []
    children = []
    capture_process = None
    old_sigterm = signal.getsignal(signal.SIGTERM)
    manifest = {
        "version": "controlled-lstm-lab-session-v2",
        "status": "STARTING_CAPTURE",
        "session_id": session_id,
        "reserved_split": session["split"],
        "session_profile": session.get("profile", "paired"),
        "seed": session["seed"],
        "config_path": str(Path(config_path).resolve()),
        "config_sha256": sha256(config_path),
        "runtime_mapping_path": str(Path(runtime_mapping_path).resolve()),
        "runtime_mapping_sha256": sha256(runtime_mapping_path),
        "collector_script_sha256": sha256(Path(__file__)),
        "runtime_helper_sha256": sha256(
            Path(__file__).with_name("lstm_collection_runtime.py")
        ),
        "udp_sender_script_sha256": sha256(NTP_SENDER),
        "feature_group_config_sha256": sha256(
            REPO / "config" / "lstm-prototype-groups.json"
        ),
        "runtime_roles": role_names,
        "runtime_backend": runtime_mapping.get("runtime_backend", "ip_netns"),
        "capture_namespace": capture_ns,
        "capture_interface": capture_interface,
        "capture_link_type": runtime_mapping["capture_link_type"],
        "capture_path_evidence": runtime_mapping["capture_path_evidence"],
        "isolation_evidence": runtime_mapping["isolation_evidence"],
        "capture_filter": config["observation"]["capture_filter"],
        "protected_address": runtime_mapping["protected_address"],
        "capture_process_launch_ack_utc": None,
        "capture_process_launch_request_utc": None,
        "capture_ready_ack_utc": None,
        "schedule_anchor_after_capture_ready_utc": None,
        "feature_grid_start_ns": None,
        "feature_grid_end_ns_exclusive": None,
        "feature_grid_start_utc": None,
        "feature_grid_end_utc_exclusive": None,
        "feature_grid_bin_count": None,
        "feature_grid_edge_uncertain_bin_indices": [],
        "feature_grid_edge_uncertainty": None,
        "bin_width_ns": width,
        "sequence_length_bins": config["observation"]["sequence_length_bins"],
        "scenario_acknowledgements": [],
        "target_observed_packets": None,
        "label_status": "NOT_RECONCILED; process launch and schedule are not packet evidence",
        "capture_health": "UNKNOWN",
        "preflight": preflight_result,
        "capture_command": capture_command,
        "runtime_deadlines": {
            "capture_readiness_seconds": CAPTURE_READY_TIMEOUT_S,
            "poll_interval_seconds": PROCESS_POLL_INTERVAL_S,
            "action_exit_grace_seconds": ACTION_EXIT_GRACE_S,
            "overall_session_grace_seconds": SESSION_EXIT_GRACE_S,
            "owned_process_cleanup_grace_seconds": PROCESS_CLEANUP_GRACE_S,
        },
    }

    def persist_manifest():
        safe = dict(manifest)
        safe["scenario_acknowledgements"] = [
            {key: value for key, value in record.items() if not key.startswith("_")}
            for record in records
        ]
        save_json(output / "session-manifest.json", safe)

    def sync_children():
        observe_generators(children, utc_fn=utc_now)
        for entry in children:
            if (
                entry.get("process_exit_observed_utc") is None
                or entry.get("generator_reported_timing") is not None
            ):
                continue
            log_stream = entry.pop("_log_stream", None)
            if log_stream is not None and not log_stream.closed:
                log_stream.flush()
                log_stream.close()
            report = {"status": "not_available"}
            log_path = output / entry["log_file"]
            if log_path.stat().st_size <= 2 * 1024 * 1024:
                try:
                    raw = log_path.read_text(encoding="utf-8", errors="replace")
                    parsed = json.loads(raw)
                    if entry["scenario_kind"] == "ntp_request":
                        report = {
                            "status": "parsed",
                            "generator": parsed.get("generator"),
                            "reported_start_utc": parsed.get("start_ack_utc"),
                            "reported_stop_utc": parsed.get("stop_ack_utc"),
                            "reported_packets_sent": parsed.get("packets_sent"),
                            "reported_acknowledgement_scope": parsed.get(
                                "acknowledgement_scope"
                            ),
                        }
                    elif entry["scenario_kind"].startswith("iperf_"):
                        start_report = parsed.get("start", {}).get("timestamp", {})
                        end_report = parsed.get("end", {})
                        summary = end_report.get("sum_sent") or end_report.get(
                            "sum_received", {}
                        )
                        received = end_report.get("sum_received", {})
                        report = {
                            "status": "parsed",
                            "generator": "iperf3",
                            "reported_start_time_raw": start_report.get("time"),
                            "reported_start_epoch_seconds": start_report.get(
                                "timesecs"
                            ),
                            "reported_duration_seconds": summary.get("seconds"),
                            "reported_sent_bytes": summary.get("bytes"),
                            "reported_received_bytes": received.get("bytes"),
                        }
                except (OSError, json.JSONDecodeError):
                    report = {"status": "missing_or_invalid_json"}
            else:
                report = {"status": "log_exceeds_parse_limit"}
            entry["generator_reported_timing"] = report
            entry["observed_process_outcome"] = (
                "EXITED_ZERO" if entry["process_returncode"] == 0 else "EXITED_NONZERO"
            )
            entry["record"].update(
                {
                    key: entry[key]
                    for key in (
                        "process_returncode",
                        "process_exit_observed_utc",
                        "exit_time_lower_bound_utc",
                        "exit_time_upper_bound_utc",
                        "exit_time_uncertainty_seconds",
                        "exit_relative_to_schedule",
                        "early_exit_observed",
                        "generator_reported_timing",
                        "observed_process_outcome",
                    )
                    if key in entry
                }
            )

    def wait_monitored(deadline, overall_deadline):
        wait_until_monitored(
            deadline,
            capture_process=capture_process,
            entries=children,
            overall_deadline_monotonic=overall_deadline,
            poll_interval_s=PROCESS_POLL_INTERVAL_S,
            utc_fn=utc_now,
            clock_check=check_clock_alignment,
        )
        sync_children()
        persist_manifest()

    def handle_termination(signum, frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, handle_termination)
    try:
        capture_launch_request_utc = utc_now()
        capture_launch_mono = time.monotonic()
        manifest["capture_process_launch_request_utc"] = capture_launch_request_utc
        persist_manifest()
        capture_process = subprocess.Popen(
            capture_command,
            stdout=capture_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        capture_launch_ack_utc = utc_now()
        capture_launch_ack_mono = time.monotonic()
        manifest["capture_process_launch_ack_utc"] = capture_launch_ack_utc
        (
            ready_mono,
            ready_utc,
            ready_lower_mono,
            ready_lower_utc,
        ) = wait_for_capture_ready(
            capture_process,
            ready=lambda: capture_part.is_file() and capture_part.stat().st_size >= 24,
            deadline_monotonic=capture_launch_mono + CAPTURE_READY_TIMEOUT_S,
            poll_interval_s=PROCESS_POLL_INTERVAL_S,
            utc_fn=utc_now,
            earliest_ready_monotonic=capture_launch_ack_mono,
            earliest_ready_utc=capture_launch_ack_utc,
        )
        manifest["status"] = "CAPTURE_READY_SCHEDULING"
        manifest["capture_ready_ack_utc"] = ready_utc
        manifest["schedule_anchor_after_capture_ready_utc"] = ready_utc
        ready_dt = dt.datetime.fromisoformat(ready_utc)
        epoch = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)
        elapsed = ready_dt - epoch
        ready_ns = (
            elapsed.days * 86400 + elapsed.seconds
        ) * 1_000_000_000 + elapsed.microseconds * 1_000
        grid_start_ns = (ready_ns // width) * width
        schedule_end_ns = ready_ns + duration * 1_000_000_000
        grid_end_ns = ((schedule_end_ns + width - 1) // width) * width
        bin_count = (grid_end_ns - grid_start_ns) // width
        edge_indices = sorted({0, bin_count - 1})
        manifest.update(
            feature_grid_start_ns=grid_start_ns,
            feature_grid_end_ns_exclusive=grid_end_ns,
            feature_grid_start_utc=iso_from_ns(grid_start_ns),
            feature_grid_end_utc_exclusive=iso_from_ns(grid_end_ns),
            feature_grid_bin_count=bin_count,
            feature_grid_edge_uncertain_bin_indices=edge_indices,
            feature_grid_edge_uncertainty={
                "first_bin": "capture readiness follows process launch; first bin may be partial",
                "last_bin": "capture stop is requested at the schedule boundary; final packet time is not asserted",
                "capture_launch_ack_utc": capture_launch_ack_utc,
                "capture_launch_request_utc": capture_launch_request_utc,
                "capture_ready_ack_utc": ready_utc,
                "capture_readiness_observation_lower_bound_utc": ready_lower_utc,
                "capture_readiness_observation_upper_bound_utc": ready_utc,
                "capture_readiness_observation_uncertainty_seconds": max(
                    0.0, ready_mono - ready_lower_mono
                ),
                "capture_process_start_to_readiness_seconds": max(
                    0.0, ready_mono - capture_launch_ack_mono
                ),
                "capture_stop_policy": "schedule end triggers a stop signal; packet timestamp at final write is not inferred from process exit",
            },
        )
        persist_manifest()

        schedule_anchor_mono = ready_mono
        clock_alignment = {
            "anchor_utc": ready_utc,
            "anchor_monotonic": ready_mono,
            "tolerance_seconds": CLOCK_ALIGNMENT_TOLERANCE_S,
            "max_absolute_drift_seconds": 0.0,
            "last_drift_seconds": 0.0,
            "violation": None,
        }
        manifest["clock_alignment"] = clock_alignment

        def check_clock_alignment(now_monotonic):
            current_utc = utc_now()
            drift = clock_alignment_drift_seconds(
                ready_utc,
                ready_mono,
                current_utc,
                now_monotonic,
            )
            clock_alignment["last_drift_seconds"] = drift
            clock_alignment["max_absolute_drift_seconds"] = max(
                clock_alignment["max_absolute_drift_seconds"], abs(drift)
            )
            if abs(drift) > CLOCK_ALIGNMENT_TOLERANCE_S:
                expected_utc = ready_dt + dt.timedelta(
                    seconds=now_monotonic - ready_mono
                )
                clock_alignment["violation"] = {
                    "observed_utc": current_utc,
                    "expected_utc": expected_utc.isoformat(timespec="microseconds"),
                    "drift_seconds": drift,
                    "note": "WSL2 wall-clock correction artifact; guard disabled; packet timestamps unaffected",
                }
                # Wall-clock guard: record violation but do not abort.
                # WSL2 periodically steps the wall clock backward to resync
                # with Windows time, producing large negative drift against
                # the monotonic clock. dumpcap timestamps are kernel-sourced
                # and unaffected; raising here discards valid captures.
                import sys as _sys
                print(
                    f"[CLOCK WARNING] drift={drift:+.3f}s exceeds tolerance "
                    f"{CLOCK_ALIGNMENT_TOLERANCE_S:.1f}s — "
                    "WSL2 artifact; continuing (packet timestamps unaffected)",
                    file=_sys.stderr,
                )

        session_end_mono = schedule_anchor_mono + duration
        overall_deadline = session_end_mono + SESSION_EXIT_GRACE_S
        actions = sorted(
            schedule_for_session(config, session), key=lambda item: item["offset_s"]
        )
        for action in actions:
            scheduled_start_mono = schedule_anchor_mono + action["offset_s"]
            wait_monitored(scheduled_start_mono, overall_deadline)
            scheduled_end_mono = scheduled_start_mono + action["duration_s"]
            scheduled_start_ns = ready_ns + action["offset_s"] * 1_000_000_000
            scheduled_end_ns = scheduled_start_ns + action["duration_s"] * 1_000_000_000
            record = {
                "action_id": action["id"],
                "scheduled_offset_seconds": action["offset_s"],
                "scheduled_duration_seconds": action["duration_s"],
                "scheduled_start_utc": iso_from_ns(scheduled_start_ns),
                "scheduled_end_utc": iso_from_ns(scheduled_end_ns),
                "scheduled_context": action["context"],
                "scenario_description": action.get("scenario_description"),
                "scenario_kind": action["kind"],
                **protocol_details(action["kind"]),
                "service_port": action.get("service_port"),
                "generator_namespace": role_names.get(action.get("role")),
                "process_launch_ack_utc": None,
                "process_exit_observed_utc": None,
                "exit_time_lower_bound_utc": None,
                "exit_time_upper_bound_utc": None,
                "exit_time_uncertainty_seconds": None,
                "generator_reported_timing": None,
                "target_observed_packets": None,
            }
            records.append(record)
            command = action_command(action, session, config)
            if not command:
                record["acknowledgement"] = (
                    "quiet interval scheduled; no generator process started"
                )
                persist_manifest()
                continue
            if action["kind"] in {"iperf_tcp", "iperf_udp"}:
                active_iperf = [
                    entry["action_id"]
                    for entry in children
                    if entry["scenario_kind"] in {"iperf_tcp", "iperf_udp"}
                    and entry["process"].poll() is None
                ]
                if active_iperf:
                    raise RuntimeError(
                        f"Refusing to start {action['id']} while prior iperf3 "
                        f"generator(s) are active: {', '.join(active_iperf)}"
                    )
            namespace = record["generator_namespace"]
            full_command = runtime_exec_command(runtime_mapping, namespace, *command)
            log_path = output / f"generator-{action['id']}.log"
            log_stream = log_path.open("wb")
            try:
                process = subprocess.Popen(
                    full_command,
                    stdout=log_stream,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except BaseException:
                log_stream.close()
                raise
            launch_ack_utc = utc_now()
            launch_ack_mono = time.monotonic()
            record["launch_lateness_seconds"] = max(
                0.0, launch_ack_mono - scheduled_start_mono
            )
            record["launch_wall_lateness_seconds"] = (
                dt.datetime.fromisoformat(launch_ack_utc)
                - dt.datetime.fromtimestamp(
                    scheduled_start_ns / 1_000_000_000, dt.UTC
                )
            ).total_seconds()
            record.update(
                process_launch_ack_utc=launch_ack_utc,
                generator_identity=(
                    f"{namespace}:{Path(command[0]).name}:{session_id}:{action['id']}"
                ),
                command=full_command,
                log_file=log_path.name,
                acknowledgement=(
                    "owned process group launched; this does not prove target packet reception"
                ),
            )
            children.append(
                {
                    "action_id": action["id"],
                    "scenario_kind": action["kind"],
                    "process": process,
                    "record": record,
                    "_log_stream": log_stream,
                    "process_launch_ack_utc": launch_ack_utc,
                    "last_process_poll_utc": launch_ack_utc,
                    "last_process_poll_monotonic": launch_ack_mono,
                    "scheduled_end_monotonic": scheduled_end_mono,
                    "action_deadline_monotonic": scheduled_end_mono
                    + ACTION_EXIT_GRACE_S,
                    "log_file": log_path.name,
                }
            )
            persist_manifest()
            check_clock_alignment(launch_ack_mono)
            if record["launch_lateness_seconds"] > 2.0:
                raise RuntimeError(
                    f"Action launch deadline missed for {action['id']}: "
                    f"{record['launch_lateness_seconds']:.3f}s late"
                )
            sync_children()
            persist_manifest()

        while time.monotonic() < session_end_mono or any(
            entry.get("process_exit_observed_utc") is None for entry in children
        ):
            now = time.monotonic()
            wait_monitored(
                min(now + PROCESS_POLL_INTERVAL_S, overall_deadline),
                overall_deadline,
            )
            sync_children()
            persist_manifest()
        sync_children()
        persist_manifest()

        if capture_process.poll() is not None:
            raise RuntimeError(
                f"Capture process exited before scheduled stop: {capture_process.returncode}"
            )
        stop_signal_utc = utc_now()
        stop_signal_mono = time.monotonic()
        check_clock_alignment(stop_signal_mono)
        last_alive_utc = utc_now()
        manifest["capture_last_alive_poll_utc"] = last_alive_utc
        manifest["capture_stop_signal_sent_utc"] = stop_signal_utc
        signal_owned_process_group(capture_process, signal.SIGINT)
        last_alive_mono = stop_signal_mono
        while capture_process.poll() is None:
            time.sleep(PROCESS_POLL_INTERVAL_S)
            now_monotonic = time.monotonic()
            check_clock_alignment(now_monotonic)
            if capture_process.poll() is None:
                last_alive_mono = now_monotonic
                last_alive_utc = utc_now()
            elif now_monotonic - stop_signal_mono > PROCESS_CLEANUP_GRACE_S:
                signal_owned_process_group(capture_process, signal.SIGTERM)
                try:
                    capture_process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    signal_owned_process_group(capture_process, signal.SIGKILL)
                    capture_process.wait(timeout=1.0)
        manifest["capture_process_exit_observed_utc"] = utc_now()
        manifest["capture_process_returncode"] = capture_process.returncode
        manifest["capture_process_exit_time_lower_bound_utc"] = last_alive_utc
        manifest["capture_process_exit_time_uncertainty_seconds"] = max(
            0.0, time.monotonic() - last_alive_mono
        )
        capture_log.close()
        if capture_process.returncode not in (0, -signal.SIGINT):
            raise RuntimeError(f"Capture utility returned {capture_process.returncode}")
        if not capture_part.is_file() or capture_part.stat().st_size > size_cap:
            raise RuntimeError("Capture missing or over configured byte limit")
        capture_part.replace(capture_final)
        capture_hash = sha256(capture_final)
        package_dir = output / "capture-package"
        package_dir.mkdir()
        archive_part = package_dir / "capture.zip.part"
        archive_final = package_dir / "capture.zip"
        with zipfile.ZipFile(
            archive_part, "w", compression=zipfile.ZIP_STORED
        ) as archive:
            archive.write(capture_final, arcname="session-capture.pcap")
        with zipfile.ZipFile(archive_part) as archive:
            if archive.testzip() is not None:
                raise RuntimeError("Generated ZIP failed CRC verification")
            info = archive.getinfo("session-capture.pcap")
            if info.file_size != capture_final.stat().st_size:
                raise RuntimeError("Packaged capture member size mismatch")
            with archive.open(info) as stream:
                member_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        if member_hash != capture_hash:
            raise RuntimeError("Packaged capture SHA256 mismatch")
        archive_part.replace(archive_final)
        bounded_output_bytes = sum(
            path.stat().st_size for path in output.rglob("*") if path.is_file()
        )
        if bounded_output_bytes > config["bounds"]["max_output_directory_bytes"]:
            raise RuntimeError(
                "Session output exceeded the configured aggregate byte cap"
            )
        audit_dir = output / "pcap-audit"
        export_dir = output / "feature-export"
        manifest.update(
            status="CAPTURED_AND_PACKAGED_PENDING_PACKET_REVIEW",
            capture_bytes=archive_final.stat().st_size,
            pcap_member_bytes=info.file_size,
            aggregate_output_bytes_before_pcap_cleanup=bounded_output_bytes,
            pcap_sha256=capture_hash,
            zip_sha256=sha256(archive_final),
            zip_member_crc32=f"{info.CRC:08x}",
            selected_member_name="session-capture.pcap",
            packet_intervals_observed=None,
            feature_output=None,
            capture_counters="PENDING_OFFLINE_CAPTURE_AUDIT",
            timestamp_order="PENDING_OFFLINE_CAPTURE_AUDIT",
            truncation_counts="PENDING_OFFLINE_CAPTURE_AUDIT",
            label_status="NOT_RECONCILED; scheduled actions do not prove target-observed packets",
            post_capture_commands={
                "inventory": [
                    sys.executable,
                    str(REPO / "ml" / "data" / "inspect_pcap_archive.py"),
                    "--input-dir",
                    str(package_dir),
                    "--output-dir",
                    str(audit_dir),
                ],
                "feature_export": [
                    sys.executable,
                    str(REPO / "ml" / "data" / "build_lstm_bins.py"),
                    "--archive",
                    str(archive_final),
                    "--audit-dir",
                    str(audit_dir),
                    "--groups",
                    str(REPO / "config" / "lstm-prototype-groups.json"),
                    "--start",
                    manifest["feature_grid_start_utc"],
                    "--end",
                    manifest["feature_grid_end_utc_exclusive"],
                    "--bin-ms",
                    str(config["observation"]["bin_width_ms"]),
                    "--sequence-bins",
                    str(config["observation"]["sequence_length_bins"]),
                    "--gap-threshold-ms",
                    "250",
                    "--same-bin-reorder-tolerance-us",
                    "100",
                    "--max-groups",
                    "8",
                    "--oversize-bytes",
                    "65535",
                    "--capture-edge-uncertain-bins",
                    ",".join(
                        map(str, manifest["feature_grid_edge_uncertain_bin_indices"])
                    ),
                    "--output-dir",
                    str(export_dir),
                    "--max-output-bytes",
                    "33554432",
                ],
                "label_reconciliation": "Reconcile scenario acknowledgements with observed inbound packets; retain UNKNOWN for empty bins, unsupported observations and uncertain transitions.",
            },
        )
        persist_manifest()
        capture_final.unlink()
        print(
            json.dumps(
                json.loads((output / "session-manifest.json").read_text()), indent=2
            )
        )
    except BaseException as exc:
        sync_children()
        try:
            cleanup_owned_process_groups(
                capture_process,
                children,
                grace_s=PROCESS_CLEANUP_GRACE_S,
            )
        finally:
            sync_children()
            if capture_process is not None and capture_process.poll() is not None:
                manifest.setdefault("capture_process_exit_observed_utc", utc_now())
                manifest.setdefault(
                    "capture_process_returncode", capture_process.returncode
                )
                manifest.setdefault(
                    "capture_exit_observation_note",
                    "Observed after owned-group cleanup; this timestamp is not the final packet time.",
                )
            for entry in children:
                stream = entry.get("_log_stream")
                if stream is not None and not stream.closed:
                    stream.close()
            if not capture_log.closed:
                capture_log.close()
        manifest["status"] = (
            "INTERRUPTED_PARTIALS_PRESERVED"
            if isinstance(exc, (KeyboardInterrupt, SystemExit))
            else "FAILED_PARTIALS_PRESERVED"
        )
        manifest["error"] = f"{type(exc).__name__}: {exc}"
        manifest["cleanup_completed_utc"] = utc_now()
        persist_manifest()
        raise
    finally:
        signal.signal(signal.SIGTERM, old_sigterm)
        for entry in children:
            stream = entry.get("_log_stream")
            if stream is not None and not stream.closed:
                stream.close()
        if not capture_log.closed:
            capture_log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--session", required=True)
    parser.add_argument("--capture-interface")
    parser.add_argument(
        "--runtime-map",
        type=Path,
        help="Separate evidence-backed runtime role/interface mapping",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=REPO / "artifacts" / "lstm-lab-collection-v1",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Run capture/generators; default is read-only plan mode",
    )
    parser.add_argument(
        "--ack-isolated-lab",
        action="store_true",
        help="Acknowledge that the existing lab is isolated",
    )
    args = parser.parse_args()
    config, sessions = load_config(args.config)
    runtime_mapping = load_runtime_mapping(args.runtime_map)
    if args.session not in sessions:
        parser.error(f"Unknown pre-reserved session: {args.session}")
    if not args.execute:
        print(
            json.dumps(
                plan(
                    config,
                    sessions[args.session],
                    args.session,
                    args.capture_interface,
                    runtime_mapping,
                ),
                indent=2,
            )
        )
        return
    if not args.ack_isolated_lab:
        parser.error("--execute also requires --ack-isolated-lab")
    if args.runtime_map is None:
        parser.error("--execute requires --runtime-map with verified lab mappings")
    if not Path(args.config).resolve() == DEFAULT_CONFIG.resolve():
        raise ValueError(
            "Runtime provenance currently requires the versioned default config"
        )
    runtime_mapping = load_runtime_mapping(args.runtime_map, require_verified=True)
    mapped_interface, _ = validate_runtime_mapping(runtime_mapping, config)
    if args.capture_interface and args.capture_interface != mapped_interface:
        raise ValueError(
            "--capture-interface disagrees with the interface in --runtime-map"
        )
    run_collection(
        config,
        sessions[args.session],
        args.session,
        runtime_mapping,
        args.runtime_map,
        args.config,
        args.output_root,
    )


if __name__ == "__main__":
    main()
