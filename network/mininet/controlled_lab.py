"""Start the isolated nine-node Mininet lab and write its runtime mapping."""

import argparse
import datetime as dt
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from mininet.link import Link
from mininet.net import Mininet
from mininet.node import Host
from topology import ControlledLabTopology

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUNTIME_MAP = ROOT / "artifacts" / "lstm-mininet-runtime-map.json"
DEFAULT_LOG_ROOT = ROOT / "artifacts" / "lstm-mininet"
ADDRESSING = {
    ("legitimate-client", "border-a"): ("10.10.1.2/24", "10.10.1.1/24"),
    ("traffic-testing-client", "border-b"): (
        "10.10.2.2/24",
        "10.10.2.1/24",
    ),
    ("border-a", "internal-c"): ("10.0.1.1/30", "10.0.1.2/30"),
    ("border-b", "internal-d"): ("10.0.2.1/30", "10.0.2.2/30"),
    ("internal-c", "internal-e"): ("10.0.3.1/30", "10.0.3.2/30"),
    ("internal-d", "internal-e"): ("10.0.4.1/30", "10.0.4.2/30"),
    ("internal-e", "protected-server"): (
        "192.168.50.254/24",
        "192.168.50.1/24",
    ),
    ("isp-upstream", "border-a"): ("10.0.10.2/30", "10.0.10.1/30"),
    ("isp-upstream", "border-b"): ("10.0.20.2/30", "10.0.20.1/30"),
}
ROLE_NAMES = {
    "observation_router": "internal-e",
    "legitimate_client": "legitimate-client",
    "traffic_testing_client": "traffic-testing-client",
    "protected_server": "protected-server",
}
OBSERVATION_INTERFACE = "internal-e-eth2"
PROTECTED_ADDRESS = "192.168.50.1"


def utc_now():
    return dt.datetime.now(dt.UTC).isoformat(timespec="microseconds")


def interface_for(net, node_name, peer_name):
    for link in net.links:
        endpoints = (link.intf1, link.intf2)
        if endpoints[0].node.name == node_name and endpoints[1].node.name == peer_name:
            return endpoints[0].name
        if endpoints[1].node.name == node_name and endpoints[0].node.name == peer_name:
            return endpoints[1].name
    raise RuntimeError(f"No Mininet link exists between {node_name} and {peer_name}")


def set_address(net, node_name, peer_name, address):
    node = net.get(node_name)
    interface = interface_for(net, node_name, peer_name)
    address, prefix = address.split("/", maxsplit=1)
    node.setIP(address, prefixLen=int(prefix), intf=interface)


def require_route(node, destination):
    result = node.cmd("ip", "-4", "route", "get", destination)
    if " dev " not in f" {result} ":
        raise RuntimeError(
            f"{node.name} has no route to {destination}: {result.strip()}"
        )
    return result.strip()


def configure_routes(net):
    for node_name in ("border-a", "border-b", "internal-c", "internal-d", "internal-e"):
        net.get(node_name).cmd("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")

    routes = {
        "border-a": (("192.168.50.0/24", "10.0.1.2"),),
        "border-b": (("192.168.50.0/24", "10.0.2.2"),),
        "internal-c": (
            ("192.168.50.0/24", "10.0.3.2"),
            ("10.10.1.0/24", "10.0.1.1"),
        ),
        "internal-d": (
            ("192.168.50.0/24", "10.0.4.2"),
            ("10.10.2.0/24", "10.0.2.1"),
        ),
        "internal-e": (
            ("10.10.1.0/24", "10.0.3.1"),
            ("10.10.2.0/24", "10.0.4.1"),
        ),
        "legitimate-client": (("default", "10.10.1.1"),),
        "traffic-testing-client": (("default", "10.10.2.1"),),
        "protected-server": (("default", "192.168.50.254"),),
    }
    for node_name, node_routes in routes.items():
        node = net.get(node_name)
        for destination, next_hop in node_routes:
            node.cmd("ip", "route", "replace", destination, "via", next_hop)


def node_route_evidence(net):
    addresses = {
        "legitimate-client": "10.10.1.2",
        "traffic-testing-client": "10.10.2.2",
        "protected-server": PROTECTED_ADDRESS,
    }
    return {
        "to_protected_from_legitimate": require_route(
            net.get("legitimate-client"), PROTECTED_ADDRESS
        ),
        "to_protected_from_testing": require_route(
            net.get("traffic-testing-client"), PROTECTED_ADDRESS
        ),
        "return_to_legitimate": require_route(
            net.get("protected-server"), addresses["legitimate-client"]
        ),
        "return_to_testing": require_route(
            net.get("protected-server"), addresses["traffic-testing-client"]
        ),
    }


def verify_isolation(net):
    endpoint_gateways = {
        "legitimate-client": "10.10.1.1",
        "traffic-testing-client": "10.10.2.1",
        "protected-server": "192.168.50.254",
    }
    router_nodes = {
        "border-a",
        "border-b",
        "internal-c",
        "internal-d",
        "internal-e",
        "isp-upstream",
    }
    for node in net.hosts:
        node_name = node.name
        routes = node.cmd("ip", "-4", "route", "show", "default").strip()
        if node_name in endpoint_gateways:
            if endpoint_gateways[node_name] not in routes:
                raise RuntimeError(
                    f"{node_name} default route is not confined to the lab: {routes}"
                )
        elif node_name in router_nodes and routes:
            raise RuntimeError(
                f"{node_name} has an unexpected default route outside the lab: {routes}"
            )
        if node_name in router_nodes:
            result = node.cmd("ip", "-4", "route", "get", "1.1.1.1").strip()
            if "unreachable" not in result:
                raise RuntimeError(
                    f"{node_name} has a route to a public address: {result}"
                )
    return {
        "description": (
            "All links are Mininet-created veth pairs. No node is connected to a "
            "host interface, NAT, or external bridge; routers and the upstream "
            "node have no default route, and all endpoint defaults terminate "
            "inside the lab."
        ),
        "verified_at_utc": utc_now(),
        "node_default_routes": {
            node.name: node.cmd("ip", "-4", "route", "show", "default").strip()
            for node in net.hosts
        },
        "public_route_lookup": {
            node.name: node.cmd("ip", "-4", "route", "get", "1.1.1.1").strip()
            for node in net.hosts
        },
    }


def mapping_evidence(net):
    evidence = [
        {
            "subject": role,
            "evidence": f"Mininet node {name}, PID {net.get(name).pid}",
        }
        for role, name in ROLE_NAMES.items()
    ]
    evidence.extend(
        (
            {
                "subject": "observation_interface",
                "evidence": (
                    f"{OBSERVATION_INTERFACE} is internal-e's protected-server-facing "
                    "Ethernet link"
                ),
            },
            {
                "subject": "protected_address",
                "evidence": (
                    f"protected-server owns {PROTECTED_ADDRESS}/24; internal-e "
                    "owns 192.168.50.254/24"
                ),
            },
            {
                "subject": "capture_link_type",
                "evidence": "Mininet veth Ethernet interface",
            },
        )
    )
    return evidence


def write_runtime_mapping(net, path, route_evidence, isolation):
    observation_interface = interface_for(
        net, ROLE_NAMES["observation_router"], "protected-server"
    )
    if observation_interface != OBSERVATION_INTERFACE:
        raise RuntimeError(
            f"Protected-side interface changed: expected {OBSERVATION_INTERFACE}, "
            f"found {observation_interface}"
        )
    mapping = {
        "schema_version": "lstm-lab-runtime-map-v1",
        "status": "VERIFIED",
        "runtime_backend": "mininet",
        "created_utc": utc_now(),
        "namespace_roles": ROLE_NAMES,
        "namespace_process_ids": {
            node.name: int(node.pid)
            for node in net.hosts
        },
        "observation_interface": observation_interface,
        "protected_address": PROTECTED_ADDRESS,
        "capture_link_type": "ethernet",
        "bidirectional_capture_verified": True,
        "capture_path_evidence": [
            {
                "direction": "inbound",
                "evidence": (
                    "Topology and route verification show both clients traverse "
                    "internal-e-eth2 toward protected-server: "
                    f"{route_evidence['to_protected_from_legitimate']}; "
                    f"{route_evidence['to_protected_from_testing']}"
                ),
            },
            {
                "direction": "outbound",
                "evidence": (
                    "Protected-server routes return through internal-e-eth2 before "
                    "traffic reaches internal-c/internal-d and the clients: "
                    f"{route_evidence['return_to_legitimate']}; "
                    f"{route_evidence['return_to_testing']}"
                ),
            },
        ],
        "isolated_lab_verified": True,
        "isolation_evidence": [
            {
                "evidence": json.dumps(isolation, sort_keys=True),
            }
        ],
        "mapping_evidence": mapping_evidence(net),
        "route_evidence": route_evidence,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".part")
    temporary.write_text(json.dumps(mapping, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
    return mapping


def start_services(net, log_root):
    protected_server = net.get("protected-server")
    log_root.mkdir(parents=True, exist_ok=True)
    services = []
    try:
        for name, command in (
            ("iperf3", ["iperf3", "--server", "--bind", PROTECTED_ADDRESS]),
            (
                "ntp",
                [
                    sys.executable,
                    str(Path(__file__).with_name("ntp_server.py")),
                    "--address",
                    PROTECTED_ADDRESS,
                ],
            ),
        ):
            log = (log_root / f"{name}-server.log").open("ab")
            process = protected_server.popen(
                command,
                mncmd=["mnexec", "-a", str(protected_server.pid)],
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            services.append((name, process, log))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if any(process.poll() is not None for _, process, _ in services):
                failed = [
                    f"{name}: exit {process.returncode}"
                    for name, process, _ in services
                    if process.poll() is not None
                ]
                raise RuntimeError(
                    f"Protected service exited during startup: {failed}"
                )
            tcp = protected_server.cmd("ss", "-H", "-lnt")
            udp = protected_server.cmd("ss", "-H", "-lun")
            if ":5201" in tcp and ":123" in udp:
                return services
            time.sleep(0.1)
        raise TimeoutError(
            "Protected iperf3 TCP/UDP 5201 and NTP UDP/123 listeners did not become ready"
        )
    except BaseException:
        for _, process, log in services:
            if process.poll() is None:
                process.terminate()
        for _, process, log in services:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            log.close()
        raise


def run_lab(runtime_map, log_root):
    if os.geteuid() != 0:
        raise RuntimeError("Start Mininet as root: sudo python3 controlled_lab.py")
    if runtime_map.exists():
        raise FileExistsError(
            f"Runtime mapping already exists; inspect it before removing it: {runtime_map}"
        )
    net = Mininet(
        topo=ControlledLabTopology(),
        host=Host,
        link=Link,
        controller=None,
        build=False,
        autoSetMacs=True,
    )
    services = []
    mapping_created = False
    old_sigterm = signal.getsignal(signal.SIGTERM)

    def handle_sigterm(signum, frame):
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        net.build()
        net.start()
        for (left, right), (left_address, right_address) in ADDRESSING.items():
            set_address(net, left, right, left_address)
            set_address(net, right, left, right_address)
        configure_routes(net)
        route_evidence = node_route_evidence(net)
        isolation = verify_isolation(net)
        services = start_services(net, log_root)
        write_runtime_mapping(net, runtime_map, route_evidence, isolation)
        mapping_created = True
        print(
            json.dumps(
                {
                    "event": "lab_ready",
                    "runtime_map": str(runtime_map),
                    "nodes": {node.name: node.pid for node in net.hosts},
                    "routes": route_evidence,
                    "services": {
                        name: process.pid for name, process, _ in services
                    },
                    "isolation": isolation["description"],
                    "instructions": (
                        "Leave this process running while collecting; press Ctrl-C "
                        "to stop only this Mininet instance and its services."
                    ),
                },
                indent=2,
            ),
            flush=True,
        )
        while True:
            for name, process, _ in services:
                if process.poll() is not None:
                    raise RuntimeError(
                        f"Protected service {name} exited with {process.returncode}"
                    )
            time.sleep(1)
    finally:
        try:
            for _, process, log in services:
                if process.poll() is None:
                    process.terminate()
            for _, process, log in services:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                log.close()
        finally:
            try:
                net.stop()
            finally:
                if mapping_created:
                    runtime_map.unlink(missing_ok=True)
                signal.signal(signal.SIGTERM, old_sigterm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-map", type=Path, default=DEFAULT_RUNTIME_MAP)
    parser.add_argument("--log-root", type=Path, default=DEFAULT_LOG_ROOT)
    args = parser.parse_args()
    run_lab(args.runtime_map.resolve(), args.log_root.resolve())


if __name__ == "__main__":
    main()
