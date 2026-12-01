# LSTM benign smoke commissioning v1

Date: 2026-10-28. Status: collector safeguards implemented; smoke capture
blocked because the accessible Linux environment is not the existing lab.
No traffic, capture, route change, namespace creation, service startup, attack
load, training, or modelling-partition assignment occurred.

## Collector timing and safety changes

The collector now requires a separate `--runtime-map` for execution. It loads
the exact runtime role names, protected address, observation interface and
evidence from that file, and hashes the file and the session configuration it
actually uses. Runtime names no longer come from the unverified endpoint
placeholders in the preserved session plan. The optional
`--capture-interface` must agree with the mapped interface.

Capture readiness anchors the action schedule. The manifest keeps capture
launch request and process-launch acknowledgement, capture-ready
acknowledgement with its poll-bounded readiness interval, scheduled action start/end, generator process-launch
acknowledgement, process-exit observation bounds, exit-time uncertainty and
generator-reported timing as separate fields. Iperf3 uses JSON output; the
bounded NTP sender already reports its send-call times and count. Process
launch or generator-reported timing never establishes packet reception or a
label. A successful early exit is recorded as early and collection continues;
a nonzero exit, per-action deadline, overall deadline, capture failure or
interruption fails the run.

The collector polls active generators while waiting for later schedule
offsets and through the session end. Deadline and failure cleanup signals only
the process groups created by this run, then escalates after the cleanup grace
period. SIGTERM is converted into the same cleanup path as interruption.
Capture-edge uncertainty is recorded in the manifest and passed to
`build_lstm_bins.py`; affected bins receive `capture_edge_uncertain=true` and
sequences crossing those bins are omitted. The process exit observation is
not represented as the final packet time.

The preflight checks only tools used by the selected profile. For the benign
smoke, it requires `ip`, `dumpcap`, `iperf3`, `ss`, a running Python
interpreter, the mapped namespaces, a protected server owning the mapped
address, TCP and UDP iperf3 listeners on 5201, and an NTP listener on UDP/123.
It also requires evidence that the mapped Ethernet interface sees both
directions and evidence that the lab is isolated. Route lookup is checked for
each client role used by the schedule, but route success alone does not
certify capture visibility.

## Runtime topology discovery

The Windows workspace can reach an Ubuntu WSL2 distribution. Read-only
inspection of that Linux environment found:

| Item | Observation |
| --- | --- |
| Network namespaces | None |
| Links | `lo`, WSL `eth0`, and a link-down `docker0`; no veths or lab bridge ports |
| Addresses | `eth0` `172.22.88.31/20`; `docker0` `172.17.0.1/16`; loopback addresses only otherwise |
| Routes | Default via `172.22.80.1` on WSL `eth0`; connected WSL and link-down Docker bridge routes |
| Forwarding | `net.ipv4.ip_forward=1` in this generic WSL distro; this does not establish a lab role or path |
| Listeners | WSL DNS and localhost helper listeners; no iperf3 TCP/UDP 5201 or NTP UDP/123 |
| Available commands | `/usr/sbin/ip`, `/usr/bin/ss`, `/usr/bin/python3`, `/usr/bin/docker` |
| Missing commands | `dumpcap`, `tcpdump`, `iperf3`, `nping` |
| Docker/Minikube | No containers; only standard `bridge`, `host`, `none` networks; no Minikube profile |

The accessible distribution is not the nine-namespace lab. Hyper-V VM
inventory returned `E_ACCESSDENIED`, so this finding does not establish that
no separate lab exists. In the checkout, `network/mininet/topology.py` is a
scaffold, `network/mininet/links.yaml` lists six router names, and the
versioned session plan still records endpoint names as unverified
placeholders. No runnable nine-namespace session script or endpoint/interface
mapping was found in the accessible project directories. The Linux inventory
used `ip netns list`, `ip -d -o link show`, `ip -o -4 addr show`, `ip -4 route
show`, `sysctl net.ipv4.ip_forward`, `ss -lntup`, tool lookups, `docker ps -a`,
`docker network ls` and `minikube status`; setup-file search covered
`/home`, `/opt` and `/srv` in the accessible WSL distro and the repository's
existing Mininet files.

No actual namespace role, protected address, observation interface, Ethernet
link type, two-direction capture path, or isolation property could be
verified. The separate discovery record is
[`runtime-mapping.json`](../artifacts/metrics/lstm-lab-discovery-2026-10-28/runtime-mapping.json).
Its `BLOCKED_UNVERIFIED` status and null role/interface values intentionally
make it unusable for collection. The reserved plan address `192.168.50.1`
remains a plan value, not a discovered server address. Its SHA256 is
`7572091F67F09E2176BD9F4E04C2657F05C80CC7D4089D36DE1EB96F622B4535`.

C: had 80,153,083,904 bytes free (74.65 GiB) during this inspection. The
bounded smoke remains within the existing 512 MiB capture and 1.25 GiB output
limits; collection was not attempted here.

## Smoke result and label status

There is no smoke capture, packet count, capture-counter report, timestamp
order review, truncation count, or observed endpoint/port evidence. Benign
TCP and UDP/NTP ingress and corresponding returns are therefore unverified.
No benign UDP window was labelled. The feature exporter emits UNKNOWN labels;
after a capture is available, an offline reconciliation can assign
scenario-reference BENIGN to supported nonempty current bins only when the
scheduled benign action agrees with observed inbound packets at the verified
capture point and no material ambiguity remains. Empty bins and ambiguous
transitions remain UNKNOWN. These scenario references are not independent
ground truth.

The one-minute CIC and v3.5 reference outputs, frozen Random Forest and
XGBoost artifacts, session reservations, raw data and earlier reports were
preserved. `lab-smoke-benign-01` remains reserved as `smoke_only` and excluded
from all modelling partitions. No paired session was started.

## Required next step and commands

The existing lab owner must expose the existing Linux host/VM and provide an
evidence-backed runtime map for the actual observation router, legitimate
client, traffic-testing client, protected server, protected address and
protected-side Ethernet interface. The map must include link/path evidence
for both directions and isolation evidence. On that existing host, inventory
without changing it:

```bash
sudo ip netns list
sudo ip -d -o link show
sudo ip -4 route show
sudo sysctl net.ipv4.ip_forward
sudo ss -H -lntup
for ns in $(sudo ip netns list | awk '{print $1}'); do
  echo "=== $ns ==="
  sudo ip -n "$ns" -d -o link show
  sudo ip -n "$ns" -o -4 addr show
  sudo ip -n "$ns" -4 route show
done
```

The operator must also verify the interface's location on the protected-side
path from the actual links and forwarding topology; a client route result by
itself is insufficient. The collection command, after that verified mapping
is saved as `artifacts/lstm-lab-runtime-map-verified.json`, is:

```bash
sudo python3 ml/data/collect_lstm_namespace_session.py \
  --config config/lstm-controlled-sessions-v1.json \
  --runtime-map artifacts/lstm-lab-runtime-map-verified.json \
  --session lab-smoke-benign-01 \
  --output-root artifacts/lstm-lab-collection-v1 \
  --execute --ack-isolated-lab
```

The collector will stop with a precise preflight error if namespaces, tools,
listeners, routes, storage, mapping evidence or capture-path/isolation
evidence are still missing. Do not install or start those services as part of
this blocked commissioning result; the lab owner must supply the existing
setup and its role mapping.

The verified map must use schema `lstm-lab-runtime-map-v1`, status `VERIFIED`,
and populate all four `namespace_roles` (`observation_router`,
`legitimate_client`, `traffic_testing_client`, `protected_server`),
`observation_interface`, `protected_address`, `capture_link_type: "ethernet"`,
`bidirectional_capture_verified: true`, nonempty `capture_path_evidence`,
`isolated_lab_verified: true`, nonempty `isolation_evidence`, and nonempty
`mapping_evidence`. Include `capture_path_evidence` entries with `direction`
`inbound` and `outbound`, each with a nonempty `evidence` value. `mapping_evidence`
must identify every role plus the observation interface, protected address and
Ethernet link type with a nonempty `evidence` value. `isolation_evidence`
entries also need a nonempty `evidence` value. The protected address must
equal the reserved plan address. Save the new evidence-backed map at the
command's specified path; keep the blocked discovery record intact.

After capture, run the manifest's inventory command and feature-export
command. Review packet counts, both directions, endpoints, ports, capture
counters, ordering, truncation and the edge mask before offline
scenario-reference reconciliation. Training remains gated on the v3.5
session-level class-coverage criteria and packet-reconciled targets in both
TCP and UDP groups for every reserved partition.

## Tier terminology discrepancy

The collection contract was updated to use the requested terminology:
Tier 3 performs detection and Tier 2 subscribes/enforces. `AGENTS.md` and
`docs/architecture.md` still specify Tier 2 detection and Tier 3
subscription/enforcement. Neither the architecture file nor the session plan
was changed in this task. Resolve this conflict before assigning a live tier
role; no runtime mapping was inferred from it.

## Checks

`python -m pytest tests/ml tests/contract -q -p no:cacheprovider
--basetemp artifacts/metrics/lstm-smoke-commission-tests-final-2026-10-28-r3`
passed: 90 tests. Ruff check passed on the six changed Python/test files;
Ruff format check passed on the same files; `py_compile` passed for the three
changed Python modules.

The execute command was also invoked with the blocked discovery record. It
stopped before preflight with `Runtime mapping is BLOCKED_UNVERIFIED; no
traffic may start`; no capture output directory or traffic process was
created.
