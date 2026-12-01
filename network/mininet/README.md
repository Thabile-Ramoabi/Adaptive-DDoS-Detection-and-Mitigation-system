# Isolated Mininet collection lab

This topology creates six router nodes and three endpoints using Mininet-owned
network namespaces. It has no host-interface, NAT, or external-bridge link.
The ISP upstream node is an isolated in-lab boundary endpoint; there is no
external BGP session or blackhole action.

## Topology and addressing

| Node | Role | Address/interface |
|---|---|---|
| `border-a` | Tier 2 | `10.10.1.1/24`, `10.0.1.1/30`, `10.0.10.1/30` |
| `border-b` | Tier 2 | `10.10.2.1/24`, `10.0.2.1/30`, `10.0.20.1/30` |
| `internal-c` | Tier 3 | `10.0.1.2/30`, `10.0.3.1/30` |
| `internal-d` | Tier 3 | `10.0.2.2/30`, `10.0.4.1/30` |
| `internal-e` | Tier 3 | `10.0.3.2/30`, `10.0.4.2/30`, `192.168.50.254/24` |
| `isp-upstream` | Tier 1 boundary | `10.0.10.2/30`, `10.0.20.2/30`; no external route |
| `legitimate-client` | Benign source | `10.10.1.2/24`, default via `10.10.1.1` |
| `traffic-testing-client` | Test source | `10.10.2.2/24`, default via `10.10.2.1` |
| `protected-server` | Protected service | `192.168.50.1/24` |

Both client paths converge on `internal-e` and then cross its
`internal-e-eth2` Ethernet link to the protected server. That interface is the
protected-side observation point and sees request and response packets.
Router forwarding and return routes are configured by `controlled_lab.py`.
No model inference, mitigation or router policy changes are enabled.

## Commissioning on Ubuntu/WSL2

Run from the repository root in an Ubuntu WSL2 terminal. The first command is
for an Ubuntu environment where Mininet and the capture/generator programs are
already installed:

```bash
sudo python3 network/mininet/controlled_lab.py
```

Keep that process in the foreground. It starts only the in-lab Mininet nodes
and protected-side iperf3 server (TCP control port 5201, which negotiates both TCP
and UDP tests) and NTP responder. It writes the actual
node process IDs, routes, interface identity and isolation evidence to
`artifacts/lstm-mininet-runtime-map.json`. Press Ctrl-C to stop the services
and links created by that process. Do not use `mn -c` or globally clear
Mininet state; cleanup is intentionally limited to this run.

In a second Ubuntu terminal, execute the benign smoke first:

```bash
sudo python3 ml/data/collect_lstm_namespace_session.py \
  --config config/lstm-controlled-sessions-v2.json \
  --runtime-map artifacts/lstm-mininet-runtime-map.json \
  --session lab-smoke-benign-01 \
  --output-root artifacts/lstm-lab-collection-v1 \
  --execute --ack-isolated-lab
```

Keep Windows and WSL time synchronization healthy during collection. The
collector checks UTC against its monotonic schedule throughout each run and
fails closed if the difference exceeds one second; do not accept a session
that aborts on clock drift.

Retain the complete PCAP, capture and generator logs, manifest and hashes.
Inspect packet endpoints, TCP/UDP/123 and TCP/UDP/5201 traffic, both directions,
capture counters and timestamp integrity before any paired collection. The
smoke session is excluded from all modelling partitions.

After packet evidence supports commissioning and the label/coverage review
prerequisites are approved, the six reserved sessions may be run one at a
time with their existing IDs. Each session remains bounded by the versioned
240-second schedule, traffic caps, output limits, and process cleanup logic.
Do not train models or tune thresholds from this lab runner.

Mininet nodes are process-owned namespaces and need not appear in
`ip netns list`; the collector uses the verified Mininet node PIDs with
`mnexec -a`. The mapping is valid only while this exact lab process remains
running. Restarting it replaces the mapping and invalidates stale process IDs.
