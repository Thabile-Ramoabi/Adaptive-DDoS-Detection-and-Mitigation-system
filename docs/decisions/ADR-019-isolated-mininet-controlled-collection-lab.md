# ADR-019: Use an isolated Mininet topology for controlled LSTM collection

Date: 2026-11-09. Status: accepted for lab implementation; collection requires
commissioning evidence.

## Context

The partner repository available during integration contains only the project
scaffold archive. The local project also had a comment-only Mininet topology.
The controlled-session collector was written for named Linux namespaces, but
Mininet owns host network namespaces through node processes. The previous WSL
inventory had no Mininet or capture tools, although the WSL2 kernel permits
veth creation and the environment can be provisioned as root.

## Decision

Implement a nine-node isolated Mininet topology matching the approved router
roles: Tier 2 border A/B, Tier 3 internal C/D/E, Tier 1 upstream boundary,
two clients and one protected server. No lab node is linked to a host network
interface, NAT, or external bridge. The Tier 1 node has no external route or
BGP peer. Both clients reach the same protected server through the Tier 2 and
Tier 3 routers; the capture point is `internal-e`'s server-facing Ethernet
interface.

Extend the collector with a `mininet` runtime backend that invokes commands
through `mnexec -a` and validates mapped node processes. Preserve the existing
session configuration, address, schedules, rate and packet bounds, exporter,
feature order, and partition reservations. Add an in-lab iperf3 listener and
small NTPv4 responder for the documented service ports. The collector remains
the only traffic generator; the lab runner does not launch a session.

## Consequences

The topology can be executed in Mininet/WSL2 without named namespaces and
without changing the Windows host network. The runtime map is generated from
the active Mininet process, routes, interface and in-lab isolation checks; it
must not be reused after the lab stops. A successful smoke capture and
packet-level review are still required before paired sessions or label
coverage claims. No model training, threshold change, or held-out evaluation
is part of this decision.

The installed iperf3 3.16 server exposes its TCP/5201 control listener before
a test and opens the UDP data socket only after client negotiation. Startup
and collector preflight therefore verify TCP/5201 for both TCP and UDP
iperf3 actions; they do not require a nonexistent idle UDP/5201 listener.
NTP/123 remains independently checked as a UDP listener.
