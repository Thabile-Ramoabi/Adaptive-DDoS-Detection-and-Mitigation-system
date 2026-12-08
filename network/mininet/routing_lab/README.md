# DDoS Routing and Mitigation Lab

## Purpose

This isolated Mininet environment implements the
three-tier routing architecture for the adaptive
DDoS detection and mitigation system.

## Architecture

- Tier 1: ISP upstream router, BGP AS 65000.
- Tier 2: Border routers A and B, BGP AS 65001
  and OSPF area 0.
- Tier 3: Internal routers C, D and E, OSPF area 0.
- Legitimate client and traffic-testing client.
- Multi-homed protected server.

## Requirements

- Native Linux
- Python 3
- Mininet
- FRRouting (tested with version 10.7.1)
- iproute2
- Root privileges

## Running the lab

From this directory, on Linux:

    sudo bash setup-corrected-frr.sh
    sudo python3 mininet-topology-corrected.py

The setup script backs up existing lab FRR
configurations before generating new ones.

## Previously validated functionality

- OSPF neighbor establishment
- BGP peering
- Dynamic server-prefix advertisement
- Equal-cost multipath routing
- ISP-A and ISP-B link failover
- Automatic upstream default route restoration
- End-to-end client-server connectivity

## Implementation status

The routing and failover baseline was tested on
Kali Linux.

RTBH was tested interactively, but its persistent
configuration is not included in this baseline.

XDP telemetry, automated enforcement, authenticated
gossip and ML integration remain separate work items.

## Relationship to the collection lab

This routing lab is separate from the existing
controlled ML data collection environment.
The collection topology is retained to preserve
experiment reproducibility.
