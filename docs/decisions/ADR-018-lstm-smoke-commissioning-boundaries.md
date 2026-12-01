# ADR-018: Bound LSTM smoke execution to verified runtime mappings

Date: 2026-10-28. Status: accepted for collector safeguards; smoke execution
blocked pending access to the existing Linux lab.

## Context

The v3.5 plan reserves `lab-smoke-benign-01` outside every modelling
partition, but the versioned config contains unverified endpoint placeholders
and the repository has no runnable nine-namespace session script. The
accessible Ubuntu WSL2 environment has no lab namespaces, no veth topology,
no capture/generation tools and no protected services. Hyper-V VM inventory
is inaccessible from the current environment. See the
[commissioning report](../lstm-smoke-commissioning-report-v1.md) and its
separate [runtime discovery record](../../artifacts/metrics/lstm-lab-discovery-2026-10-28/runtime-mapping.json).

The collector previously began its schedule before capture readiness, failed
to monitor child generators while waiting for later actions, represented poll
time as an exact stop acknowledgement, lacked an overall cleanup path for
interruptions, and used the plan's placeholder namespace names at runtime.

## Decision

Keep the v1 session plan, session reservations, datasets, CIC reference
outputs and existing model artifacts unchanged. Execution now requires a
separate schema-versioned runtime map with verified role names, protected
address, Ethernet interface, bidirectional capture-path evidence and lab
isolation evidence. The collector hashes the runtime map and the exact
session config it consumes. Plan mode remains read-only and reports missing
runtime names as null.

Anchor scheduling to capture readiness. Preserve requested and acknowledged
process launch times, schedule times, generator-reported timing and
exit-observation uncertainty separately. Poll every active generator during
all waits, enforce action and session deadlines, and clean up only this run's
owned process groups, including on interruption. Mark uncertain capture-edge
bins in the exported feature grid and exclude sequences crossing those bins.
Process launch is never packet evidence or a label.

Run only the benign smoke profile after mapping and preflight prerequisites
are verified. Do not create namespaces, alter routes, install tools, start
services, launch attack traffic or start paired sessions from the current
environment. Keep smoke data excluded from all model partitions.

For the collection contract, this task requested Tier 3 detection and Tier 2
subscription/enforcement terminology. The existing `AGENTS.md` and
`docs/architecture.md` state the reverse. Record that inconsistency; do not
infer the live router role from tier naming or silently change the
architecture or session plan.

## Consequences

The collector is safer to commission and exposes the runtime map as an
explicit artifact. The current discovered WSL environment cannot satisfy
preflight, so no smoke capture or scenario label exists. The existing lab
owner must provide access and a verified role/interface/path/isolation map.
Once the smoke capture is reviewed for both-direction packet visibility,
endpoint/port correctness, counters, timestamp order and truncation, the
benign UDP/NTP bins can be reconciled as scenario-reference BENIGN only where
observed packet evidence supports those current bins. Empty and ambiguous
bins remain UNKNOWN.
