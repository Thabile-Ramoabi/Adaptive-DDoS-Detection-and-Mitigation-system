# Recorded-trace development view v2

Status: feature/label preparation only. This is a separate revision of the
one-minute prototype, not an overwrite of contract 0.1 or its original outputs.
No training, live interface, architecture or tree-model change follows.

## Observation, discontinuities and health are different

1. Observed inactivity is the absence of records between two encoded timestamps.
   The inherited >50 ms flag is renamed `observed_inactivity_over_threshold`.
   It is retained as metadata but no longer removes sequences.
2. Documented missing/corrupt segments, incompatible boundaries and unresolved
   ordering are explicit typed intervals in a separate capture-break manifest.
   They need source evidence/hash; sequences overlapping them are excluded.
   Source edges and nonuniform/nonconsecutive bin grids are excluded as well.
3. Collection health/physical completeness remains `UNKNOWN`, independently of
   the two categories above. A clean CRC, busy bin or lack of a documented break
   never changes it to VERIFIED.

No documented discontinuity exists inside the currently audited minute; that is
not an assertion that collection was complete. The original conservative
392-per-group index is preserved. The recorded-trace revision permits all 1,161
40-bin histories per group on its consecutive 1,200-bin grid. Indices may cross
observed quiet periods, but never documented breaks, incompatible group/grid
boundaries or unresolved ordering. All 30 numeric features and computability
masks remain unchanged. Zero means zero eligible observed records, not verified
wire silence. This avoids selecting only continuously busy traffic and censoring
possible pulsed attack/on-off patterns, onset context and legitimate inactivity.

## Supervised target and timing

The target is attack activity directed at the configured protected group during
the **CURRENT 50 ms bin**. A sequence contains that bin and its previous 39 bins,
and the decision would be available at the current bin's end. It uses no future
bin. Earlier attack activity in the history does not label the current bin.

Targets are external assertions, not extra predictors. The separate label
manifest has vocabulary ATTACK/BENIGN/UNKNOWN, exact group/time interval,
source evidence paths/hashes, raw-clock interpretation, derivation, review
status, confidence/ambiguity and attack family only where established. Source
family annotations can be retained without asserting a current-bin family.

Non-UNKNOWN labels require explicit evidence-backed approval. A complete
current bin must be covered by a reviewed assertion; partial-bin or conflicting
assertions remain UNKNOWN. UNKNOWN intervals overlapping an assertion preserve
ambiguity. BENIGN requires evidence of no attack activity in that current bin,
not merely one benign flow, an unmatched packet or no observed records. ATTACK
is group activity, not a claim that every packet in an interval is malicious.
Current manifests contain only UNKNOWN because this pilot has not approved
target-level transfer.

Label validity is independent of collection health. A supported label can be
valid while health remains UNKNOWN. Tests exercise this case. The current
UNKNOWN labels arise from association/annotation/target evidence limitations,
not from a requirement for unavailable capture-health logs.

`label`, confidence, evidence references, raw addresses, group IDs, absolute
timestamps, source labels and family names remain metadata. Only the unchanged
30-entry `features` vector and its separately defined computability mask are
candidate inputs. No scaler/imputer/normalizer is fitted.

## Reconciliation interpretation

Compare protocol and both address/port pairs, preserving forward versus reverse
orientation. Repeated tuples and overlapping/touching source-flow windows are
not silently assigned to one flow. Noninitial fragments lack ports and need
bounded association/reassembly evidence, not fabricated five-tuples. Unmatched
records stay UNKNOWN; bounded-search misses are not evidence of benignness or
absence from the entire source.

CSV+14,400 seconds is an explicit comparison hypothesis, supported locally by
multiple exact packet/start anchors, not applied to PCAP timestamps or used to
repair dates. Zero-offset is tested as an alternative. Flow Duration in
microseconds is a tested subset hypothesis. Matching time bounds alone never
proves membership; count/start/end concordance is stronger evidence but still
does not establish source-label semantics or exhaustive current-bin truth.

## Partitions and exposure

The supplied rollover family is one partial, already inspected development
capture group. It overlaps the original tree-model source exports; neither
this minute, another rollover file nor an omitted suffix is independent data.
No actual train/validation/test assignment is made.

Reserve complete distinct sessions before constructing training sequences.
For an explicitly weaker same-session chronological experiment, predeclare
nonoverlapping blocks with at least a two-second purge between them for this
40x50 ms history, increased for additional state/history. Every feature and
target bin must remain in one block; do not call these independent captures.
Fit future preprocessing using training only. Require matched benign/attack
examples within relevant protocols/protected contexts to avoid TCP=benign,
UDP=attack confounding.
