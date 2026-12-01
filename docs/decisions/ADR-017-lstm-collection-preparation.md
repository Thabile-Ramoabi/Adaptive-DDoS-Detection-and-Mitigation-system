# ADR-017: Close CIC NTP protocol review and prepare paired LSTM sessions

Date: 2026-10-28. Status: accepted for reference expansion and collection
planning; no training or live collection performed.

## Context

ADR-016 and the v3.4 report established a bounded mode-4/mode-7 packet and flow
gate for publisher-derived CIC reference labels. The request-code subtype is
unresolved, but is not needed to state the supported binary publisher
annotation. The local CIC capture still has only 475 ATTACK and 10 BENIGN
reference bins, no confirmed benign ingress UDP, one capture context, and
UNKNOWN capture health. Its attack labels were exposed to previous CIC-based
tree-model experiments.

## Decision

Close the local NTP mode-review milestone at the v3.4 binary reference
interpretation. Keep publisher annotation, packet/flow association,
protocol-mechanism evidence and capture health distinct. Keep the TCP/80
contamination warning, early malformed counterexample and SYN finding. Do not
repeat the mode-7 census, SYN reconciliation, or apply a new clock correction.
Subtype clarification is optional follow-up.

Expand one four-minute encoded-UTC window around the verified prototype
minute. Verify its 59 selected members against the existing inventory and
stream each selected member to EOF. Copy labels only for exact v3.4 group/time
matches inside the already reviewed minute; leave both flanks UNKNOWN. Preserve
feature values, activity gaps, UNKNOWN collection health, and the archived
conservative output. The wider sequence view may cross observed inactivity
because no documented break, incompatible boundary or ordering failure is
present; this does not certify complete capture.

Reserve the six paired sessions by whole session before collection, with two
sessions per train, validation and test partition. Each paired session
contains both benign and attack actions, including benign low-rate NTPv4 UDP
and bounded higher-rate UDP/NTP requests to the same protected service. Keep a
benign-only smoke run outside every modeling split. Store scheduled activity,
generator acknowledgements and capture-observed packets separately. Only
packet-reconciled activity may support a scenario reference label; ambiguous
and transition bins remain UNKNOWN.

## Evidence and consequence

The expansion contains 475 ATTACK, 5 BENIGN and 9,120 UNKNOWN bins across TCP
and UDP. No benign ingress UDP was found or inferred. Its 9,522 overlapping
sequence rows are same-session development material, not independent samples.
The expanded export's central-minute features match v3.4. No data split or
training is performed.

The repository has only the six named router namespace roles and a topology
scaffold; no runnable nine-namespace scenario script or endpoint/interface
mapping is available. The new collector therefore performs read-only
preflight and requires operator-supplied existing endpoint namespaces and an
Ethernet interface before it can capture. It cannot create namespaces, alter
routes, configure a router or start traffic in plan mode.

Training starts only after capture integrity and target visibility are
reviewed, paired sessions have confirmed BENIGN and ATTACK observations in
both TCP and UDP groups for every partition, target-evidence thresholds in the
v3.5 report are met, and no source session or sequence crosses partitions.
See the [v3.5 report](../lstm-reference-expansion-v3.5-report.md) and
[collection contract](../../contracts/v1/lstm-controlled-session-collection-v1.md).
