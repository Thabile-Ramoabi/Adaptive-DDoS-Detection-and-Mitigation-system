# Reference-derived current-bin labels v3

> **Superseded for NTP attack semantics by [v3.2](lstm-reference-labels-v3.2.md).**
> The earlier mode-7/MONLIST interpretation was not supported by the retained
> packet evidence. Treat v3.1 ATTACK entries as historical candidates; the
> current pilot conservatively maps those bins to UNKNOWN.

This is a versioned offline reference-label pilot. Existing v2 features and all
earlier outputs are unchanged. There is no independently verified ground truth,
training, final split assignment, live detector or architecture change.

## Source annotation semantics

The source BENIGN/DrDoS_NTP values are publisher flow annotations. The precise
historical labelling script was not supplied. A family name on a flow is not a
packet decoder or proof that all its packets have that behaviour. Filename,
scenario timetable and traffic rate do not determine a label.

Captured TCP/80 examples annotated DrDoS_NTP contain HTTP GET requests to
`/c.php`, including query-bearing requests. Their actual transport/application
behaviour is HTTP, compatible with scenario/control traffic, rather than NTP
packet data. Intent is unresolved: do not relabel it BENIGN. Exclude all
DrDoS_NTP/TCP associations from transfer to the requested attack-activity target.
This is contamination relative to that target, not proof that every publisher
annotation or HTTP request is wrong/benign.

Source DrDoS_NTP/UDP can support a reference-positive association only with an
observed start anchor, tuple/direction/time compatibility, ingress to the
protected address and a mode-7 MONLIST-compatible response header. Checks are
mode 7, version 2, response bit, implementation 3, request code 42, zero error
and reserved bits, and plausible item-count/size within declared UDP length.
The source annotation and behaviour must agree. This signature alone does not
prove maliciousness: monitoring responses can be legitimate. Source ports are
not assumed to be 123. No rate/volume threshold or prediction is used.

BENIGN is retained as a credible *reference annotation* only for anchored,
tuple/time-compatible flow candidates. Full source count/start/end concordance
is stronger association evidence. BENIGN does not mean independently verified
absence of malicious activity on the physical network.

## Local association rules and evidence levels

Candidate records match protocol, source/destination addresses and ports in
either forward or reverse orientation, and the compatible source time window.
An explicit +14,400-second numeric correspondence is scoped to this NTP export
and the two audited intervals; PCAP timestamps and raw CSV strings stay unchanged.
Duration microseconds are corroborated by complete flow-set concordance, not
silently assumed to repair dates or all exporter definitions.

- R3: observed forward start anchor, exact first/last timestamps and exact
  forward/backward count concordance with the source flow. All raw duplicates
  and retransmission-looking records are retained.
- R2: observed forward start anchor, with a unique or binary-consensus plausible
  source association; complete count concordance is unavailable/disagrees.
  Membership ambiguity stays explicit. This is lower-strength reference evidence.
- UNRESOLVED: no credible anchor, conflicting binary annotations, excluded
  annotation/behaviour, missing transport association or unmatched record.

Opposing plausible binary annotations make that record's association UNKNOWN.
When every plausible candidate agrees, an anchored reference-derived label can
be used while preserving membership ambiguity. Do not choose one flow merely
to eliminate a shared-timestamp ambiguity. Original rows 30/153, 309/310 and
311/312 are inspected with TCP sequence/ACK/flag evidence. Their duplicate-looking
FIN/ACK pairs are retained. Noninitial fragments without supported association
remain locally UNKNOWN; add bounded fragment association only if needed for
records in the selected census, not as a blocker from unrelated intervals.

Full-flow evidence can use later records to verify an offline label. It never
enters predictor features; model inputs remain past/current only.

## Current-bin aggregation

For each protected group and half-open 50 ms bin:

1. ATTACK if at least one supported reference-positive ingress association
   exists. Other unresolved records, including unrelated candidate conflicts,
   do not erase this independent positive. Their counts remain reported.
2. Otherwise BENIGN only when the bin is nonempty, every observed group record
   has a credible BENIGN association, no conflicting/unresolved relevant record
   remains, and no possibly relevant undecoded network record is present.
3. Otherwise UNKNOWN. Empty bins are never automatically BENIGN.

Unsupported records from other endpoints/protocols do not globally block labels.
Potentially relevant undecoded network records block BENIGN only in their own
bin. ATTACK remains an existence statement about group activity, not a claim
that every packet is malicious. Outbound source-attack context is not itself an
ingress-positive target. Source-BENIGN outbound-only negatives must be reported
as such; they do not provide matched benign ingress workloads.

Reference labels, evidence level/reasons/coordinates, raw addresses, source-flow
row IDs and independent-ground-truth fields are all separate from predictors.
`ground_truth_label` is UNKNOWN and `ground_truth_valid` false everywhere.
Collection health stays UNKNOWN independently; it is not a veto on reference
labels and is never upgraded to VERIFIED.

## Features, indices and resource bounds

Existing prototype60 v2 feature files are referenced by hash and never edited.
The early90 feature view uses exactly the same 30-feature definitions, order and
computability masks. Each history has 40 bins ending at its current target bin;
earlier attacks do not label a later target. Histories retain observed inactivity.
Overlapping histories are correlated development examples, not independent
sessions. No final training/validation/test assignments or fitted preprocessing.

The two complete censuses are [2018-12-01T13:17:11Z,13:18:41Z) and
[2018-12-01T14:35:30Z,14:36:30Z). Selected ZIP members are streamed to EOF twice
for association verification and census, reusing prior hashes/counts/CRC evidence.
There is no packet-level intermediate dump or full-archive provenance audit.
Source index: at most 1,250,000 scanned flow rows, 250,000 retained flows, 64 MiB
SQLite index, 8,192 cache keys and 128 flows per key. Statistics are bounded arrays
and bin accumulators. Total derived-output cap is 128 MiB. Deterministic first
examples per interval/group/direction/decision/evidence level are saved for review.
