# LSTM sequence input review (experimental draft)

This worksheet is not an approved feature manifest or a change to the live
feature-record schema. Tier 2 A/B detect/publish; Tier 3 C/D/E enforce without
inference; Tier 1 remains the ISP boundary. No training or live timing claim is
made. The existing 80-feature RF/XGBoost completed-flow contracts are unchanged.

Proposed measurement bins are 50,000,000 ns, non-overlapping and half-open
[start,end), aligned to an explicitly declared epoch grid. Forty consecutive
bins form a two-second sequence. Sequence stride is a separate, as-yet-unapproved
setting; do not silently equate non-overlapping bins with non-overlapping
sequences. Record the group, capture hash, bin start/end, validity and labels
separately from numeric model inputs. Do not automatically feed addresses,
capture/session IDs or absolute dates to the model.

Groups must be configured before feature construction: protected destination IP,
service (explicit port or wildcard), and transport protocol. A wildcard is not
an inferred service. For reverse traffic, require the protected IP/service as
source and the matching peer; do not add arbitrary outbound traffic to a group.
Configure destination/service ambiguity and fragments explicitly. A tentative
192.168.50.1 protected group needs topology/label review before approval.

| Candidate distinct window feature | Definition / units | Required observations | PCAP assessment / unresolved work |
| --- | --- | --- | --- |
| win_in_records, win_out_records | Captured PCAP records per bin, by direction; records | Timestamp and configured endpoints | Available for decoded Ethernet/IP records. Capture loss and oversized records mean these are not verified wire-packet counts. |
| win_in_original_record_bytes, win_out_original_record_bytes | Sum PCAP original-length fields per bin; bytes | Record length and direction | Available. Do not call these payload bytes or wire bytes; capture/offload/link framing semantics need review. |
| win_record_length_mean/std/min/max | Population statistics over original record lengths; bytes | All eligible records, known direction | Feasible with online moments; empty-bin statistics are undefined/masked, not zero-length packets. Do not clip unusually large records silently. |
| win_iat_mean/std/min/max | Within-group adjacent record timestamp differences in bin; microseconds | Adequate timestamp precision and defined ordering | Microsecond PCAP timestamps support 50 ms bins. Decide ordering, equal timestamps, negative IAT handling and bin-boundary pairs; fewer than two records is undefined. |
| win_tcp_syn/ack/rst/fin_records | Count records carrying each TCP flag; records (flags may overlap) | Captured TCP header, unfragmented/first-fragment parsing | Fields observed in samples; denominator and truncated/unsupported headers must be recorded. UDP flags are not applicable, not missing TCP packets. |
| win_distinct_source_ips | Exact unique source-IP count for eligible ingress records per bin | Source addresses and ingress grouping | Feasible offline only with a declared cardinality/memory budget or bounded spill. Addresses can be spoofed; count is not a host count. |
| win_source_ip_entropy | Shannon entropy of source-address record frequencies; bits | Full per-bin source frequencies | Feasible with bounded/spilled counting; never estimate from this audit's sparse sample. If approximated live, document algorithm/error and verify parity. |
| win_reverse_observed_records / directional ratio | Reverse records and explicitly defined ingress/reverse ratio | Matching bidirectional visibility | Both directions observed in preview; symmetry, capture placement and completeness are not established. Zero-denominator ratio is masked. |

The stream exporter must budget group count, simultaneous bins, per-bin source
cardinality and reorder buffer. No unbounded per-source XDP state follows from
this proposal. Offline extraction is separate from implementation feasibility
in XDP/user-space. The current audit only samples protocol/endpoint/flag fields;
actual feature construction must decode all relevant records.

## Validity and labels

Keep distinct evidence fields: read/CRC status, decode coverage, configured
capture coverage, loss/drop information, timestamp ordering and source/session
boundary. A correctly parsed archive does not prove healthy collection. An
empty bin means zero observed records, while capture health may remain unknown;
do not infer benign traffic or healthy telemetry from absence. Represent counts
and validity separately; undefined moments/entropy/ratios need masks. Scaling,
imputation and mask treatment must later be fitted/selected using training only.

Scenario-active labels describe group/time context and are not per-packet
maliciousness labels. Join source ground truth using time, endpoint, ports and
protocol with uncertainty preserved. Neither an attack timetable nor a CSV
attack label alone establishes that every packet in the interval is malicious.
Keep benign, malicious, mixed and unknown evidence separate until target
semantics and a labelling policy are approved. Do not silently label the final
bin, any-overlap sequence or missing bins as attacks/benign.

## Grouping and leakage

All 250 rollover files in the currently supplied archive are one candidate
recording/session family, not 250 independent sessions. Reserve this family for
development/training; no independent validation/test sessions are established.
If chronological slices are later used for engineering diagnostics, declare
boundaries before generating sequences, ensure complete sequences remain in one
partition, and purge at least two seconds between partitions (more for any
additional state/history). Such slices remain correlated same-session data.
Do not permit sequence history to cross missing members, unreviewed gaps or
split boundaries. Decide group/session partitions before choosing overlap.

The implemented one-minute prototype uses an explicitly recorded stride of one
bin, with conservative global record-gap blocking and unknown labels/coverage.
See [capture-window prototype contract 0.1](lstm-window-prototype.md) for its
exact 30-feature order and masks. This is an offline prototype choice, not live
manifest approval or a change to the tree models' completed-flow features.
