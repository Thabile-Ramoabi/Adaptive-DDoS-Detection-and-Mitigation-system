# Capture-window prototype contract 0.1

Status: feature-pipeline prototype, not a trained detector, independent evaluation
or approved live feature manifest. Existing tree-model features, schemas and
router architecture are unchanged. No scaling, imputation or normalization is
fitted. This refines the experimental sequence review for the specific exporter.

## Grid, groups and provenance

The CLI requires an archive, verified audit directory, group JSON, start/end,
bin width, sequence length, gap threshold, output directory and output-size cap.
Actual run: [2018-12-01T14:35:30Z,2018-12-01T14:36:30Z), 50 ms bins aligned to
start, 40-bin sequences, stride one bin. Parse UTC offsets and fractional seconds
to integer nanoseconds without floating-point epoch conversion; use
`(timestamp_ns-start_ns)//50_000_000` only inside the half-open interval. Encoded
timestamps are unchanged; possible CSV clock+4h is audit metadata only.

`config/lstm-prototype-groups.json` declares protected 192.168.50.1 and separate
TCP/UDP wildcard-service groups, with rationale. At most eight groups and 10,000
group-bin cells are allowed. Overlapping/duplicate groups fail. No per-source,
per-port, peer-pair, flow or reassembly state is allocated. Addresses remain
configuration/provenance metadata, never feature-vector entries.

Inbound requires protected destination; outbound requires protected source.
With a configured service port, match destination port inbound and source port
outbound. Wildcard means all services deliberately aggregated; outbound is not
claimed to be a response to an observed ingress request. Self-to-self protected
records are unresolved rather than assigned arbitrary direction. A fixed-port
group cannot classify missing transport ports: exclude that record, increment
its unassigned counter, and invalidate that group-bin's feature masks. Wildcard
groups can count such IP records, with missing-header diagnostics.

## Feature order and formulas

`export-plan.json` and `report.json` preserve the exact 30-column order: all 15
`win_in_` fields below, then the same 15 `win_out_` fields. Labels, timestamps,
group IDs, validity metadata and masks are not model features. All formulas use
the eligible, decoded, assigned capture records in that group/direction/bin.

| Suffix after win_in_ / win_out_ | Formula / units | Empty bin | Single eligible record |
| --- | --- | --- | --- |
| records | N capture records; records | 0 observed | 1 |
| captured_length_sum_bytes | Sum PCAP captured-length fields; bytes | 0 observed | Supplied captured length |
| original_length_sum_bytes | Sum PCAP original-length fields; bytes | 0 observed | Supplied original length |
| original_length_mean_bytes | Sum original lengths / N; bytes | null, not computable | Supplied original length |
| original_length_std_bytes | Population sqrt(sum((x-mean)^2)/N), online Welford; bytes | null, not computable | 0 |
| original_length_min_bytes | Minimum original length; bytes | null, not computable | Supplied original length |
| original_length_max_bytes | Maximum original length; bytes | null, not computable | Supplied original length |
| iat_mean_us | Mean adjacent eligible timestamp differences within this bin/direction; microseconds | null, not computable | null, not computable |
| iat_std_us | Population standard deviation over N-1 within-bin IATs; microseconds | null, not computable | null, not computable |
| iat_min_us | Minimum within-bin IAT; microseconds | null, not computable | null, not computable |
| iat_max_us | Maximum within-bin IAT; microseconds | null, not computable | null, not computable |
| tcp_syn_records | Records with TCP SYN bit; records | TCP: 0 observed; UDP: null | 0 or 1 if TCP header known |
| tcp_ack_records | Records with TCP ACK bit; records | TCP: 0 observed; UDP: null | 0 or 1 if TCP header known |
| tcp_rst_records | Records with TCP RST bit; records | TCP: 0 observed; UDP: null | 0 or 1 if TCP header known |
| tcp_fin_records | Records with TCP FIN bit; records | TCP: 0 observed; UDP: null | 0 or 1 if TCP header known |

Flag bits overlap; their sums need not equal N. If any eligible TCP record lacks
a valid captured TCP header, all four flag totals for that direction/bin become
null with false masks. UDP flag columns are always null/false (not applicable).
Equal timestamp records have zero IAT. A timestamp reversal fails the export;
no sorting/reordering/deduplication hides it. IATs do not cross bin boundaries
or directions; two eligible records produce one IAT with standard deviation 0.

Captured length, supplied original record length and IP declared length are
distinct quantities. Original-length moments use the supplied original length,
including where payload was truncated. Captured sums use only captured length.
IP declared lengths are used for header consistency checks, not exported as
features. Neither original nor captured sums imply physical wire throughput or
payload volume. Oversized records are retained unchanged and counted separately
when either length exceeds the configured diagnostic reference (1518 bytes in
this run); that reference does not assert an actual link MTU.

## Eligibility and uncertainty

Complete IP headers and configured direction/protocol identify wildcard-group
eligibility. Truncated payloads remain eligible if those headers are present.
Length/count/IAT features include fragments individually; no reassembly occurs.
Noninitial IPv4 fragments have no inferred ports/flags. First-fragment transport
fields are used only if captured and structurally valid. Ethernet plus at most
two VLAN tags and direct IPv4/IPv6 base headers are supported; IPv6 extension
chains are not walked or reassembled. Unconfigured protocols/addresses and
unsupported/malformed network headers are excluded with explicit counters.
Unsupported-network counts are also retained per bin globally, because their
destination eligibility cannot necessarily be determined.

Malformed PCAP framing, unreasonable record lengths, invalid timestamps, record
reversals, cross-member overlaps, changed audit hashes or CRC failures abort;
partial outputs remain explicitly failed, never complete model inputs.
Maximum record size is 16 MiB; reads are 4 MiB with bounded record buffering.
The archive is hashed against its prior audit, the central directory compared,
members selected/sorted by audited timestamp extents, then each selected member
scanned to EOF with CRC, SHA256, count and min/max timestamp rechecks. Archive
order alone is not used and there is no timestamp-based early stopping.
All retransmissions and duplicate-looking records are retained.

Every bin keeps three separate concepts:

- `computable`: per-feature formula applicability over decoded assigned observed
  records. A true mask is not proof of complete traffic observation. Undefined
  values use null; partial service assignment makes masks false.
- `observation_coverage: UNKNOWN`: input record/CRC validity does not establish
  collection health, loss, continuous physical visibility or genuine silence.
  Counts of zero mean zero eligible observed records, not verified empty traffic.
- `label: UNKNOWN`, `label_valid: false`: no timetable/CSV-derived packet label
  is created. No supervised target or train/validation/test assignment exists.

The mask also preserves capture-edge uncertainty and `observed_gap_uncertain`.
Compute gaps from the entire scanned capture stream before endpoint filtering.
Any adjacent global record separation greater than the explicit 50 ms threshold
marks all bins intersecting its open interior uncertain. This is a conservative
record-gap heuristic, not proof of capture failure: actual quiet traffic can
also produce these gaps. Unknown coverage remains unknown even in busy bins.

## Sequence index and deferred work

Emit 1,200 bins per group for this complete 60-second grid, in group-config
order. `bins.jsonl` holds vectors and masks once. `sequences.jsonl` stores group,
start/end bin and row range only, not duplicated overlapping tensors. Forty bins
give at most 1,161 sliding windows per group. Reject any indexed sequence touching
an uncertain gap/edge bin; never cross groups. Empty/group-silent bins can be
indexed for pipeline inspection, with their null masks/unknown coverage intact.
Every sequence remains `training_eligible: false` with an unknown label.

Source cardinality/entropy, inferred response ratios, IP-length features and
physical packet/bit rates are deferred. They require additional semantic and
bounded-state decisions. No live XDP fields or timing deadline follow from
this offline prototype. Obtain reviewed capture/attack logs, oversized-record
semantics and genuinely separate sessions before a labelled LSTM collection.
