# LSTM window feature-pipeline prototype

Completed 2026-10-27. This is not a trained detector or independent performance
evaluation. No extraction, network replay, attack generation, router changes,
labels, data splits or fitted preprocessing were introduced. Existing data,
RF/XGBoost models, thresholds and reports are preserved.

## Exact run and configuration

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/data/build_lstm_bins.py --archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --audit-dir artifacts/metrics/pcap-audit-2026-10-27 --groups config/lstm-prototype-groups.json --start 2018-12-01T14:35:30Z --end 2018-12-01T14:36:30Z --bin-ms 50 --sequence-bins 40 --gap-threshold-ms 50 --max-groups 8 --oversize-bytes 1518 --max-output-bytes 8388608 --output-dir artifacts/metrics/lstm-window-prototype-2026-10-27
```

Output directories must be new; rerunning that exact destination is rejected.
The actual archive path was inventoried before use. Archive SHA256:
`e7a59b0e24a366d87982345e9a4197bf45061c89b83a8300dd7ddfbe7e63471e`.

The [group configuration](../config/lstm-prototype-groups.json) declares .1 as
protected, with `protected-50-1-tcp-any` (protocol 6) and
`protected-50-1-udp-any` (protocol 17). Both use wildcard service ports because
the audit showed multiple services/random destination ports. Inbound means
protected destination, outbound protected source; outbound is not asserted to
be a response to an observed peer. Fixed-service configurations normalize
destination port inbound/source port outbound and cannot infer missing ports.
No source/port/flow state grows with packet count.

Encoded UTC is unchanged. The possible four-hour CSV correspondence is metadata
only. Bin assignment uses integer nanoseconds on the half-open interval aligned
to its start; sequence length is 40 bins (two seconds), stride one. Global
record gaps strictly greater than 50 ms conservatively block intersected bins
from sequence indexing. This is a declared uncertainty heuristic, not a measured
loss detector or proof of physical silence.

## Observed counts and integrity

Fourteen members were selected by audited timestamp extents and scanned fully:
`SAT-01-12-2018_0`, `_01`, `_02`, `_03`, `_04`, `_05`, `_06`, `_07`, `_08`, `_09`,
`_010`, `_011`, `_012`, `_013` (all with the same full prefix). Their total
uncompressed size is 2,800,003,242 bytes; none was extracted. Every selected
member passed current CRC, SHA256, exact record-count and timestamp-extents
checks against the previous audit. Ordering was checked on every scanned record;
there was no early exit at the requested interval end.

| Record accounting | Complete count |
| --- | ---: |
| Scanned across complete selected members | 5,508,153 |
| Outside half-open target interval | 452,114 |
| Within target interval | 5,056,039 |
| Included in configured groups | 5,053,363 |
| Excluded: no configured endpoint/protocol group | 2,621 |
| Excluded: unsupported network/header category | 55 |
| Unresolved service/direction assignments | 0 |
| Included truncated records | 0 |
| Included records above 1518-byte diagnostic reference | 2 (retained) |
| Included missing transport headers | 0 |
| Timestamp reversals / cross-member overlaps / malformed PCAP framing | 0 / 0 / 0 |

The 55 unsupported records include ARP, LLDP and length/unsupported EtherType
values; unsupported does not mean corrupt or malicious. Record accounting
reconciles exactly. Retransmissions and duplicate-looking records are retained.

| Group | Inbound records | Outbound records | Bin rows | Sequence indices |
| --- | ---: | ---: | ---: | ---: |
| protected-50-1-tcp-any | 118 | 126 | 1,200 | 392 |
| protected-50-1-udp-any | 5,053,115 | 4 | 1,200 | 392 |

There were 122 global observed-record gaps above 50 ms intersecting the target
interval, marking 722 bins per group uncertain. No interval-edge bins were
outside the audited selected-member extents. Sequence indices exclude every
window touching a marked gap/edge bin: **784 total**, compared with a theoretical
maximum of 1,161 per group without blocking. None crosses a group boundary.
The index does not duplicate overlapping tensors, fill nulls, or turn group
silence into evidence of benign traffic. Every sequence is explicitly ineligible
for training while label/coverage validity remains unresolved.

## Features and compact output

The [prototype contract](../contracts/v1/lstm-window-prototype.md) documents each
formula, unit, eligible record, empty/single-record rule and failure/mask policy.
Exactly 30 features are exported: each suffix below with `win_in_`, followed by
the same order with `win_out_`:

```text
records
captured_length_sum_bytes
original_length_sum_bytes
original_length_mean_bytes
original_length_std_bytes
original_length_min_bytes
original_length_max_bytes
iat_mean_us
iat_std_us
iat_min_us
iat_max_us
tcp_syn_records
tcp_ack_records
tcp_rst_records
tcp_fin_records
```

All are observed capture-record statistics, not verified wire-packet/rate or
physical throughput measurements. Captured length, supplied original length and
IP length are distinct. IP-length features, source-distribution/entropy features
and response ratios are deferred; no unbounded unique-address counting occurs.
Lengths are not clipped or silently corrected. Moments use population standard
deviation; timing pairs are eligible adjacent records within one direction/bin.
Fewer than two records makes IAT undefined. Empty length moments are null;
empty observed counts/sums are zero. UDP flags are not applicable (null/false).
Missing TCP headers invalidate flag counts rather than inventing zeros.

Each bin has a feature vector and computability mask plus independent
`observation_coverage: UNKNOWN`, `label: UNKNOWN`, `label_valid: false`, gap/edge
uncertainty and decode/truncation/oversize diagnostics. Computability does not
prove capture completeness. No scheduled attack interval was used for labels.
Raw addresses and IDs are metadata, not numeric model features.

All export files are under
`artifacts/metrics/lstm-window-prototype-2026-10-27/`:

| File | Bytes | Purpose |
| --- | ---: | --- |
| export-plan.json | 3,250 | Chosen groups/rationale, feature order, integer grid, command, provenance hashes and budgets saved before feature export |
| selected-members.json | 285 | Exact selected member names |
| bins.jsonl | 1,888,829 | 2,400 compact vectors with masks/metadata |
| sequences.jsonl | 162,521 | 784 group-constrained row-range indices |
| report.json | 8,834 | Counts, member checks, timings, memory and output hashes |
| **Total** | **2,063,719** | **1.968 MiB, below 8,388,608-byte cap** |

Separate logs and post-export verification are in
`artifacts/metrics/lstm-window-prototype-run-2026-10-27/`. The cap applies to the
dedicated export directory; execution logs/documentation are separate. Partial
failures preserve outputs with an explicit failure record rather than reporting
a successful dataset.

## Runtime, resource limits and checks

Measured runtime was **107.86 seconds**, including source hashing, selected-member
reading/verification, feature computation and output generation before final
report writing. The exporter uses standard-library streaming, 4 MiB reads and
bounded record buffers, at most eight groups/10,000 group-bin cells and no
packet-level intermediate dump.

| Measurement | Before | After |
| --- | ---: | ---: |
| Available physical RAM (bytes) | 2,896,625,664 | 3,041,447,936 |
| Worker working set (bytes) | 25,542,656 | 30,642,176 |
| Worker lifetime peak working set (after measurement) | — | 55,713,792 (53.13 MiB) |

Physical RAM is 16,868,499,456 bytes. Available-memory values are checkpoints,
not continuous minima. The disk query now reports 74,185,265,152 free bytes
(about 69.09 GiB), more than at the preceding audit; no cleanup/extraction was
performed by this task. The implementation still avoids whole-archive extraction.

**34 ML/contract tests passed in 14.86 seconds.** Seven new focused tests cover
nanosecond bin edges, half-open intervals, direction/service normalization,
fragments/missing transport, truncated/oversized lengths, unknown masks/labels,
sequence/group/gap boundaries, malformed framing, reversals and output/group
bounds. Ruff lint and formatting checks passed. Post-export verification checks
the complete grids, every sequence's group/gap/edge constraints, vector lengths,
record sums, output sizes/hashes, unchanged archive and frozen RF/XGBoost hashes.

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -m pytest tests/ml tests/contract -q -p no:cacheprovider --basetemp artifacts/metrics/lstm-bins-final-tests-2026-10-27
& .venv/Scripts/python.exe -m ruff check ml/data/build_lstm_bins.py tests/ml/test_lstm_bins.py
& .venv/Scripts/python.exe -m ruff format --check ml/data/build_lstm_bins.py tests/ml/test_lstm_bins.py
```

## Next step toward a labelled collection

Obtain and review original capture/attack event logs, clock alignment, endpoint
roles and capture-health/drop evidence. Define the supervised target explicitly
(for example service-under-attack context versus packet maliciousness), then
create a separate evidence-backed group/window label manifest with ambiguity
retained. Do not infer ground truth from these observed bursts, absence of
traffic, a CSV family label or a published timetable alone. If source evidence
is insufficient, prepare new authorized sessions with independently recorded
benign lead-in, activity and recovery plus health telemetry. Assign distinct
sessions to training/validation/test before constructing overlapping sequences.
Oversized-record semantics and offline/live parity still need review. No LSTM
training is justified by this one-minute, unknown-label prototype alone.
