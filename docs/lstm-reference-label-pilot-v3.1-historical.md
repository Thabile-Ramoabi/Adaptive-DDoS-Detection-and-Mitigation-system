# First reference-derived LSTM current-bin label pilot

> Historical v3.1 interpretation preserved for audit. Its mode-7 attack rule is
> superseded by [the v3.2 protocol review](lstm-reference-label-pilot-v3-report.md)
> and [ADR-013](decisions/ADR-013-ntp-label-semantics-review.md). Do not use the
> v3.1 ATTACK bins as current labels.

Completed 2026-10-27. This creates usable **reference-derived labels**, not
independently verified ground truth. No model training, final split assignment,
downloads, replay or router changes. Raw archives, previous prototype/v2 outputs,
RF/XGBoost models and thresholds are preserved.

## Labelled bins and eligible sequence targets

The groups remain protected 192.168.50.1, wildcard service, separate TCP/UDP.
Intervals are half-open encoded UTC, 50 ms bins, 40-bin past/current histories.

| Interval / group | BENIGN bins | ATTACK bins | UNKNOWN bins | BENIGN / ATTACK / UNKNOWN sequence targets |
| --- | ---: | ---: | ---: | --- |
| Early90: 13:17:11–13:18:41, TCP | 0 | 0 | 1,800 | 0 / 0 / 1,761 |
| Early90: 13:17:11–13:18:41, UDP | 5 | 0 | 1,795 | 5 / 0 / 1,756 |
| Prototype60: 14:35:30–14:36:30, TCP | 5 | 0 | 1,195 | 5 / 0 / 1,156 |
| Prototype60: 14:35:30–14:36:30, UDP | 0 | 475 | 725 | 0 / 475 / 686 |
| Total | **10** | **475** | **5,515** | **10 / 475 / 5,359** |

All dates are 2018-12-01. There are 6,000 group-bin rows and 5,844 full history
indices. **485 current-bin targets are reference-eligible**, all at bin evidence
level R3: positive bins contain a count/start/end-concordant reference witness;
negative bins have fully accounted R3 reference-BENIGN records. Other histories
remain indexed but do not have an eligible reference target. History attack
labels do not propagate to later targets; target bin is start_bin+39.

R3 is source-association strength, not independent maliciousness verification.
`ground_truth_label=UNKNOWN`, `ground_truth_valid=false` on every bin; sequence
ground-truth labels also remain UNKNOWN. Collection health stays UNKNOWN and
does not veto source-supported labels. Reference targets and all evidence remain
separate from the unchanged 30 numeric feature fields.

## Source semantics and annotation contamination

The [official dataset description](https://www.unb.ca/cic/datasets/ddos-2019.html)
describes tuple/time-based labelled flows and generated background traffic.
The precise historical tagging script was not provided. BENIGN/DrDoS_NTP are
therefore treated as publisher reference annotations, not automatic packet
behaviour or independent truth. Filenames and timetables never determine labels.

Observed TCP/80 source flows labelled DrDoS_NTP contain HTTP GET requests to
`/c.php`, including query-bearing requests. Twelve deterministic examples are
saved without exposing HTTP queries. This is HTTP behaviour compatible with
scenario/control traffic, not NTP packet data. Its intent is not established:
we neither transfer it as an attack label nor relabel it BENIGN. All
DrDoS_NTP/TCP mappings are excluded locally from reference-label transfer.

UDP positives require both a credible source attack annotation and compatible
mode-7 MONLIST response structure directed at .1. Header checks follow the
[NTP project's definitions](https://raw.githubusercontent.com/ntp-project/ntp/stable/include/ntp_request.h):
mode/version, response bit, implementation, operation, error/reserved bits and
item-count/length compatibility. The project also documents
[MONLIST amplification abuse](https://www.ntp.org/support/securitynotice/ntpbug1532/).
The header alone is not maliciousness—monitoring responses can be legitimate.
We require the source annotation too and do not infer protocol from a rewritten
port number, file name or traffic rate.

Reference BENIGN requires credible source associations for every observed group
record in a nonempty bin, no attack associations and no relevant unresolved
records/undecoded network evidence. Empty bins stay UNKNOWN. An independent
supported ingress-positive makes a bin ATTACK despite other local unknowns.
**126 positive bins retain unresolved records; two also contain reference-BENIGN
DNS traffic.** Those benign packets are not thereby labelled malicious.
No label selection used traffic-volume thresholds or model predictions.

Exact rules and resource bounds are in
[reference-label contract v3](../contracts/v1/lstm-reference-labels-v3.md).

## Complete bounded census and association quality

The prior source inventories/hashes were reused rather than repeating the full
provenance audit. Only official NTP flow rows overlap these scopes under the
explicit clock hypothesis; this selects source availability, not a label from
the filename. The source Label column supplies annotations. All 1,217,007 rows
were read under the 1,250,000 cap, retaining **70,266** relevant flow rows in a
bounded SQLite index. Selected packet members `_0` through `_013` were streamed
to EOF twice, with current hash/count/CRC checks. No capture extraction or
packet-level intermediate dump occurred.

| Complete observed-record accounting | Early90 | Prototype60 |
| --- | ---: | ---: |
| All records inside target interval | 9,852 | 5,056,039 |
| Assigned to configured groups | 906 | 5,053,363 |
| Other endpoint/protocol groups | 8,891 | 2,621 |
| Unsupported network category | 55 | 55 |

The 14 members contain 5,508,153 records per complete scan. Records outside the
two census intervals were used where needed for flow-set verification but not
inserted into current-bin features/targets. Complete source-flow checks may use
later flow-end evidence offline; no future bin enters predictor inputs.

Flow evidence: **70,224 R3 complete concordances**, **four R2 start anchors** and
**38 unanchored candidates**. R3 requires exact observed first/last timestamps
and forward/backward counts, not time bounds alone. The +14,400-second comparison
is explicit and scoped to the NTP export and these intervals; raw CSV strings,
capture timestamps and dates are unchanged. No universal timezone repair is
claimed.

| Interval / protocol / direction | Reference ATTACK records | Reference BENIGN records | Unresolved/excluded reference records |
| --- | ---: | ---: | ---: |
| Early90 TCP in | 0 | 0 | 464 |
| Early90 TCP out | 0 | 0 | 410 |
| Early90 UDP in | 0 | 0 | 2 |
| Early90 UDP out | 0 | 30 | 0 |
| Prototype60 TCP in | 0 | 16 | 102 |
| Prototype60 TCP out | 0 | 16 | 110 |
| Prototype60 UDP in | 5,052,693 | 4 | 418 |
| Prototype60 UDP out | 0 | 4 | 0 |

Unresolved configured-group records comprise 1,085 excluded NTP-on-TCP
annotations, 419 UDP annotations without supported mode-7 response behaviour,
and two unmatched records. No conflicting-binary association was observed in
these censuses; tests cover that branch. Membership ambiguity remains on four
configured-group records. Same credible binary consensus can survive membership
ambiguity, but differing plausible binaries make that association UNKNOWN.
Other records cannot become global blockers for independent positive evidence.

### Boundary and fragment investigation

The three earlier boundary pairs (source rows 30/153, 309/310, 311/312) were
inspected at packet ordinals 2701/2702, 6671/6672 and 6677/6678. Within each
pair the TCP sequence, ACK and FIN/ACK flags are identical. The original records
are retained. This does not uniquely assign a duplicate-looking record to one
of two touching flow windows. Rows 30/153 have the excluded NTP/TCP annotation;
the other two pairs have BENIGN consensus at .7, outside the configured group.
Neither issue delays labels in unaffected .1 bins.

One deterministic R2 positive-record sample, NTP row 55362, has 42 compatible
records versus 41 publisher forward records, despite an observed start anchor.
That mismatch stays explicit at R2. Selected positive **bins** still have another
R3 witness; R2 record samples are not misrepresented as count-concordant.

There are **zero fragments/missing transport headers in the configured-group
records of these two complete censuses**. Bounded fragment association would
change no selected label, so none was added. The 2,424 fragmented DNS-prefix
records from v2 are outside these intervals, not a global blocker. Future
portless fragments remain local UNKNOWN until bounded, collision/timeout-aware
association is justified. No collisions/timeouts from an unrun assembler are
fabricated as measurements.

## Deterministic evidence review

Forty first examples per interval/group/direction/decision/evidence-level bucket
were saved and checked. Representative cases:

- Positive: NTP row **15458**, member `_0`, record **237197**,
  **14:36:05.823280Z**: `.5:634 → .1:44406/UDP`, header
  `d700032a00060048`, source DrDoS_NTP. Observed/source counts **32 forward,
  zero backward**, with exact start/end concordance. Current bin 716 is ATTACK
  by the reference policy; its independent truth remains UNKNOWN.
- UDP negative: source row **556**, record **9476**, **13:18:35.004764Z**:
  `.1:8612 → .255:8612/UDP`, source BENIGN, **16/0** full-flow concordance.
  All observed .1 UDP records in the selected negative bin have credible BENIGN
  associations. These are outbound broadcasts, not benign ingress service load.
- TCP negative: source row **31438**, member `_03`, record **351036**,
  **14:36:11.996392Z**: `.1:55148 → 54.201.6.28:443/TCP`, source BENIGN,
  exact **12/8** concordance. This contributes to a fully accounted negative bin.
- Contaminated mapping: source rows 1 and related flows show HTTP request
  behaviour while annotated DrDoS_NTP; their mappings remain UNKNOWN, not BENIGN.

Source-flow annotations, actual packet headers and scenario context are recorded
separately. The evidence sample and derived index preserve original source-row
coordinates and hashes for reproducible inspection. None is a model prediction.

## Concrete data decision

The pilot is now usable for reference-labelled pipeline development. It is
**not sufficient for a credible broad supervised detector collection**: there
are only ten negative bins, a single attack context, no reference TCP attacks,
and no UDP-negative bin with matched benign ingress workload. Four legitimate
DNS replies to .1 coexist with positives; they do not establish a benign-only
group bin. Randomly splitting overlapping histories would exaggerate sample
independence. All views belong to one inspected capture family already exposed
through RF/XGBoost source data; no final train/validation/test assignment exists.

**Next action: additional source acquisition/collection, not a larger export of
the same attack interval.** Required material:

1. A packet part containing the official `Syn.csv` reference event, anchored by
   raw flow row 1: `2018-12-01 13:30:30.741451`,
   `.5:53058 → .1:53058/TCP`, source label Syn. Member SHA256:
   `05a272a7005be14262d3929ad16877db42fc74a03032a3a5b58d0230ab08896a`.
   First obtain its actual packet-member/time inventory and validate that
   event's clock correspondence; do not guess a packet archive name or apply
   +4h universally. This adds development diversity, not independent evaluation.
2. A contiguous benign ingress UDP workload toward the same protected host/
   service role, with credible BENIGN reference annotations and no concurrent
   attack evidence, plus matched benign ingress TCP sessions. Outbound discovery
   broadcasts and client HTTPS alone are insufficient substitutes. A bounded
   search of existing source BENIGN flows can identify candidates before any
   download; the present censuses do not prove the entire archive lacks them.
3. Alternatively acquire new authorized sessions with independently recorded
   benign TCP/UDP, attack and recovery annotations. Reserve complete sessions
   before future train/validation/test construction. Health telemetry is useful
   but UNKNOWN health is not the sole reason for abstaining or collecting data.

A larger contiguous 14:35:30–14:47:00 export would add onset/tail context, but
does not by itself solve the missing TCP positive and ingress-negative diversity.
No automatic acquisition or training was performed.

## Outputs, resource measurements and checks

All new output is in
`artifacts/metrics/lstm-reference-label-pilot-v3-2026-10-27/`:

| File | Bytes | Role |
| --- | ---: | --- |
| policy.json | 4,518 | Version, source hashes, scoped clock, rules and budgets |
| reference-index.sqlite | 10,792,960 | 70,266 source flows and 70,266 association-evidence rows |
| annotation-investigation.json | 8,193 | Source member hash, HTTP examples and boundary TCP fields |
| bin-labels.jsonl | 2,810,240 | 6,000 current-bin targets, evidence level/reason and local uncertainty |
| early-features.jsonl | 1,702,312 | 3,600 early group-bin vectors using unchanged feature definitions |
| sequence-index.jsonl | 2,589,860 | 5,844 indices; target labels join current bin, no duplicated tensors |
| evidence-samples.json | 33,146 | Forty deterministic representative records |
| report.json | 3,891 | Counts, directions, evidence levels and resource measurements |
| **Total** | **17,945,120** | **17.11 MiB, below 128 MiB cap** |

Existing minute features are referenced directly from v2 and hash-verified
unchanged. No label/evidence/ground-truth field enters the 30-entry predictor
vector. There was no scaling, imputation or normalizer fitting. Observed inactivity
and UNKNOWN collection health are retained; histories are correlated examples.

Runtime: **407.42 seconds** for index construction and two full selected-member
scans, not training. Peak worker working set: **70,590,464 bytes (67.32 MiB)**.
Available RAM checkpoints: **3,643,867,136 → 3,851,300,864 bytes**. Disk free at
completion: **73,136,746,496 bytes (about 68.11 GiB)**. The index is capped at
64 MiB, cache at 8,192 keys, candidates at 128/key and total flows at 250,000.
All output remains outside raw data; no packet extraction/dump occurred.

**48 ML/contract tests passed in 16.62 seconds; Ruff lint/format checks passed.**
Tests include positive-plus-unmatched/conflicting local records, complete
nonempty negative accounting, TCP annotation exclusion, source-consensus versus
opposing binaries, packet signature checks and an end-to-end synthetic census
proving earlier attack history does not label a later UNKNOWN bin. Verification
checks archive/model/v2 hashes, every label rule and sequence target, source
index evidence and output limits. Logs and checks are separate under
`artifacts/metrics/lstm-reference-label-run-v3-2026-10-27/`.

Exact run:

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/data/build_reference_label_pilot.py --packet-archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --flow-archive data/raw/cic-ddos-2019-official/CSV-01-12.zip --audit-dir artifacts/metrics/pcap-audit-2026-10-27 --flow-summary artifacts/metrics/official-archive-summary-2026-10-09/summary.json --v2-dir artifacts/metrics/lstm-recorded-trace-v2-2026-10-27 --groups config/lstm-prototype-groups.json --clock-offset-seconds 14400 --max-output-bytes 134217728 --output-dir artifacts/metrics/lstm-reference-label-pilot-v3-2026-10-27
```
