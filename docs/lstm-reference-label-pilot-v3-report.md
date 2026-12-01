# CIC-DDoS2019 LSTM reference-label pilot v3.2

> Historical v3.2 outcome, preserved unchanged. Its mode-4-only future gate is
> superseded for selective new evidence by [v3.3](lstm-reference-label-pilot-v3.3-report.md)
> and [ADR-015](decisions/ADR-015-ntp-mode7-format-review.md). The v3.2 labels
> and artifacts remain intact.

Completed 2026-10-28. This is a label-semantics correction over the preserved
v3.1 complete census. It produces a small set of usable source-BENIGN labels,
keeps unresolved bins UNKNOWN, and does not claim independent ground truth.
No model training, final split assignment, download, replay or router change was
performed. The prior v3.1 report is preserved at
[lstm-reference-label-pilot-v3.1-historical.md](lstm-reference-label-pilot-v3.1-historical.md).
The correction is recorded in [ADR-013](decisions/ADR-013-ntp-label-semantics-review.md)
and [label contract v3.2](../contracts/v1/lstm-reference-labels-v3.2.md).

## Decision from protocol review

The official CIC page describes flow CSVs labelled using time, endpoint
addresses/ports and protocol. It describes BENIGN background traffic separately
from attack scenarios; it does not provide the historical label-generation
script or per-packet truth. Treat source `BENIGN` and `DrDoS_NTP` values as
publisher flow annotations, not direct packet facts or independent ground
truth. [Official CIC-DDoS2019 description](https://www.unb.ca/cic/datasets/ddos-2019.html)

The saved v3.1 positive packet examples all have NTP mode 7. RFC 1305 reserves
mode 7 for private use and allows the remaining content to be arbitrary; the
capture-specific mode-7 implementation is not documented. A first-octet
version/mode match therefore does not establish that these packets are NTP
responses. The deterministic first/middle/last samples for the early and minute
positive strata are preserved in the census for review. Since the full scan did
not store a per-packet mode histogram, it cannot establish that a mode-4 witness
exists in each of the 476 candidate positive bins. **All 476 v3.1 ATTACK bins
are conservatively UNKNOWN in v3.2.** This is an evidence limit; it does not
claim that the capture has no mode-4 packets. [RFC 1305](https://www.rfc-editor.org/rfc/rfc1305)
reserves mode 7 for private use and explicitly permits arbitrary following
content; [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905) lists mode 4 as
server and mode 7 as reserved for private use.

The full-scan builder now accepts only plausible standard NTP server mode 4
for a future positive transfer, alongside an inbound UDP record to `.1`, a
concordant source `DrDoS_NTP` flow set, and the scoped tuple/time association.
That remains a reference label, not independent proof of malicious intent.
Nonstandard ports are recorded and flagged. We do not infer attack class from
the archive filename, schedule, volume, or model output.

## TCP/80 annotation contamination

The complete scoped flow lookup found **81 source flows** labelled
`DrDoS_NTP` on TCP/80. The capture census found **550 corresponding records**:
544 in the early interval and 6 in the prototype minute. Early samples include
60 HTTP GET requests and 60 HTTP responses, plus TCP handshake/ACK/FIN traffic.
The official taxonomy describes NTP reflection as UDP, and the official flow
source identifies these records as TCP/80. They cannot support an NTP attack
target. We exclude them from attack transfer and leave them UNKNOWN; the HTTP
content is not used to relabel them BENIGN. See the local examples in
`association-census.json`.

The early NTP-labelled packet example is an inbound UDP record from
`172.16.0.5:65509` to `.1:5060`, mapped to source flow row 256 at raw timestamp
`2018-12-01 09:17:45.030181`; its first octet decodes as v1/mode7. The minute
examples include `.5:634 -> .1:44406`, raw source time `2018-12-01 10:36:05.823280`,
v2/mode7. These are real packet/header observations plus source annotations,
not verified NTP attacks.

Official CIC documentation lists NTP on its second day at 10:35–10:45 and names
`.4` as the second-day server, while `.1` is the first-day server. The local
flow/capture comparison uses an explicit +14,400-second offset for these two
windows, so the minute time resembles the documented NTP schedule but the
protected address does not match the documented second-day server. The exact
capture-day identity and scenario mapping are unresolved. This is contextual
ambiguity, not a basis to change the labels or timestamps. The raw CSV strings
and encoded PCAP timestamps remain unchanged.

The early source timestamp 09:17:45 precedes the first official first-day
attack window listed at 09:43, while the official page lists NTP only on the
second day. If the local source date maps to the first day, that candidate also
conflicts with the scenario schedule. The date-to-scenario correspondence is
not established, so this remains another ambiguity rather than an inferred
BENIGN label.

## Complete census and association quality

The v3.1 scan streamed **15 complete members**, `_0` through `_014`, totaling
5,911,035 records; 5,065,891 records fell within the two label intervals. Every
selected member matched the prior hash, count and timestamp inventory and had
ZIP CRC verification. Timestamps did not reverse across member boundaries;
boundary deltas were 0 or 1,000 ns. No duplicate-looking records were removed.
The 15-member scan includes complete neighboring members around the selected
intervals, so source flows spanning member boundaries were included in the
count/start/end checks.

The NTP flow member `01-12/DrDoS_NTP.csv` was read completely: 1,217,007 rows,
SHA-256 `b4ae33b2a22975f2c4c8b0e2bfc501fee38dae274dca37d4b01010de059c9c2c`.
The bounded candidate set contains 70,256 flows: 70,246 non-BENIGN attack-family
annotations and 10 BENIGN annotations. Of these, 70,127 are UDP `DrDoS_NTP`,
119 TCP `DrDoS_NTP`, 7 UDP BENIGN and 3 TCP BENIGN. Flow-set checks were
70,224 concordant, 4 disagreeing and 28 with no observed packets. Concordance
requires matching packet counts and first/last times under the scoped
microsecond-duration hypothesis; it does not validate annotation meaning.
The candidate lookup was capped at 100,000 flows and 128 flows per tuple; it
retained 70,256 candidates without reaching either capacity. The original
exporter configuration remains unknown.

| Interval / protocol / direction | Complete group records | Association evidence from the census |
| --- | ---: | --- |
| Early 90 s / TCP / inbound | 464 | 464 associated with incompatible NTP-on-TCP annotation; UNKNOWN |
| Early 90 s / TCP / outbound | 410 | 410 associated with incompatible NTP-on-TCP annotation; UNKNOWN |
| Early 90 s / UDP / inbound | 2 | Mode-7 NTP annotations and concordant flow evidence, but packet semantics unresolved; UNKNOWN |
| Early 90 s / UDP / outbound | 30 | All flow-set-concordant source BENIGN; contributes 5 BENIGN bins |
| Prototype minute / TCP / inbound | 118 | 102 NTP-on-TCP excluded; 16 BENIGN and concordant |
| Prototype minute / TCP / outbound | 126 | 109 NTP-on-TCP excluded; 16 BENIGN and concordant; 1 unmatched |
| Prototype minute / UDP / inbound | 5,053,115 | 5,052,642 provisionally supported by the v3.1 mode-7 rule (now UNKNOWN); 384 packet behavior not verified; 84 nonconcordant flow-set records; 4 BENIGN; 1 unmatched |
| Prototype minute / UDP / outbound | 4 | All flow-set-concordant source BENIGN |

No conflicting binary source candidates or protected-group fragment/no-tuple
records were counted in these intervals. The four nonconcordant flow sets and
the unmatched records remain local evidence gaps. Across all records, the
early window contained 9,852 records (906 in configured groups, 8,891 other
endpoint/protocol records, 55 unsupported/malformed network records). The
minute contained 5,056,039 records (5,053,363 in configured groups, 2,621 other
endpoint/protocol records, 55 unsupported/malformed network records). Counts
are captured records; they do not establish physical wire-packet totals or
complete observation.

Boundary rows 30/153 are TCP/80 `.5 <-> .1`; they disagree with source counts
(22 observed versus 21 expected for row 30; 3 versus 2 for row 153). They remain
UNKNOWN and are also excluded by protocol/family incompatibility. Rows
309/310/311/312 are UDP pairs involving `.7`, not configured protected `.1`, so
they do not block `.1` labels. The association census retains their separate
prior review reference.

## Current v3.2 labels and sequences

Intervals use half-open 50 ms bins, sequences contain 40 past/current bins, and
the feature rows remain separate and byte-identical to the v3.1 feature file.
Empty bins remain UNKNOWN; collection health and coverage remain UNKNOWN.

| Interval / group | BENIGN bins | ATTACK bins | UNKNOWN bins | Eligible BENIGN / ATTACK / UNKNOWN sequence targets |
| --- | ---: | ---: | ---: | --- |
| 13:17:11–13:18:41 / TCP `.1` | 0 | 0 | 1,800 | 0 / 0 / 1,761 |
| 13:17:11–13:18:41 / UDP `.1` | 5 | 0 | 1,795 | 5 / 0 / 1,756 |
| 14:35:30–14:36:30 / TCP `.1` | 5 | 0 | 1,195 | 5 / 0 / 1,156 |
| 14:35:30–14:36:30 / UDP `.1` | 0 | 0 | 1,200 | 0 / 0 / 1,161 |
| **Total** | **10** | **0** | **5,990** | **10 / 0 / 5,834** |

The pilot indexes 5,844 full sequences; 10 have a known reference-derived
current target (all BENIGN). Sliding sequences overlap and are correlated
examples, not independent sessions. No final train/validation/test assignments
or training were performed. The examples already share source data exposed to
prior RF/XGBoost experiments; this is not an independent evaluation set.

Deterministically selected BENIGN examples include outbound UDP broadcasts and
mDNS from `.1` in early bins 1680/1713/1749 (source BENIGN rows 556–558), and a
TCP/443 flow between `.1:55148` and `54.201.6.28:443` (source BENIGN row 31438).
They demonstrate flow-set-accounted source labels. The early UDP examples are
all outbound; there is **no confirmed BENIGN ingress UDP bin**. The five TCP
BENIGN bins include inbound and outbound records. First/middle/last candidate
attack samples were selected by time, never by volume or model predictions.

The v3.2 view is stored separately in
`artifacts/metrics/lstm-evidence-label-pilot-v3.2-2026-10-28/`:

- `features.jsonl` is byte-identical to v3.1 (SHA-256
  `f2f07148c2e2befa858a6ac64319edb4fc1d61b2abc8c268a123e728619926f7`).
- `labels.jsonl` contains ATTACK/BENIGN/UNKNOWN labels, evidence levels,
  reasons, and separate candidate-annotation metadata.
- `sequence-index.jsonl` carries the current-bin label and eligibility; split
  is null for every entry.
- `association-census.json` is copied unchanged from v3.1. The new label
  manifest explains the protocol review and local downgrades.
- Total artifact size: 11,126,894 bytes. v3.1 source inputs were verified
  unchanged.

Current hashes match the previously recorded RF model
(`816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b`), XGBoost
model (`9d5e4a04e1089fb0d25aa4babe7190caa9e568445c787271a3a8e615a6cf274f`),
and v2 feature bins (`30a68bfbf6d537a10dbbedb45149e9cafe78ec3258e8ecc64efba4112726ae2a`).

## Follow-up: source SYN flow rows do not match this PCAP part

The proposed next check was completed with a full bounded scan of the existing
`01-12/Syn.csv` member and the one complete PCAP member whose time range
contains its first rows. `Syn.csv` has 1,582,681 rows, SHA-256
`05a272a7005be14262d3929ad16877db42fc74a03032a3a5b58d0230ab08896a`, and no
timestamp reversals. It contains 1,581,698 `Syn` rows from `172.16.0.5` to
`.1`, spanning raw timestamps 13:30:30.741451–13:34:27.403143.

The complete `SAT-01-12-2018_0` member contains 267,138 records and covers
13:17:10.711517–14:36:06.133219. Its hash and count match the prior inventory,
and ZIP CRC verification passed. Five deterministic source rows were checked:
row 1 plus the first eligible `.5 -> .1` SYN flow after 13:31, 13:32, 13:33,
and 13:34.

| SYN flow row | Raw start time | Tuple ports | Flow duration / expected forward+reverse | Matching PCAP records at zero offset |
| ---: | --- | --- | --- | ---: |
| 1 | 13:30:30.741451 | 53058 → 53058 | 115,799,309 µs / 19+2 | 0 |
| 232,441 | 13:31:00.000009 | 35193 → 48276 | 91 µs / 2+2 | 0 |
| 585,666 | 13:32:00.000246 | 50234 → 55817 | 1 µs / 2+0 | 0 |
| 1,011,553 | 13:33:00.000428 | 11258 → 6751 | 2 µs / 2+0 | 0 |
| 1,403,294 | 13:34:00.000191 | 64424 → 38880 | 98 µs / 2+2 | 0 |

None had an exact start packet, matching tuple packet, or observed SYN flag in
the complete member. Their zero-offset flow windows are inside that member's
time coverage, so this is a failed tuple/time association rather than an
incomplete-member check. Under +14,400 seconds, these flow windows fall beyond
the entire local PCAP archive's verified time range (ending 15:08:58.650).
That offset therefore does not establish a match either. These results do not
prove the source flows were benign or that the broader official attack did not
occur; capture coverage remains UNKNOWN.

The [official CIC page](https://www.unb.ca/cic/datasets/ddos-2019.html)'s
first-day SYN schedule and `.1` server role are contextually compatible with
these raw times if the local date/day interpretation is
correct, but the packet tuple evidence does not match. No supplied Windows or
Ubuntu event log was found under local `data/` or `docs/`. No v3.2 labels were
changed. The machine-readable review is
`artifacts/metrics/lstm-syn-reconciliation-v2-2026-10-28/syn-association.json`;
the decision is recorded in [ADR-014](decisions/ADR-014-syn-flow-pcap-partition-mismatch.md).

## Collection decision and next step

The data supports only a small reference-BENIGN pilot, not supervised LSTM
training. The missing evidence is specific:

1. Resolve the source/capture partition mismatch. The complete local
   `Syn.csv` source member has exact candidate tuple/time rows but none of five
   deterministic samples appear in the only local PCAP member covering those
   times. Obtain the original PCAP member or part that produced this `Syn.csv`
   source export, plus its capture/member mapping and applicable event log.
   Specifically, verify row 1's `.5:53058 -> .1:53058` flow from
   `13:30:30.741451` through `13:32:26.540760`; do not infer a match from the
   attack timetable or timestamp alone.
2. Add source-BENIGN **ingress UDP to `.1`** with compatible packet/flow-set
   evidence. The present five UDP BENIGN bins are outbound only.
3. For NTP attack labels, obtain capture-specific mode-7 implementation
   documentation and scenario logs, or packet/flow evidence with standard
   NTP server mode 4. Resolve whether the intended protected target for the
   documented second-day NTP event is `.4` or whether `.1` was separately
   attacked. Do not relabel the current `.1` bins from the timetable.

The local SYN row reconciliation is complete and did not find a packet match.
The next action is to obtain the correct source capture/member mapping and
event log, not to enlarge this label export. Continue to leave SYN and NTP
candidate bins UNKNOWN until packet/flow association is established. No
download is requested or started here.

## Reproduction and checks

The label-only v3.2 revision command was:

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/data/revise_lstm_label_pilot_v32.py --source-dir artifacts/metrics/lstm-evidence-label-pilot-v3.1-2026-10-27 --output-dir artifacts/metrics/lstm-evidence-label-pilot-v3.2-2026-10-28 --max-output-bytes 33554432
```

The bounded SYN sample reconciliation command was:

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/data/reconcile_lstm_syn_samples.py --packet-archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --flow-archive data/raw/cic-ddos-2019-official/CSV-01-12.zip --audit-dir artifacts/metrics/pcap-audit-2026-10-27 --flow-summary artifacts/metrics/official-archive-summary-2026-10-09/summary.json --output-dir artifacts/metrics/lstm-syn-reconciliation-v2-2026-10-28
```

The complete 15-member v3.1 census took 7,125.07 seconds (1 h 58 min 45 s).
V3.2 reuses that completed census and does not decompress the PCAP again.
Focused checks: **13 tests passed**; Ruff lint passed and formatting passed.
Tests cover current-bin targets, strict BENIGN accounting, conflicting source
labels, TCP/80 exclusion, mode-7 refusal, v3.2 label downgrade and feature
byte-preservation. The full relevant command `python.exe -m pytest tests/ml tests/contract -q -p no:cacheprovider --basetemp artifacts/metrics/lstm-syn-reconciliation-tests-final-2026-10-28`
passed **63 tests**. Ruff lint (`python.exe -m ruff check` on the six changed
Python files) and formatting (`python.exe -m ruff format --check` on the same
files) passed. The two added reconciliation tests check TCP flag parsing and
that the saved association result keeps the tested clock offset explicit.
