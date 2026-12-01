# LSTM recorded-trace revision and label-reconciliation pilot

Completed 2026-10-27. No training, network replay, downloads or router changes.
The original prototype's five output files and RF/XGBoost model hashes match
their prior recorded hashes. V2 is a separate development view; all numeric
feature vectors and computability masks are unchanged.

## Revised gap interpretation and sequence counts

| Group | Original conservative sequences | V2 recorded-trace sequences | Bins |
| --- | ---: | ---: | ---: |
| protected-50-1-tcp-any | 392 | 1,161 | 1,200 |
| protected-50-1-udp-any | 392 | 1,161 | 1,200 |
| Total | 784 | 2,322 | 2,400 |

Observed record inactivity is retained, including the original 722 flagged bins
per group. There are no documented missing/corrupt segments or incompatible
boundaries in the inspected minute. That is not proof of physical completeness:
coverage and collection health remain UNKNOWN for every bin and sequence.
Explicit documented-break intervals, source edges, nonuniform/nonconsecutive
grids, group boundaries and unresolved ordering block sequences. The new
[contract](../contracts/v1/lstm-recorded-trace-v2.md) separates these cases.

Discarding all histories crossing a >50 ms record interval would preferentially
retain continuously busy traffic. Keeping observed quiet periods avoids
censoring possible pulse/off cycles, onset/recovery context and legitimate
inactivity. It neither invents records nor labels zero observed traffic BENIGN.

## Current-bin target and label manifest

Target: attack activity directed at the configured protected group during the
current 50 ms bin. Inputs contain only that bin and the previous 39; a prediction
would be made at the current bin's end. An attack earlier in the history does
not make the current target ATTACK.

`artifacts/metrics/lstm-collection-inputs-v2-2026-10-27/labels-manifest.json`
records ATTACK/BENIGN/UNKNOWN vocabulary, exact groups/intervals, evidence
paths/hashes, clock interpretation, derivation, confidence and ambiguity. All
actual entries are UNKNOWN with unresolved review status; attack family is null
for target labels, while source-family annotations remain separate evidence.
Source labels, timestamps, confidence and IDs are not predictor features.

| Confirmed current-bin coverage in the 60-second prototype | BENIGN | ATTACK | UNKNOWN |
| --- | ---: | ---: | ---: |
| TCP, protected .1 | 0 | 0 | 1,200 bins / 60 s |
| UDP, protected .1 | 0 | 0 | 1,200 bins / 60 s |

This result is not caused by UNKNOWN capture health. Tests permit an approved
label with UNKNOWN health. The blockers are source annotation meaning,
packet/flow association and exhaustive current-bin evidence. A source BENIGN
flow does not establish that its entire group/bin has no attack activity.

## Bounded pilot and clock evidence

Reuse of prior inventories avoids another full PCAP/CSV provenance audit.
Archive hashes were checked against prior evidence. Seven deterministic packet
prefixes were inspected: 10,000 records from member `_0`, then 2,000 each from
`_01`, `_0187`, `_0189`, `_0191`, `_0197`, `_0249`. These span early mixed
traffic, the first burst, lower-volume context, and later/DNS activity. Prefix
reads are not new complete-member CRC claims; prior CRC/member hashes remain
the integrity evidence.

Total: **22,000 records**, **1,207 distinct decodable tuples**. Candidate lookup
scanned 1,217,007 NTP rows (the complete existing member, below the cap) and the
first 1,250,000 of 5,074,413 DNS rows. The 1,250,000-row cap applies per member;
only 1,002 compatible candidate flows were retained, with bounded per-tuple and
global capacities. Full original label counts/hashes are reused from the prior
audit, not recalculated as a new audit.

| Association result | Zero-offset comparison | Explicit +14,400 s comparison |
| --- | ---: | ---: |
| Unique exact flow-start association | 0 | 1,023 |
| Unique tuple/time-window candidate | 0 | 17,589 |
| Ambiguous repeated/overlapping/touching tuple | 0 | 6 |
| Unmatched in bounded search | 19,428 | 810 |
| Unsupported/noninitial-fragment/missing transport category | 2,572 | 2,572 |

There are 57 saved representative exact-start examples across multiple times,
endpoints and TCP/UDP, and additional protected-UDP cases. This supports a local
four-hour correspondence; PCAP timestamps and naive CSV strings are unchanged.
The named source timezone, universal date/clock repair and the correspondence
for uninspected later attack families are not established.

For 911 candidate flow windows contained in a contiguous packet preview, **905**
had matching forward/reverse counts and exact first/last timestamps using the
microsecond Flow Duration hypothesis; **six disagreed**. Remaining candidate
windows were not fully contained for that check. Concordance strengthens source
association and the subset duration-unit hypothesis; bounds alone never prove
membership and concordance does not validate target-label semantics.

Concrete ambiguity: NTP rows **30/153**, **309/310**, **311/312** touch at equal
microsecond flow end/start times. Six records have two compatible candidates.
No different-source-label conflict was observed in this sample; same-label
agreement does not make membership unambiguous. For row 30, source counts are
12 forward/9 backward versus 12/10 in the compatible record window; row 153 is
1/1 versus 2/1. Do not silently use a half-open boundary to force an answer:
flow end is itself a recorded packet timestamp, and multiple records may share
it. TCP sequence/flag and exporter split/termination rules can resolve these.

Refined prefix diagnostics identify **2,424 noninitial IPv4 fragments** without
ports: 1,165 in `_0197` and 1,259 in `_0249`. They cannot be assigned five-tuples
without bounded fragment association or other evidence. The other 148 records
in that composite category are non-TCP/UDP or unsupported headers, not all
missing/corrupt packets. The final prefix has 741 decodable but unmatched
records; DNS rows beyond the bounded scan were not searched. These are not
BENIGN or proof that no matching flow exists.

## Source annotations versus confirmed targets

The following are counts of sampled records with a unique source-flow
candidate, combining exact starts and weaker interval-only candidates. They
are not full-capture prevalence, per-packet ground truth or bin labels.

| Protocol / endpoint scope | Source annotation | Sampled records |
| --- | --- | ---: |
| TCP, other endpoints | BENIGN | 7,891 |
| TCP, involving .1 | DrDoS_NTP | 872 |
| UDP, other endpoints | BENIGN | 977 |
| UDP, involving .1 | BENIGN | 52 |
| UDP, involving .1 | DrDoS_NTP | 5,988 |
| UDP, involving .1 | DrDoS_DNS | 2,832 |

There are useful source-BENIGN TCP/UDP examples. Protected .1 UDP examples
include `.1:8612 → .255:8612/8610` outbound broadcasts (NTP rows 556/557), not
verified benign ingress to a protected service. Other endpoints differ from
the protected-server context. TCP/80 `.5 → .1` flows labelled DrDoS_NTP are an
annotation/target-semantic warning: they do not demonstrate NTP packet attacks.
No packet is labelled malicious solely because a timetable or flow window
contains it. Unmatched/quiet traffic stays UNKNOWN. Verified current-bin attack
examples have **not** been established by this pilot.

The [official description](https://www.unb.ca/cic/datasets/ddos-2019.html)
documents labelled flows using time and tuple fields, background traffic and
per-machine logs. It does not supply this local packet-to-flow mapping or
per-bin labels. Hashed local review notes identify that source without claiming
to be a hash of the original HTML. No local event logs were supplied.

## Candidate larger intervals

Inventoried from compact existing capture summaries; no larger tensors or
additional captures were created. Counts below apply **separately to each TCP
and UDP .1 group**. Intervals overlap, so counts must not be summed as disjoint
collection coverage. Exact member lists are in `candidate-intervals.json`.

| Encoded UTC interval, 2018-12-01 | Duration | Bins per protocol | Confirmed BENIGN / ATTACK / UNKNOWN |
| --- | ---: | ---: | --- |
| 13:17:11–13:18:41, early mixed context/source-BENIGN examples | 90 s | 1,800 | 0 / 0 / 1,800 |
| 14:35:30–14:36:30, inspected transition minute | 60 s | 1,200 | 0 / 0 / 1,200 |
| 14:43:30–14:47:00, activity tail/candidate recovery | 210 s | 4,200 | 0 / 0 / 4,200 |
| 14:46:30–14:48:00, lower observed volume | 90 s | 1,800 | 0 / 0 / 1,800 |
| 15:05:30–15:06:30, later burst transition | 60 s | 1,200 | 0 / 0 / 1,200 |
| 15:08:00–15:08:58.650, late activity | 58.65 s | 1,173 | 0 / 0 / 1,173 |

Source-BENIGN examples support review prioritization, not declaring the entire
early interval benign. Volume transitions do not prove attack onset/recovery;
no later-event recovery is present in this supplied part. Do not construct a
TCP=benign, UDP=attack dataset. Obtain benign ingress UDP and TCP for .1 and
verified attack examples across relevant protocols/contexts.

## Partitions, missing evidence and usable alternatives

The entire supplied recording family remains INSPECTED_DEVELOPMENT_ONLY with
no actual training/validation/test assignments. It is one partial session family,
not 250 sessions. NTP/DNS flow source prefixes already contributed to tree-model
experiments; exposure to their fitting/selection/evaluation source is recorded
in `partition-rules.json`. No same-source suffix or another mirror is independent.

Before training, reserve complete source sessions/capture groups. An explicitly
weaker same-session chronological experiment may use predeclared nonoverlapping
blocks with a two-second history purge, increased for additional state, and
must keep all features/targets within one block. Tests enforce purge and
sequence separation; such blocks remain correlated, not independent captures.

Exact remaining evidence/actions:

1. Review the three listed touching-flow pairs with TCP sequence/flag and
   original exporter split rules; review whether official family annotations
   define the requested group/current-bin target. A documented source-annotation
   policy plus packet/flow concordance is a usable route without health logs.
2. Associate the 2,424 portless fragments with bounded IPv4 ID/endpoint/protocol
   and timing state, retaining collisions/incomplete assemblies as UNKNOWN.
   Extend the targeted DNS row search beyond row 1,250,000 if needed, with a
   separately recorded bound; those rows already exist locally. Do not infer
   labels for the unmatched final-prefix records.
3. For actual protocol/label diversity at .1, obtain annotated benign TCP and
   ingress UDP service traffic plus corresponding attack/activity/recovery
   evidence. The existing first PCAP part lacks a verified TCP attack example.
   A specific official-source acquisition candidate is the packet part matching
   `Syn.csv` row 1: raw `2018-12-01 13:30:30.741451`,
   `.5:53058 → .1:53058`, protocol 6, source label Syn. Verified source member
   hash: `05a272a7005be14262d3929ad16877db42fc74a03032a3a5b58d0230ab08896a`.
   Obtain the actual packet-member/time inventory and verify its clock mapping;
   do not infer an encoded UTC time or archive filename solely from +4h.
   It would extend development diversity, not establish independence from trees.
4. Alternatively collect new authorized labelled sessions with benign TCP/UDP,
   attack activity and recovery under independent scenario annotations. Reserve
   whole sessions first. Capture-health telemetry is useful but its absence is
   not a universal veto on evidence-backed labels; record uncertainty separately.

**A supervised LSTM run is not justified yet under the requested target.**
All prototype targets are unresolved and matched-context diversity is missing.
The next exact implementation step is a bounded review/association extension for
the three identified boundary pairs and DNS fragment prefixes, then a complete
observed-record census of selected early .1 bins before approving any current-bin
manifest entries. Keep unsupported bins UNKNOWN. No model training was run.

## Outputs, resource figures and checks

New outputs are separate:

- `artifacts/metrics/lstm-recorded-trace-v2-2026-10-27/`: 3,238,918 bytes,
  including unchanged feature vectors/new metadata and 2,322 sequence indices.
- `artifacts/metrics/lstm-label-pilot-v2-2026-10-27/`: 147,044 bytes of bounded
  pilot evidence, clock checks and ambiguity examples.
- `artifacts/metrics/lstm-collection-inputs-v2-2026-10-27/`: hashed label
  manifest, typed-break manifest, interval inventory and partition rules.
- `artifacts/metrics/lstm-label-pilot-run-v2-2026-10-27/`: commands/scripts,
  logs, fragment diagnostics and preservation/output checks.

The pilot took **50.19 seconds**, with a measured lifetime peak working set of
60,977,152 bytes (58.15 MiB). Available physical memory checkpoints were
3,104,534,528 before and 3,592,396,800 bytes after. Refreshed disk free space is
**73,155,485,696 bytes (68.13 GiB)**. Earlier 17.98/69.09 GiB figures were
historical observations, not current storage limits; this task performed no
cleanup or extraction. Both output directories are below their 8 MiB caps.

**40 ML/contract tests passed in 14.58 seconds; Ruff lint/format checks passed.**
Tests cover quiet versus documented breaks, current-bin versus historical labels,
partial/conflicting labels, clock hypotheses, tuple orientation/repetition,
grid/group boundaries and chronological purge. Preservation checks verify the
original prototype against its earlier hashes, every new feature/mask against
the original, sequence target alignment and frozen RF/XGBoost hashes.

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/data/reconcile_lstm_labels.py --packet-archive data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip --flow-archive data/raw/cic-ddos-2019-official/CSV-01-12.zip --audit-dir artifacts/metrics/pcap-audit-2026-10-27 --flow-summary artifacts/metrics/official-archive-summary-2026-10-09/summary.json --clock-offset-seconds 14400 --max-flow-rows-per-member 1250000 --output-dir artifacts/metrics/lstm-label-pilot-v2-2026-10-27
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' ml/data/revise_lstm_collection.py --prototype-dir artifacts/metrics/lstm-window-prototype-2026-10-27 --labels artifacts/metrics/lstm-collection-inputs-v2-2026-10-27/labels-manifest.json --capture-breaks artifacts/metrics/lstm-collection-inputs-v2-2026-10-27/capture-breaks.json --max-output-bytes 8388608 --output-dir artifacts/metrics/lstm-recorded-trace-v2-2026-10-27
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -m pytest tests/ml tests/contract -q -p no:cacheprovider --basetemp artifacts/metrics/lstm-collection-v2-final-tests-2026-10-27
```
