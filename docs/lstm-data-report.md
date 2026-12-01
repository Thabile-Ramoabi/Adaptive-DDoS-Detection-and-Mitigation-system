# LSTM PCAP development input audit

Inspected 2026-10-27. No training, extraction, traffic replay, attack generation
or router changes were performed. Existing RF/XGBoost models, thresholds,
datasets, reports and architecture are preserved.

## Download and integrity

The sole new file is
`data/raw/cic-ddos-2019-official/pcaps/PCAP-01-12_0-0249.zip`:

| Item | Verified value |
| --- | --- |
| Format / compressed archive bytes | ZIP / 7,882,529,451 (7.341 GiB) |
| SHA256 | `e7a59b0e24a366d87982345e9a4197bf45061c89b83a8300dd7ddfbe7e63471e` |
| Members | 250 extensionless classic-PCAP files, `SAT-01-12-2018_0`, `_01`, `_02`, ... `_0249` |
| Total uncompressed bytes | 50,000,086,131 (46.566 GiB) |
| Integrity | Every member fully decompressed through EOF and passed ZIP CRC; every PCAP record parsed; SHA256 recorded for each member |
| Capture format | PCAP 2.4, little endian, microsecond timestamp ticks, Ethernet linktype 1, snaplen 262,144 |
| Exact inventory | `artifacts/metrics/pcap-audit-2026-10-27/inventory.json`: every full member name, compressed/uncompressed size, compression, CRC and archive hash |

The user identifies the archive as official. Local Windows acquisition metadata
also points to the CIC download/browse endpoints and a file parameter containing
`PCAPs/01-12/PCAP-01-12_0-0249.zip`. Only sanitized origin/path evidence was saved;
other URL query parameters were omitted. No published source-side checksum or
complete acquisition manifest was supplied, so local integrity is not an
independent authenticity attestation.

`.gitignore` excludes `data/raw/*` and its descendants, as well as `*.pcap` and
`*.pcapng`. Thus the ZIP and its extensionless members belong under excluded raw
storage. This directory has no Git repository metadata: `git check-ignore`
reported “not a git repository”, so index/tracked-file exclusion could not be
verified. Nothing was staged or added to Git.

## Complete record statistics versus samples

All 250 members contain **87,534,461 PCAP records**, covering encoded Unix
instants **2018-12-01 13:17:10.711517Z through 15:08:58.669878Z**. These dates
come from record timestamps, not the archive name. Actual capture-clock accuracy
and its relationship to the published experiment calendar remain unverified.

Complete captured/original record bytes both total **48,599,528,755**. Record
lengths range **60–38,014 bytes**; no record has captured length smaller than
original length. This proves no snaplen truncation in the supplied records, not
zero capture loss. Oversized records require investigation of capture/offload
semantics before describing record counts/lengths as wire packets/bytes.

There are no timestamp regressions within members or overlapping/reversed
adjacent file boundaries. The largest boundary gap is 361 microseconds; the
largest within-member observed forward gap is 2.006156 seconds. Small boundary
gaps support treating these as ordered rollover files, but do not prove complete
original-session coverage, healthy collection or genuine traffic silence.

Packet fields were decoded for **87,658 sampled records**, every thousandth
record starting with the first in each member. Sampled IP protocol counts are
UDP **87,371**, TCP **268**, ICMP **9**, protocol 89 **2**; eight other sampled
records have length/unsupported EtherType values. These are sample counts, not
complete protocol totals or unbiased population estimates. Per-member top
endpoints/services and TCP flag combinations are in `capture-summary.json` and
`member-*.json`; full record volumes per second are complete counts.

Recurring sampled endpoints include **192.168.50.1**, **172.16.0.5**, and
192.168.50.6/.7/.8, together with public DNS/web endpoints. Both .1→.5 and
.5→.1 traffic and TCP flags/ports are observed. UDP burst samples target .1
across many destination ports; do not assume a fixed destination service port.
This establishes some bidirectional visibility, not symmetry or a verified
capture placement. Sampling cannot validate every header or infer all sources.

## Identity, clocks and labels

The [official CIC description](https://www.unb.ca/cic/datasets/ddos-2019.html)
describes labelled flows based on endpoints, ports, protocol and time, generated
with CICFlowMeter V3, and lists .1 as one day's server address. Its day ordering
and schedule need reconciliation with the paper and actual capture. No attack
logs, capture loss/clock records or label manifest accompany these 250 members.

In a bounded comparison of the first 10,000 PCAP records and first 10,000
official NTP CSV rows, **439 CSV rows** match a directional five-tuple and exact
packet start after **adding four hours to the naive CSV timestamp**. Both
BENIGN and DrDoS_NTP examples occur. Other matches by tuple alone have different
time offsets because tuples can recur; no universal conversion is inferred.
Evidence: `flow-clock-comparison.json`. PCAP Unix timestamps encode UTC
instants; a four-hour numeric correspondence is not proof of the capture
machine's named timezone or historical clock correctness. The
[PCAP format description](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-05.html)
documents epoch timestamp encoding (a work-in-progress specification).

The corresponding NTP source prefix is already represented in the combined
dataset used by the trees. This is positive shared-source evidence, so the
archive is **LSTM-development data, not independent tree-model evaluation data**.
No existing data, dates, chronological split or thresholds were rewritten.

Important label counterexample: `172.16.0.5:60675 → 192.168.50.1:80/TCP` at
13:17:11.183810Z matches a CSV flow labelled DrDoS_NTP at naive 09:17:11.183810.
This does not demonstrate NTP packet maliciousness. The early capture cannot be
declared purely benign merely because the published NTP timetable starts later.
Do not assign the CSV family label to every packet, or label all packets in
an attack interval malicious. Benign traffic, attacker-associated traffic and
unknown traffic can coexist.

Observed volume changes occur near 14:36 and 15:06 UTC. The official NTP/DNS
timetable, if provisionally shifted by four hours, does not exactly match these
changes (notably DNS's listed ending before the later burst). Attack onset,
family/activity, benign periods and recovery **ground truth remain unresolved**.
They require original endpoint/event logs and reviewed flow-to-packet matching;
volume drop alone is only candidate recovery evidence.

## Sequence feasibility and bounded development plan

The [draft sequence review](../contracts/v1/lstm-sequence-review.md) defines the
proposed **50 ms non-overlapping bins / 40-bin (two-second) history**. Sequence
stride remains separate. These are experimental inputs, not achieved latency.
Timestamp, length, IP/transport and sampled TCP-flag fields support a prototype
for volume, length, timing and source-distribution features. Full feature export
must decode all relevant packets; sparse audit samples cannot produce those
features. Use new window-specific names and a configured protected
destination/service/protocol, not the trees' completed-flow names.

Preserve telemetry-validity/decode/loss/coverage indicators separately from zero
observed traffic. Empty bins do not prove silence or benign activity; undefined
statistics need masks. Capture loss, oversized-record interpretation, direction,
source spoofing, fragment parsing and source-cardinality limits need resolution.

Recommended contiguous review intervals (UTC, end exclusive):

| Purpose (labels not established) | Interval on 2018-12-01 | Whole members needed | Their uncompressed bytes |
| --- | --- | --- | ---: |
| Early mixed/unknown context | 13:20–13:22 | `_0` | 200,000,255 |
| First burst lead-in/onset | 14:35:30–14:36:30 | `_0` through `_013` in numeric order | 2,800,003,242 |
| First burst tail / candidate recovery | 14:43:30–14:47:00 | `_0169` through `_0189` | 4,200,005,357 |
| Second burst lead-in/onset | 15:05:30–15:06:30 | `_0196` through `_0204` | 1,800,006,062 |

For one continuous first-event study, stream 14:35:30–14:47:00 across all
intervening members rather than concatenating separated clips. The archive ends
during the later active-volume region; later-event recovery is not available
in this supplied part. A longer benign-labelled lead-in is not verified.
Exact overlapping member lists, interval record counts and byte budgets are in
`analysis-summary.json`.

Assign the entire supplied rollover family one conservative session group:
`cic-pcap-encoded-20181201-part-000-249`, reserved for development/training
preparation. **Validation groups: none; test groups: none established.** Obtain
separate evidenced sessions before independent claims. If same-session
chronological engineering splits are later approved, predeclare boundaries
before overlapping sequences, keep sequences within one partition, and purge
at least two seconds plus any additional state/history. Arbitrary slices and
rollover files are not independent sessions. Fit future preprocessing on
training only. No training or sequence construction has occurred.

## Storage, checks and next step

The initial direct disk query found **19,560,529,920 bytes (18.217 GiB) free**.
Free space varies with other applications; exact start/end measurements are
saved in the inventory, capture summary and preservation checks. A PowerShell
PSDrive query returned an unavailable value, so actual storage figures use
Python's Windows-backed disk-usage query. Whole extraction needs another
**50,000,086,131 bytes** and cannot fit. The first onset subset's complete
members would need **2,800,003,242 bytes**; it fits the observed free space, but
no extraction was necessary or performed. Stream directly and write compact
bins; recheck disk immediately before any later extraction/output allocation.

Reads use 4 MiB blocks, with bounded record buffering, per-member statistics
and every-thousandth header samples; neither pandas nor Scapy loads the capture.
A measured worker peak-working-set checkpoint during the scan was
50,384,896 bytes, not a continuously monitored terminal memory peak.
All **27 ML/contract tests passed**, including three synthetic packet-parser
tests. Ruff checks cover the new audit code and evidence scripts. ZIP CRCs and
per-member SHA256 values are recorded separately from source authenticity.

Completed inspection command (new output directory required):

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/data/inspect_pcap_archive.py --input-dir data/raw/cic-ddos-2019-official/pcaps --output-dir artifacts/metrics/pcap-audit-2026-10-27
```

**Next implementation step:** add `ml/data/build_lstm_bins.py` as a read-only,
streaming ZIP-to-bin exporter with an explicit group/coverage configuration,
initially restricting output to **14:35:30–14:36:30Z**, protected IP .1,
wildcard service, and separate TCP/UDP groups pending topology review. Output
newly named bin features plus unknown validity/label masks; never synthesize
benign ground truth. Test half-open 50 ms boundaries, fragmentation, empty versus
invalid bins, rollover continuity, cardinality limits and sequence split guards
before building sequences. Obtain original attack/capture logs to approve target
labels and additional sessions to populate validation/test. Do not train yet.

## Prototype implementation completed — 2026-10-27

The bounded ZIP-to-bin exporter has now run on that one-minute interval. See
[the measured prototype report](lstm-window-prototype-report.md) and
[exact feature contract](../contracts/v1/lstm-window-prototype.md). It scanned
14 complete members, included 5,053,363 grouped records, and wrote 2,400 bins
plus 784 gap-constrained sequence indices within an 8 MiB cap. All labels and
observation coverage remain UNKNOWN; no training or data splits were created.
34 relevant tests and Ruff checks passed. The archive and frozen model hashes
remain unchanged. The next step is evidence-backed group/window labels and
capture-health review, followed by additional separately recorded sessions.
