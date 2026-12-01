# ADR-007: Frozen independent evaluation and live compatibility review

Status: Accepted for evaluation tooling; independent data and live parity pending.

## Decision

Preserve the all-feature saved model and fitted preprocessing by SHA256
816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b,
retain its 80-feature order, and predict ATTACK at score >=
0.06613759832355048. No retraining, recalibration or new threshold selection.
Report each 90% accuracy/attack-recall/benign-recall target and FPR <=1%
separately. Undefined class rates are not passes.

The 2026-10-08 inventory provides no demonstrably independent labelled capture
or complete window. Raw and cleaned hashes match prior lineage. Do not relabel
unsampled training rows or prior test samples as independent. No new performance
claim is made. Recover original source capture/exporter/date/label provenance and
obtain new complete labelled captures before evaluation.

Require a provenance manifest, exact schema, explicit label vocabulary, saved
feature order and prior-row fingerprint screening in ml/evaluate_frozen.py.
Manifest review and zero row matches are necessary safeguards, not proof of
campaign independence. Report per-capture/window metrics and FPR Wilson intervals
with correlated-flow limitations. Preserve previous outputs; use a new directory.

Keep the live contract manifest unchanged. Draft all 80 feature questions in
contracts/v1/offline-frozen-feature-review.md. Existing XDP/exporter code is
scaffolding; original exporter formulas/units are unverified. Window-prefix
statistics are not equivalent to completed-flow statistics. Tier 2 A/B detect
and publish, Tier 3 C/D/E enforce without inference, and Tier 1 remains the ISP
blackhole boundary. No live deadline is demonstrated.

## Evidence and next step

See [provenance audit](../independent-evaluation-audit.md), [input requirements](../frozen-evaluation-input.md)
and [baseline plan](../ml-baseline-plan.md). Both students review shared feature
semantics and integration. Seeiso owns ML evaluation; Thabile owns packet and
userspace observations. First recover source lineage/exporter definitions, then
obtain independent complete captures with more benign traffic and evaluate once.

Validation: 20 ML/contract tests passed; Ruff lint and formatting passed.
These software fixtures provide no independent performance evidence.

## Provenance follow-up: 2026-10-08

The user confirms acquisition from
https://www.kaggle.com/datasets/anikaitjamwal/cic-ddos-2019-dataset-combined;
this establishes the acquisition URL, not original capture coverage. Public
metadata reports version 1 and one size-matching CSV but no preparation script
or source manifest. A fresh full raw scan matches all 5,291,694 rows/19 labels
and the recorded raw SHA256. Eleven leading blocks contain exactly 300,000 rows
each including benign traffic, strongly supporting upstream block/file limiting;
selection and deduplication rules remain unknown. Raw timestamps are already
year-first 2018-12-01/2018-11-03 strings. A prior month/day swap is plausible
against the paper's January 12/March 11 schedule, but year, timezone and exact
source coverage remain unresolved. No date correction or split/model change
is authorized by this evidence. Obtain preparation metadata first; then a new
complete capture/session or a manifest-verified unused capture, not same-capture
omitted rows or another mirror. Full evidence links and limitations are in the
[provenance audit](../independent-evaluation-audit.md).

A targeted Downloads check additionally recovered the local original archive.
Its single CSV entry has the exact SHA256 of data/raw/cic-ddos-2019.csv; sanitized
Windows origin metadata links the archive to Kaggle dataset ID 7823689. This
corroborates acquisition while leaving original capture coverage unverified.
The archive was read without extraction or modification.

Official archive inspection on 2026-10-08: both supplied download.php endpoints
returned HTTP 403 Registration required for HEAD and one-byte range probes.
Archive sizes/member inventories and authorized range support remain unknown.
Drive C: had 58.61 GiB free. Defer payload acquisition until legitimate access
and measured sizes are available; obtain directory metadata, then a bounded
member preview or the smallest useful complete CSV, not both full archives.
No capture dates or independence were inferred from archive names. See the
[provenance audit](../independent-evaluation-audit.md) for request evidence.

### 2026-10-08 official archive acquisition

The user authorized only CSV-01-12.zip acquisition to a separate raw subdirectory, with a 10 GiB transfer cap and 20 GiB free-space floor. Stream to an exclusive .part, never append an unverified response, and rename only after full ZIP integrity verification. Schema previews are provenance evidence, not independent evaluation. See docs/independent-evaluation-audit.md for status and limitations. Existing data and frozen candidate remain unchanged.

### 2026-10-09 official UDPLag independence rejection

Reject the complete official UDPLag member and its omitted suffix as capture-independent evaluation candidates. The full audit found 168,645 literal row matches and complete ordered metadata correspondence between the combined 300,000-row block and the official prefix. Numeric serialization differences prevent treating literal nonmatches as independent rows. Preserve all data and the frozen candidate; continue source-lineage investigation or obtain a demonstrably unused complete capture. See the provenance audit for counts, timestamps and evidence.

### 2026-10-09 official NTP independence rejection

The full NTP audit confirms literal overlap and ordered 300,000-row source-prefix correspondence. Reject this member and its same-source suffix as capture-independent evaluation candidates. Two audited source blocks now support prefix truncation, while exporter lineage, remaining capture coverage and numeric preparation remain unresolved. Preserve the frozen candidate and obtain demonstrably unused complete capture evidence before evaluation.

### 2026-10-09 official SYN independence rejection

The full Syn audit confirms complete ordered 300,000-row source-prefix metadata correspondence and 192,621 literal row matches. Reject this member and its same-source suffix as capture-independent evaluation data. Three source blocks now support prefix truncation; remaining coverage and exporter/numeric preparation remain unresolved. Independent evaluation still needs demonstrably unused complete capture data and frozen-feature parity.

### 2026-10-09 official LDAP independence rejection

Reject the complete LDAP member and same-source suffix as capture-independent candidates. Ordered metadata correspondence confirms reuse of its first 300,000 rows despite only 134 literal complete-row matches; numeric notation/rounding demonstrates the limits of literal non-overlap. Four source blocks now support prefix truncation. Preserve the frozen candidate and require unused complete-capture and exporter evidence before independent evaluation.

### 2026-10-09 official SSDP independence rejection

Reject the complete SSDP member and same-source suffix as capture-independent candidates. Its ordered 300,000-row metadata correspondence and 46,702 literal matches confirm source reuse, with numeric representation changes obscuring further literal overlap. Five source blocks now support prefix truncation; source/window/exporter evidence remains necessary before independent evaluation. Preserve the frozen candidate.

### 2026-10-09 official UDP independence rejection

Reject the complete UDP member and same-source suffix as capture-independent candidates. Its ordered 300,000-row metadata correspondence and 54,992 literal matches confirm source reuse; numeric representation differences obscure further literal overlap. Six source blocks now support prefix truncation. Preserve the frozen candidate and require unused complete-capture plus exporter evidence before independent evaluation.

### 2026-10-09 official NetBIOS independence rejection

Reject the complete NetBIOS member and same-source suffix as capture-independent candidates. Ordered correspondence confirms reuse of its 300,000-row prefix despite only 9,506 literal matches; numeric text differences hide further overlap. Seven source blocks now support prefix truncation. Preserve the frozen candidate and require unused complete-capture plus exporter evidence before independent evaluation.

### 2026-10-09 official MSSQL independence rejection

Reject the complete MSSQL member and same-source suffix as capture-independent candidates. Ordered correspondence confirms reuse of its first 300,000 rows despite only 473 literal matches; numeric text changes hide substantial overlap. Eight source blocks now support prefix truncation. Preserve the frozen candidate and require unused complete-capture plus exporter evidence before independent evaluation.

### 2026-10-09 official DNS independence rejection

Reject the complete DNS member and same-source suffix as capture-independent candidates. Ordered correspondence confirms reuse of its first 300,000 rows despite only 6,788 literal matches; numeric text changes hide additional overlap. Nine source blocks now support prefix truncation. Preserve the frozen candidate and require unused complete-capture plus exporter evidence before independent evaluation.

### 2026-10-09 official SNMP independence rejection

Reject the complete SNMP member and same-source suffix as capture-independent candidates. Ordered correspondence confirms reuse of its first 300,000 rows despite only 14,823 literal matches; numeric text changes hide additional overlap. Ten source blocks now support prefix truncation. Preserve the frozen candidate and require unused complete-capture plus exporter evidence before independent evaluation.

### 2026-10-09 complete first archive independence rejection

All eleven source members have ordered first-300,000-row metadata correspondence with the combined dataset. Reject complete members and same-source suffixes as capture-independent evaluation candidates. The TFTP suffix adds 24,376 benign flows but does not create a new capture. Stop using additional same-source rows as a route to an independent claim; obtain source/window/exporter evidence of genuinely unused complete captures or a new labelled session. Preserve the frozen candidate and score only after provenance/parity review. The second archive was not downloaded.
