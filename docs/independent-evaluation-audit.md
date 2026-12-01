# Independent evaluation provenance audit — 2026-10-08

**Conclusion: no demonstrably independent labelled capture or complete window
is available locally. No independent accuracy/recall/FPR result was measured.**
The frozen candidate remains unchanged at score >= 0.06613759832355048.

## Evidence inspected

AGENTS.md, the baseline plan and ADR-006, ml/train.py and threshold_analysis.py,
raw integrity/profile reports, cleaned-audit.json, both baseline metrics reports,
the frozen selection/report, the data inventory, and contracts/live source stubs.
Current SHA256 values were recomputed read-only:

| Object | SHA256 |
| --- | --- |
| data/raw/cic-ddos-2019.csv | 5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694 |
| data/processed/cic-ddos-2019/cleaned.csv.gz | 75e998095ab8d16324ac5763e95dee864895cf5c1093391b8d1ab255f3522c2c |
| random-forest-all.joblib | 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b |

The raw hash matches raw-integrity-before.json; cleaned and model hashes match
the prior scoring audit. Inventory contains one 2,343,209,369-byte raw CSV and
one 227,888,547-byte cleaned gzip. There are no separate capture CSVs, PCAPs,
source capture manifests, or complete capture-window records. Interim JSON
files are profiles/integrity reports, not new observations. No other dataset
candidate was identified in repository inventories.

cleaned-audit.json identifies this raw CSV as its input and reports all
5,291,694 rows retained, no malformed rows, two columns removed, and documented
cell cleanup. Thus a different raw/cleaned filename does not establish new data.
This audit did not recompute full raw-to-cleaned row equality: no independent
candidate exists to screen, and recorded lineage already disqualifies treating
the cleaned derivative as new captures. No exact or approximate cross-candidate
overlap count is claimed. Future evaluation performs an explicit prior-row
fingerprint screen and still requires source-level independence review.

## Available data and prior exposure

| Partition | Rows | BENIGN | ATTACK | UTC-assigned timestamp range | Prior exposure |
| --- | ---: | ---: | ---: | --- | --- |
| train | 3704185 | 29872 | 3674313 | 2018-11-03T09:18:16.964447+00:00 to 2018-12-01T12:00:42.466936+00:00 | 326,873 sampled rows fitted model and imputer; remainder from same combined source |
| validation | 793754 | 5210 | 788544 | 2018-12-01T12:00:42.467190+00:00 to 2018-12-01T13:29:49.067292+00:00 | All rows scored; selected frozen threshold |
| test | 793755 | 947 | 792808 | 2018-12-01T13:29:49.067347+00:00 to 2018-12-01T13:39:56.463599+00:00 | All rows previously evaluated twice (baseline and frozen threshold) |

Combined binary support is 36,029 BENIGN and 5,255,665 ATTACK. Original labels:

| Original label | Rows |
| --- | ---: |
| Syn | 781676 |
| NetBIOS | 502883 |
| UDP | 386346 |
| MSSQL | 313837 |
| DrDoS_LDAP | 299947 |
| DrDoS_SSDP | 299878 |
| DrDoS_SNMP | 299506 |
| DrDoS_NetBIOS | 299401 |
| DrDoS_MSSQL | 299342 |
| TFTP | 299129 |
| DrDoS_UDP | 299022 |
| DrDoS_DNS | 298203 |
| UDP-lag | 295865 |
| DrDoS_NTP | 287212 |
| Portmap | 186960 |
| LDAP | 104153 |
| BENIGN | 36029 |
| UDPLag | 1873 |
| WebDDoS | 432 |

The 3,377,312 unsampled training-partition rows were not fitted, but are not
established independent captures/windows. Sampling is per original label across
the training partition. No source-capture ID links rows to complete capture
windows, and no record establishes an unused capture group. Do not repurpose
these rows or a new sample of validation/test rows as independent evaluation.
Original-label partition counts and sample counts are preserved in the separate
provenance JSON; source timestamps remain supplied values with UTC assigned for
ordering, not verified capture timezone.

## Missing source information and risks

Recover original capture filenames, PCAP/source hashes, capture dates and sites,
combined-export construction/sampling records, row-to-capture/window mapping,
exporter revision/configuration and direction/timeout definitions, and ground
truth provenance. Resolve why the CIC-DDoS2019-named combined file spans
2018-11-03 through 2018-12-01 and how dates/timezones were converted.
Timestamp-disjoint rows can share flow lifetime, hosts and attack campaigns;
complete capture/day overlap cannot be resolved from this file alone. Near
duplicates with altered IDs/timestamps, truncated flow prefixes and repeated
attack templates can survive exact-row checks. No independence is inferred
from filename, day boundary or absence from the fitted sample alone.

## Next action

Obtain one or more labelled complete captures/windows with documented source
lineage, unused across fitting, preprocessing, validation/threshold selection
and prior tests. Preserve their natural distribution and seek substantially
more than 947 benign flows across multiple independent windows/sites. First
recover the source exporter feature dictionary/configuration to establish all
80 feature definitions and units. Have both students review source independence
and feature parity, then run [the frozen evaluator](frozen-evaluation-input.md).
Do not download large data or run a tuning search as part of this audit.

Machine-readable output: artifacts/metrics/independent-evaluation-audit-2026-10-08/
provenance-audit.json. Existing artifacts and raw data were preserved. The
live review is [the 80-feature worksheet](../contracts/v1/offline-frozen-feature-review.md).

## Verification

20 ML/contract tests passed; Ruff lint and formatting passed for new evaluator
and tests. Fixtures verify schema/order, explicit labels, threshold ties,
missing-value parity with original CSV parsing, undefined rates, Wilson bounds,
per-capture/window reports, preserved outputs and prior-row rejection. Fixture
metrics are not project performance measurements.

## Acquisition provenance follow-up — 2026-10-08

### User-confirmed URL and accessible Kaggle metadata

The user confirms that the existing combined CSV was acquired from
[ANIKAIT JAMWAL's Kaggle dataset](https://www.kaggle.com/datasets/anikaitjamwal/cic-ddos-2019-dataset-combined).
**This is a user-confirmed acquisition URL, not proof of original capture coverage.**
No dataset payload was downloaded again. Only small metadata/HTML responses were
retrieved. The web text reader could not expose Kaggle API content, but direct
public HTTP requests succeeded:

| Evidence | Observed value on 2026-10-08 |
| --- | --- |
| [Dataset metadata API](https://www.kaggle.com/api/v1/datasets/view/anikaitjamwal/cic-ddos-2019-dataset-combined) | Dataset ID 7823689; owner/creator ANIKAIT JAMWAL; version 1 |
| Version record | Initial release, creation/last update 2025-07-08T06:06:14.277Z |
| Description | Empty; subtitle advertises a combined dataset of roughly five million rows |
| [File-list API](https://www.kaggle.com/api/v1/datasets/list/anikaitjamwal/cic-ddos-2019-dataset-combined) | One file, cicddos201950lac rows.csv, 2,343,209,369 bytes; no next page |
| File-list creation timestamp | 2025-07-08T06:07:05.735Z |
| Preparation code | Metadata kernelCount=0; no notebook/script links in description or file listing |

The listed size exactly matches the local raw CSV. The listing supplies no
file checksum, so size and user confirmation do not independently prove byte
identity/version at acquisition. Current metadata cannot establish historical
notebooks or undocumented preparation. The [Code page](https://www.kaggle.com/datasets/anikaitjamwal/cic-ddos-2019-dataset-combined/code)
returned no readable notebook list; the [kernel-list request](https://www.kaggle.com/api/v1/kernels/list?dataset=anikaitjamwal%2Fcic-ddos-2019-dataset-combined&pageSize=20)
returned HTTP 401 Unauthenticated. No preparation notebook/script was accessible
or recovered. Public search for the dataset URL, exact filename and sampling
terms found no attributable preparation source. Unrelated papers and mirrors
were not treated as this uploader's processing history.

### Local acquisition evidence

Only .gitkeep and cic-ddos-2019.csv exist under data/raw/. Repository text/file
inventory found no in-repository archive receipt, Kaggle dataset-metadata.json, downloader,
notebook, merge script or per-source manifest. The local filename differs from
Kaggle's filename; the rename/acquisition step is not recorded. Windows
Zone.Identifier metadata is absent. Local file creation time is
2026-10-06T19:07:39.783Z and modification time is 2025-07-08T04:09:16Z; these are
filesystem observations, not verified download or capture times. Existing local
records are raw-integrity-before.json, profile.json, profile-audit.json and
cleaned-audit.json. They establish integrity/cleaning lineage, not original
source CSV coverage or the Kaggle preparation process.


A targeted Downloads filename check then found **C:/Users/CypherTeQ/Downloads/archive.zip**,
264,203,618 bytes, matching the compressed size advertised by Kaggle's page
JSON-LD. It contains exactly one entry, **cicddos201950lac rows.csv**,
2,343,209,369 bytes, ZIP CRC32 acd46df7. Streaming the local archive entry
without extraction produced SHA256
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694,
**identical to the existing raw file**. Archive SHA256 is
989ad65b5c7e0ced5f151698dc826efa33d2ea7cd05b10602730821afd98551e.
Its ZIP entry timestamp is 2025-07-08 06:09:16 (ZIP timezone unspecified).

The archive's Windows origin metadata records Kaggle as referrer and the host
path https://storage.googleapis.com/kaggle-data-sets/7823689/12406091/bundle/archive.zip.
Dataset ID 7823689 agrees with the public API. Signed query parameters were
omitted from saved evidence. This **corroborates acquisition and exact local
archive-to-raw identity**, beyond size matching. It does not identify the
original source captures, prove preparation semantics, or provide an independent
remote checksum. No archive extraction or new dataset download was performed.
The raw file itself has no Zone.Identifier; origin evidence survives on the ZIP.
A project blueprint in Downloads contains only instructions to record dataset
versions, not an acquisition/source-file manifest. No other matching CIC/Kaggle
source archive/CSV was identified by this targeted filename check; browser
history and unrelated files were not searched.

A fresh read-only full raw scan recomputed SHA256
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694,
matching the earlier integrity record. No raw file was edited or moved.

### Fresh full raw counts and evidence of a cap

All **5,291,694** data rows were scanned (88 columns, zero malformed rows).
Unmodified supplied label strings total **36,029 BENIGN** and **5,255,665 ATTACK**;
all 19 original-label totals exactly match the earlier table above and saved
baseline report. This is a fresh computation over the full raw file, not just
the fitted sample, a preview, or counts copied from the cleaned report.

| Original raw label | Recomputed rows |
| --- | ---: |
| Syn | 781676 |
| NetBIOS | 502883 |
| UDP | 386346 |
| MSSQL | 313837 |
| DrDoS_LDAP | 299947 |
| DrDoS_SSDP | 299878 |
| DrDoS_SNMP | 299506 |
| DrDoS_NetBIOS | 299401 |
| DrDoS_MSSQL | 299342 |
| TFTP | 299129 |
| DrDoS_UDP | 299022 |
| DrDoS_DNS | 298203 |
| UDP-lag | 295865 |
| DrDoS_NTP | 287212 |
| Portmap | 186960 |
| LDAP | 104153 |
| BENIGN | 36029 |
| UDPLag | 1873 |
| WebDDoS | 432 |

The first 3,300,000 rows have eleven consecutive **exactly 300,000-row** blocks.
Rows below are 1-based data rows, excluding the header:

| Raw rows | Main attack label / count | BENIGN | Other attack labels |
| --- | --- | ---: | --- |
| 1–300000 | DrDoS_NetBIOS / 299401 | 599 | none |
| 300001–600000 | DrDoS_SSDP / 299878 | 122 | none |
| 600001–900000 | DrDoS_NTP / 287212 | 12788 | none |
| 900001–1200000 | TFTP / 299129 | 871 | none |
| 1200001–1500000 | UDP-lag / 295865 | 3703 | WebDDoS / 432 |
| 1500001–1800000 | DrDoS_UDP / 299022 | 978 | none |
| 1800001–2100000 | Syn / 299953 | 47 | none |
| 2100001–2400000 | DrDoS_MSSQL / 299342 | 658 | none |
| 2400001–2700000 | DrDoS_SNMP / 299506 | 494 | none |
| 2700001–3000000 | DrDoS_DNS / 298203 | 1797 | none |
| 3000001–3300000 | DrDoS_LDAP / 299947 | 53 | none |

**Confirmed observation:** near-300,000 attack totals become exactly 300,000
when each block's benign/other supplied labels are included. These blocks all
have raw date 2018-12-01, and timestamps do not decrease inside any of these
eleven blocks. Their order is NetBIOS, SSDP, NTP, TFTP, UDP-lag/WebDDoS, UDP,
Syn, MSSQL, SNMP, DNS, LDAP (with the supplied DrDoS prefixes shown above).
The file has nine adjacent timestamp regressions overall, so it is not globally
chronological. The later raw-date group has mixed/repeated labels: total Syn
781,676 consists of 299,953 on 2018-12-01 and 481,723 on 2018-11-03. Thus a
single global 300,000-per-original-label cap does not describe this file.

**Strong inference:** upstream selection/limiting at block or source-file level
is substantially better supported than coincidental per-class totals. A
300,000-row cap followed by concatenation is plausible. **Not established:**
random sampling versus first-N/prefix truncation, with/without replacement,
seed, original source filenames, filtering/deduplication order, or which
original rows/windows were omitted. The complete row count also equals
17×300,000 + 191,694; that arithmetic alone does not recover 18 source files.
Observed raw block order is not proof of source-file merge order.

The preserved Unnamed: 0 field is not a reliable global source-row key: it has
2,638,951 adjacent decreases. For DrDoS_NTP, 287,212 rows span index values
0–15,874; for DrDoS_DNS, 298,203 rows span 0–27,537. Index reuse is therefore
confirmed, but does not prove duplicate *flow rows* or resampling: chunk/index
resets and concatenated exports are other possibilities. No full-row duplicate
count or upstream deduplication claim was established in this audit.

### Raw timestamp strings and original capture documentation

All 5,291,694 raw strings match year-first YYYY-MM-DD HH:MM:SS with optional
fractional seconds. No slash-style DD/MM/YYYY or MM/DD/YYYY strings remain in
this local raw CSV. The cleaner trims cell whitespace but does not convert
Timestamp; the training code subsequently parses ISO8601. The supplied dates
were therefore already present before this repository's conversion/split.

| Literal raw date | Rows | BENIGN | ATTACK | Literal ISO interpretation | Counterfactual prior month/day swap |
| --- | ---: | ---: | ---: | --- | --- |
| 2018-12-01 | 3300000 | 22110 | 3277890 | 2018-12-01 | 2018-01-12 |
| 2018-11-03 | 1991694 | 13919 | 1977775 | 2018-11-03 | 2018-03-11 |

Example strings are 2018-12-01 11:47:08.463789 (DrDoS_NetBIOS) and
2018-11-03 10:01:48.920574 (NetBIOS). An upstream string such as 12/01/2018
could mean January 12 under day-first parsing and December 1 under month-first
parsing; 11/03/2018 could mean March 11 or November 3 respectively. **Those
slash strings are explanatory counterfactuals, not recovered source evidence.**
For the actual ISO strings, year-month-day is explicit; toggling a parser's
heuristic is not evidence of the original format. Swapping fields also leaves
2018 unchanged and cannot establish the correct capture year or timezone.

The dataset creators' [original paper, Section V and Table III](https://www.researchgate.net/publication/336953914_Developing_Realistic_Distributed_Denial_of_Service_DDoS_Attack_Dataset_and_Taxonomy)
names January 12 (training, 10:30–17:15) and March 11 (testing, 09:40–17:35).
That passage does not itself specify a numeric capture year; the release name
and publication year alone cannot repair the raw year. The raw date groups'
attack-family mixtures resemble both documented days, so a prior month/day
conversion error is plausible and neither original capture day can be presumed
unused. This does not prove exact source-day/window membership. Some local
label/time ranges also differ from the published schedules (for example raw
NTP begins at 09:17 while the published training-day NTP interval starts at
10:35), so a date swap alone cannot explain all differences. No constant time
shift, timezone, corrected date or source-day mapping is asserted.

The [official UNB description](https://www.unb.ca/cic/datasets/ddos-2019.html)
identifies CICFlowMeter-V3 and day-organized captures/labels. This narrows the
claimed exporter family for the original release, but does not pin this mirror's
exporter revision, flags, timeouts, units or processing. The official page's
first/second-day table ordering differs from its training/testing prose; the
paper's explicit training/testing schedule is the comparison used here.
The [official download portal](https://cicresearch.ca/CICDataset/CICDDoS2019/)
returned a registration form, not a source-file inventory. No form was submitted
and no source CSV/PCAP payload was acquired.

### What is still needed, and the smallest useful next acquisition

First obtain only the uploader's **small preparation script/notebook and source
manifest**, including original filenames/hashes, selected row ranges or sampling
rule/seed, row-index resets, merge/sort order, timestamp parsing and timezone,
deduplication policy, and pinned exporter revision/configuration. Ask for a
checksum/version receipt for the published CSV as well. No messages were sent
in this task. This metadata acquisition could resolve provenance without a
multi-gigabyte download; it is not a new performance evaluation.

For new **capture-independent evaluation**, do not fetch omitted rows from the
same January/March captures or another mirror and label them independent. Both
documented day families already appear in the combined file. The smallest
traffic acquisition that can responsibly be proposed now is **one new,
separately recorded labelled capture session** with a complete benign-rich
window and a controlled attack window, both unused in all fitting/selection/tests,
plus raw PCAP/label/source hashes and the compatible exporter/configuration.
Target at least several thousand benign completed flows (preferably >=5,000)
without selectively dropping attack rows; retain every flow in the chosen
predeclared complete windows and preserve their natural session distribution.
A controlled SYN window is a simple first attack scope, but that scope only
supports a narrow result, not all-family generalization. More independent
sessions/sites would still be needed to address correlated flows. Exact parity
with the frozen 80 definitions must be established before scoring; an arbitrary
modern exporter or 200 ms summaries are not silent substitutes.

If a source manifest later demonstrates a wholly unused original capture,
acquire that one complete CSV/capture window with its natural benign traffic
and supporting hashes/configuration instead. No specific original file is
currently verified unused. Historical same-capture omissions could separately
measure within-capture coverage, but not independent-capture performance.
The previously reported natural distribution means the untouched distribution
*within the available derivative*, not proof of the full source captures'
natural prevalence; the observed cap limits that interpretation.

### Reproducibility and preservation

Executed read-only full scan:

```powershell
python artifacts/metrics/provenance-investigation-2026-10-08/audit_raw.py
```

New outputs are isolated in that directory: raw-scan.json (all raw label/date
counts, positional blocks, timestamp examples and index statistics),
kaggle-metadata.json and kaggle-page-summary.json (small API/JSON-LD snapshots), investigation-summary.json
(acquisition/access/local-record evidence), local-archive.json, archive-origin.json
(sanitized local ZIP identity/origin), and preservation-check.json. The scan asserts exact agreement
with saved label totals/row count and the recorded raw SHA256. Diagnostic script
Ruff lint/format checks passed; the calendar-date construction was refactored
after the scan without changing the reported date interpretations. Cleaned-input
and frozen-model hashes were rechecked against prior records and match. No model inference,
retraining, date repair, split change or threshold selection was performed.
The frozen candidate remains score >= 0.06613759832355048; existing model,
preprocessing, reports and all original data remain preserved. Independent
acceptance remains unassessed.

## Official CSV archive header/range inspection — 2026-10-08

Only unauthenticated metadata requests and bounded denial-page reads were made.
No registration form was submitted, no ZIP/CSV payload or full archive was
downloaded, and data/raw/, the model, threshold and existing reports were not
modified. Relevant response headers and request URLs are saved separately in
artifacts/metrics/official-archive-inspection-2026-10-08/.

### Verified HTTP observations

| Requested archive endpoint | HEAD | GET with Range: bytes=0-0 | Redirects | Archive size | Remote members |
| --- | --- | --- | ---: | --- | --- |
| [CSV-01-12.zip endpoint](https://cicresearch.ca//CICDataset/CICDDoS2019/download.php?file=CSVs%2FCSV-01-12.zip) | 403 Forbidden | 403 Forbidden | 0 | Unknown | Unavailable |
| [CSV-03-11.zip endpoint](https://cicresearch.ca//CICDataset/CICDDoS2019/download.php?file=CSVs%2FCSV-03-11.zip) | 403 Forbidden | 403 Forbidden | 0 | Unknown | Unavailable |

Requests used manual redirect handling (up to eight hops), preserving the range
request across a redirect if one occurred. Both endpoints responded directly;
no Location header or redirect was observed. A subsequent bounded range-request
read confirmed the same denial text for each: **Registration required.**

Both HEAD and range responses returned these relevant headers:

```text
Content-Type: text/html; charset=UTF-8
Server: Apache/2.4.41 (Ubuntu)
Cache-Control: no-store, no-cache, must-revalidate
```

Content-Length, Content-Range, Accept-Ranges, Content-Disposition, ETag,
Last-Modified, Content-Encoding and Location were absent. Consequently no
compressed archive size is verified, and **HTTP range support is unverified**:
a denied request is not proof that the authorized archive server lacks byte
ranges. No 206 Partial Content response or bytes 0-0/total header was obtained.
No ZIP central directory could be inspected, so member names, counts,
compression methods, compressed sizes and uncompressed sizes remain unknown.
The web text reader also could not access the supplied download endpoints;
direct HTTP requests provided the observations above. No alternative path was
used to bypass registration.

### Repository-drive capacity

Read-only shutil.disk_usage on the repository path identified drive C: and
reported:

| Capacity | Bytes | GiB |
| --- | ---: | ---: |
| Total | 510923894784 | 475.83 |
| Used | 447997079552 | 417.23 |
| Free | 62926815232 | 58.61 |

Free space is a point-in-time measurement: approximately
62.93 decimal GB / 58.61 GiB.
Without verified archive and member sizes, this does not establish capacity for
both archives, their extraction, cleaned copies and temporary working space.
No storage allocation or extraction was performed.

### Smallest useful next acquisition

1. Obtain legitimate registration-enabled access and **metadata first**. Repeat
   the header/range test; if a valid 206 response and stable object size/validator
   are available, fetch a bounded tail to locate the ZIP end records and then
   the central directory (including ZIP64 records if present). This can recover
   the member inventory without fetching archive payloads. Range support must
   be tested on the actual authorized final response, not inferred from headers
   on a registration page.
2. For a minimal schema/timestamp/label-example and *positive* row-overlap
   probe, choose one listed CSV member and acquire only a bounded initial part
   of its compressed stream, if range access and compression permit it. A
   proposed initial budget is **1 MiB compressed / at most 10 MiB decompressed**,
   retaining the header and complete CSV rows. This is a proposed limit, not
   measured archive/member size. Decode from the member's beginning; arbitrary
   middle ranges of a DEFLATE stream cannot be treated as standalone CSV data.
   This probe cannot establish all labels, full timestamp coverage, counts or
   absence of overlap. Increase only if the initial probe is insufficient.
3. For full original-label totals, timestamp ranges and exhaustive row overlap
   for one source file, acquire the **smallest complete labelled CSV member
   with useful benign and attack coverage**, selected after the verified listing
   and preview. Its name/size cannot responsibly be specified from the denied
   responses. Request a single-file delivery if HTTP ranges are unavailable,
   rather than downloading both full archives. A partial member is only a
   provenance probe; do not evaluate it as a complete natural-distribution window.

Schema inspection must compare the complete saved feature list and units;
label examples and raw timestamp strings must be retained before conversion.
Compare normalized row/flow identities with the existing combined data and
record any *positive* matches. Zero matches from a prefix cannot establish
non-overlap of the whole member. Archive names do not establish capture dates,
source-year parsing or original-day/window membership. Official hosting does
not establish independence from the existing derivative, and omitted rows from
the same captures remain within-capture coverage, not independent capture data.

### Saved evidence and preservation

Separate outputs: initial-headers.json (HEAD/range chains and selected headers),
access-errors.json (bounded denial-page text), disk-space.json (read-only drive
measurement), and inspection-summary.json (verified observations, unknowns and
recommended stages). Findings concern access/provenance, not model performance.
No member inventory or archive size was guessed. The frozen threshold remains
0.06613759832355048 and no model evaluation or tuning occurred.

## Authorized registration and archive recheck — 2026-10-08

The user explicitly authorized registration with their supplied details. The official
portal accepted the submission (HTTP 200, JSON ok=true, message: "Thanks!
Registration complete. Please choose the files you want to download."). This
supersedes the earlier *access limitation*, while preserving the anonymous
403 observations above. Personal registration fields and session cookies are
not stored in the evidence or documentation.

Using the resulting in-memory session, both supplied archive URLs returned
HTTP 200 directly for HEAD and GET with `Range: bytes=0-0`; neither redirected.
Each returned `Content-Type: application/octet-stream` and an attachment
Content-Disposition naming its requested ZIP. Both omitted Content-Length,
Content-Range, Accept-Ranges, ETag, Last-Modified and Content-Encoding.
Requests used `Accept-Encoding: identity`. The range requests were **ignored**
(200 rather than 206); response bodies were cancelled immediately after
headers, without consuming or saving archive payloads. No full archive was
downloaded. This verifies that these authorized download endpoints did not
honor the tested range request; it does not establish behavior of an unknown
alternative object endpoint.

| Archive | Compressed archive bytes | Remote ZIP members / sizes | Range test |
| --- | --- | --- | --- |
| CSV-01-12.zip | Unknown | Unavailable | bytes=0-0 returned 200 |
| CSV-03-11.zip | Unknown | Unavailable | bytes=0-0 returned 200 |

Without working byte ranges, no ZIP tail or central directory was requested.
No member names, compressed/uncompressed member sizes, capture dates or exporter
configuration can be verified from these headers. The registered browse page
returned 200 but the retrieved HTML contained neither requested archive name;
this does not establish that the files are absent from the portal.

The repeat read-only repository-drive measurement reported 62927286272 bytes
free (approximately 58.61 GiB) on C:. Archive/extraction capacity remains
unassessed because archive and member sizes remain unknown.

**Smallest useful next acquisition:** request a source-file manifest and a
bounded CSV preview (header plus complete initial rows, ideally <=1 MiB) from
one official source member, including its original path, hash, exporter revision
and timestamp convention. This is sufficient for initial schema, label examples,
raw timestamp and positive-overlap checks, but not complete label coverage or
proof of non-overlap. For exhaustive totals and overlap, request the smallest
complete labelled CSV with benign and attack coverage, selected from a supplied
member inventory with sizes. A concrete smallest filename cannot yet be chosen.
The current endpoints do not enable selective ZIP-member retrieval, so acquiring
both full ZIPs is not recommended at this stage. A preview or omitted rows from
an already represented capture cannot support capture-independent evaluation.
A new evaluation still requires a demonstrably unused complete capture/window
and compatible frozen feature definitions. Archive names alone remain insufficient
to assign capture dates.

Sanitized request headers/statuses and the repeat disk measurement are saved in
`artifacts/metrics/official-archive-authorized-inspection-2026-10-08/inspection.json`.
Only new audit evidence and this documentation were written; original data,
frozen model, preprocessing, threshold and previous reports were preserved.
No model inference or performance claim was made.

## Official archive acquisition in progress — 2026-10-08

User-authorized URL: [CSV-01-12.zip](https://cicresearch.ca//CICDataset/CICDDoS2019/download.php?file=CSVs%2FCSV-01-12.zip).
Destination: data/raw/cic-ddos-2019-official/CSV-01-12.zip; transfer uses
CSV-01-12.zip.part with exclusive creation (no overwrite or append). Initial
free space was 62,914,392,064 bytes (58.59 GiB). The stream checks free space
before each chunk and refuses writes exceeding 10 GiB or leaving less than
20 GiB free. These are storage limits, not size estimates. No resumption was
attempted. A transport timeout/error also preserves the partial file.

Authorized HTTP response: 200, application/octet-stream, attachment filename
CSV-01-12.zip, no Content-Length. The initial bytes match the ZIP local-header
signature; no HTML error was observed. The complete archive size, SHA256, central
directory and CRC integrity are **pending**, not established by this signature.
The streaming worker uses bounded chunks and computes SHA256 incrementally.
It will retain the .part until complete ZIP CRC verification succeeds, then
rename without replacing an existing completed file. The completion inspector
streams verification and reads at most 10 MiB per selected preview member; it
does not extract the archive.

A preliminary local-header/prefix read (1 MiB compressed input, at most 10 MiB
decompressed, ten complete data rows reported) found 01-12/UDPLag.csv. Its
local header declares 18,393,516 compressed and 157,968,770 uncompressed bytes;
these are provisional local-header values until central-directory/CRC verification.
The CSV has 88 columns. After stripping header-edge whitespace, all 80 frozen
feature names occur in saved order; missing feature names: none. Additional
fields are Unnamed: 0, Flow ID, Source IP, Destination IP, Timestamp,
Fwd Header Length.1, SimillarHTTP and Label. The exact untrimmed header is
saved in incomplete-first-member-preview.json. No alternate feature names were
substituted. CSV metadata Capture and Window required by the independent
evaluator are absent; provenance must supply these explicitly before any evaluation.

All ten preview label examples are UDP-lag. Raw timestamp examples include
2018-12-01 13:04:45.928673 and 2018-12-01 13:04:45.929381. These are literal
strings, without conversion or date repair. Their presence in an official
archive prefix is evidence that this date spelling is not unique to the combined
Kaggle CSV; it does not resolve its relationship to documented capture days.
No full label totals, absence of BENIGN, capture date or independence is inferred
from the prefix or archive name.

Name/order agreement does not verify units, packet inclusion, directionality,
flow timeouts, missing-value conventions or exporter revision/configuration.
Those semantics remain unresolved for all 80 fields pending source evidence.
Fwd Header Length.1 requires duplicate-column handling consistent with baseline
cleaning; SimillarHTTP and index metadata are not frozen model features. No
preprocessing, split, model, threshold or existing dataset was changed.

Once verified, select the smallest complete CSV from the central directory for
a full streaming label/timestamp/overlap audit. UDPLag.csv is only a provisional
small-file candidate; it cannot be called the smallest until all members are
listed. A complete member audit must preserve all its rows and check exact
combined-data overlap plus capture/day/window provenance and near duplicates.
No independence claim or model evaluation is authorized by schema agreement alone.

New isolated evidence: artifacts/metrics/official-archive-acquisition-2026-10-08/
contains acquisition-status.json, incomplete-first-member-preview.json, and
inspect_completed.py. A successful completion adds verified-inspection.json
with the archive SHA256, complete member sizes, verified model hash/list and
bounded previews of the three smallest CSV members. Pending status is explicit;
the archive is not yet claimed acquired or verified.

### App-exit interruption check — 2026-10-08

After app exit, the in-memory download worker was absent. The preserved partial file contains 78,623,440 bytes and did not grow during a repeat check; its last write was 17:42:22 UTC (19:42:22 Africa/Johannesburg). Acquisition status is now marked interrupted rather than leaving stale downloading status. Audit and preview evidence remain saved. The partial ZIP is not integrity-verified and must not be treated as a completed archive. Since prior endpoints ignored ranges, a future transfer must restart into a fresh file while preserving this partial unless a valid 206 and matching Content-Range establish safe resumption.

### User-authorized fresh retry — 2026-10-08

User explicitly requested deletion of the unfinished first download. Deleted only CSV-01-12.zip.part (78,623,440 bytes) and retained its status as interrupted-first-attempt.json. Restarted from zero using a detached hidden Python worker (PID 2328), with no range append and the same 10 GiB transfer cap / 20 GiB free-space floor. Registration details travel through stdin and cookies remain in worker memory; neither is saved. retry-status.json records progress/failures. Successful completion automatically runs ZIP integrity verification, SHA256, member listing, bounded previews and audit update before reporting completion. Closing the chat app is intended not to terminate this detached worker; machine shutdown, sleep, network failure or external process termination can still interrupt it. Original datasets and frozen artifacts remain untouched. Worker Ruff checks passed.

### Retry transport failure — 2026-10-08

The detached worker stopped at 19:17:36 UTC (21:17:36 Africa/Johannesburg) after 187,367,428 bytes with WinError 10054: remote host forcibly closed the connection. The partial file is preserved; neither storage limit was reached. No complete ZIP, full SHA256 or central-directory integrity is claimed. No append/resumption was attempted. retry-status.json contains the terminal error.

### Exact-offset resume probe — 2026-10-08

With renewed authorized registration, requested Range: bytes=187367428- from the official CSV-01-12.zip endpoint. The server again returned HTTP 200, with no Content-Range, Content-Length, Accept-Ranges, ETag or Last-Modified. The response body was cancelled immediately without consuming/saving archive payload. Correct resumption was not confirmed; no bytes were appended and the partial remains exactly 187,367,428 bytes. A fresh transfer would be necessary through this endpoint. Sanitized evidence: official-archive-acquisition-2026-10-08/resume-probe.json. No automatic restart or deletion occurred during this probe.

### Second user-authorized fresh retry — 2026-10-08

User requested another restart and deletion of the incomplete archive. Deleted only CSV-01-12.zip.part (187367428 bytes); retained previous failure status as failed-retry-2026-10-08T191736Z.json. Launched the same detached hidden downloader from zero, PID 20788, without range append. The 10 GiB cap, 20 GiB free-space floor and completion verification remain enabled. No other raw data or frozen artifacts were changed.

### Online archive-size search — 2026-10-08

Targeted searches for CSV-01-12.zip with size, bytes, GB and numeric-size variants found no verified exact compressed byte count for the currently served archive. The official registration landing page publishes no such size, consistent with earlier missing Content-Length. A first-person third-party catalog (https://github.com/rayborg/CLD4ML) reports 3.03 GB compressed for BOTH CSV-01-12.zip and CSV-03-11.zip together, and 28.92 GB uncompressed; it has no per-archive byte manifest or checksum. This is a rounded external measurement, not verification of our response. The dataset mirror https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/tree/main/01-12 lists 22.3 GB of extracted CSVs; that is NOT the ZIP download size and does not establish byte identity. No exact ZIP size, percent complete or ETA is inferred from these external figures. Download worker and storage limits were not changed.

### Retry completed: verified official archive

SHA256: d5224f73b59f2be783b620bc7046f4bf467c1fe226cfdbc036359ab40f32930d. Archive bytes: 2330434641. All members passed ZIP CRC verification.

| Member | Compressed bytes | Uncompressed bytes |
| --- | ---: | ---: |
| 01-12/ | 0 | 0 |
| 01-12/UDPLag.csv | 18393516 | 157968770 |
| 01-12/TFTP.csv | 1104982049 | 9302011115 |
| 01-12/Syn.csv | 64087383 | 637312127 |
| 01-12/DrDoS_UDP.csv | 192070764 | 1506039371 |
| 01-12/DrDoS_SSDP.csv | 157884813 | 1252686219 |
| 01-12/DrDoS_SNMP.csv | 160993620 | 2172579815 |
| 01-12/DrDoS_NTP.csv | 117047812 | 645008606 |
| 01-12/DrDoS_NetBIOS.csv | 109398007 | 1697479829 |
| 01-12/DrDoS_MSSQL.csv | 194141881 | 1889181756 |
| 01-12/DrDoS_LDAP.csv | 60227865 | 917302277 |
| 01-12/DrDoS_DNS.csv | 151204845 | 2133307948 |

Bounded CSV previews (ten rows each, not full label totals):

- 01-12/UDPLag.csv: labels ['UDP-lag']; raw timestamp examples ['2018-12-01 13:04:45.928673', '2018-12-01 13:04:45.928913', '2018-12-01 13:04:45.928915']; missing features after trim []; additional fields ['Unnamed: 0', 'Flow ID', 'Source IP', 'Destination IP', 'Timestamp', 'Fwd Header Length.1', 'SimillarHTTP', 'Label']; saved feature order agrees: True.

- 01-12/Syn.csv: labels ['Syn']; raw timestamp examples ['2018-12-01 13:30:30.741451', '2018-12-01 13:30:30.741452', '2018-12-01 13:30:30.741501']; missing features after trim []; additional fields ['Unnamed: 0', 'Flow ID', 'Source IP', 'Destination IP', 'Timestamp', 'Fwd Header Length.1', 'SimillarHTTP', 'Label']; saved feature order agrees: True.

- 01-12/DrDoS_NTP.csv: labels ['BENIGN', 'DrDoS_NTP']; raw timestamp examples ['2018-12-01 09:17:11.183810', '2018-12-01 09:17:11.205636', '2018-12-01 09:17:12.634569']; missing features after trim []; additional fields ['Unnamed: 0', 'Flow ID', 'Source IP', 'Destination IP', 'Timestamp', 'Fwd Header Length.1', 'SimillarHTTP', 'Label']; saved feature order agrees: True.

Next complete member: 01-12/UDPLag.csv, smallest by uncompressed size. Full labels, timestamp coverage and exact/near overlap still need inspection. Preview coverage does not establish independence; units/exporter semantics remain unresolved. Existing datasets and frozen artifacts were preserved.

## Complete UDPLag member provenance audit — 2026-10-09

Read every row of 01-12/UDPLag.csv directly from the verified official
CSV-01-12.zip; no extraction, model scoring or raw-data rewriting occurred.
Member SHA256: f67708a8462509932759ffed7eb92dca0f423267609d1be38a461708d4ea5b7e.
Compressed member bytes: 18,393,516; uncompressed: 157,968,770.
The original 88-column schema has zero malformed rows.

### Complete original-label and binary counts

| Original label | Full member | First 300,000 official rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| UDP-lag | 366461 | 295865 | 70596 |
| BENIGN | 3705 | 3703 | 2 |
| WebDDoS | 439 | 432 | 7 |
| Total | 370605 | 300000 | 70605 |

Full binary counts under frozen mapping BENIGN=0, approved attack labels=1:
BENIGN 3,705; ATTACK 366,900. These are complete member counts, not preview
inferences. No performance metrics or independent acceptance results were measured.

### Raw timestamps, without repair

All 370,605 rows spell their date 2018-12-01; literal ISO parsing succeeds
for all rows, with zero timestamp regressions in file order. No timezone is
encoded or inferred. Raw ranges by original label:

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| UDP-lag | 2018-12-01 13:04:45.928673 | 2018-12-01 13:30:30.740425 |
| BENIGN | 2018-12-01 13:04:47.230702 | 2018-12-01 13:30:28.385946 |
| WebDDoS | 2018-12-01 13:04:49.318554 | 2018-12-01 13:30:30.664221 |

These strings confirm the official source member itself carries the previously
observed date spelling. They do not settle capture calendar dates, the 2018
year, timezone or upstream date interpretation relative to the capture paper.
No month/day swap was applied to either dataset or frozen split.

### Exhaustive literal overlap screen and positional follow-up

Scanned all 5,291,694 combined raw rows. Headers were stripped at their edges
and aligned explicitly; values remained literal parsed CSV strings. SHA256
fingerprints of complete ordered row arrays found **168,645** matches, all
unique in the official member. Excluding only Unnamed: 0 produced the same
count. Matched labels: UDP-lag 167,042; BENIGN 1,353; WebDDoS 250. Neither
comparison found official within-member duplicate rows. This is parsed-row
cryptographic equality, not byte equality of CSV line encoding; theoretical
hash collisions are not exhaustively ruled out. Numeric/timestamp normalization
and broader near-duplicate search were not part of this screen. Unmatched
fingerprints cannot establish unused traffic.

A separate positional comparison aligned official rows 1–300,000 with combined
data rows 1,200,001–1,500,000 (one-based, excluding the header). **All 300,000**
match on index, Flow ID, Source IP, Destination IP, Timestamp and Label, in the
same order. Their complete original-label totals agree with the table above.
168,645 rows match literally on all 88 fields; 221,562 match all values after
exact Decimal comparison removes numeric spelling differences. The remaining
78,438 rows have at least one Decimal-unequal numeric cell; across the block,
151,383 cells differ numerically and 53,935 differing strings represent equal
Decimal numbers. Differences occur in 24 numeric columns. For example:
Flow Packets/s 20.216764145164454 in the official row versus 20.21676414516445
in the combined row; Flow IAT Std 56392.745800070275 versus 56392.74580007028.
These examples are consistent with numeric serialization/rounding, but the
preparation tool, precision policy and cause of every difference remain unknown.
No assertion that all numeric changes are harmless or model-input-equivalent
is made, and no values were repaired.

The complete ordered metadata correspondence provides strong direct evidence
that **this derivative block is the first 300,000 rows of this official member**,
with some numeric representations changed. This narrows the earlier sampling
hypothesis to prefix truncation for UDPLag specifically. It does not prove the
same preparation rule for all other source files or identify the responsible
script. Source index alone was not used as identity.

### Independence decision and next action

This member is unsuitable as capture-independent evaluation data: both direct
row overlap and the ordered source prefix demonstrate prior representation.
The suffix has 70,605 rows, including only two benign flows, and remains part
of the same source member/window. Do not call this suffix independent or use
it to claim new 90% acceptance results. Numeric near-duplicates in the known
prefix further show why literal-hash nonmatches alone are insufficient. Exact
fit/validation/test membership of individual source rows was not reconstructed;
it is unnecessary to reject the complete overlapping member as independent.
Correlated flows and completed-flow exporter semantics remain unresolved.

For further source-lineage audit, inspect DrDoS_NTP.csv next (645,008,606
uncompressed bytes): its bounded preview already includes BENIGN and DrDoS_NTP,
but its full counts and overlap are unmeasured and no unused status is implied.
For independent model evaluation, the concrete need remains a demonstrably
unused complete capture/session with benign-rich traffic and verified exporter
definitions/configuration, or a source manifest proving such an unused capture.
Do not download the second ZIP or score this archive as independent by default.

### Outputs, validation and preservation

Separate evidence directory: artifacts/metrics/official-udplag-audit-2026-10-09/.
member-audit.json records full counts, timestamp ranges, full combined overlap
positions and method; prefix-comparison.json records the positional/Decimal
diagnostic; preservation-and-member-hash.json records the member and unchanged
model/cleaned hashes. audit_member.py and compare_prefix.py are reproducible
read-only diagnostic scripts. Both pass Ruff lint and formatting. Regression
checks: 20 ML/contract tests passed. The full combined SHA256 still matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; cleaned and
frozen model hashes match prior evidence. Preprocessing, feature order, threshold
0.06613759832355048, splits and prior reports were not changed.

## Complete DrDoS_NTP member provenance audit — 2026-10-09

Read all 1,217,007 data rows directly from 01-12/DrDoS_NTP.csv inside the
verified official CSV-01-12.zip. No bulk extraction, model scoring, threshold
selection or data rewriting occurred. Member compressed bytes: 117,047,812;
uncompressed bytes: 645,008,606. Member SHA256:
b4ae33b2a22975f2c4c8b0e2bfc501fee38dae274dca37d4b01010de059c9c2c.
Schema has the same 88 stripped column names as the combined CSV; zero malformed
rows. Saved previews previously verified all 80 frozen feature names in order
after header-edge trimming; definitions/units/exporter configuration remain
unverified, and Capture/Window evaluation metadata is not supplied by this CSV.

### Complete labels and raw timestamps

| Original label | Full member | First 300,000 rows | Omitted suffix |
| --- | ---: | ---: | ---: |
| DrDoS_NTP | 1202642 | 287212 | 915430 |
| BENIGN | 14365 | 12788 | 1577 |
| Total | 1217007 | 300000 | 917007 |

Full binary counts: BENIGN 14,365; ATTACK 1,202,642 under the frozen mapping.
These are full-member counts, not estimates from previews.
All 1,217,007 raw date prefixes are 2018-12-01; literal ISO parsing succeeds
for every timestamp, with zero timestamp regressions. No date conversion,
timezone assumption or upstream calendar correction was applied.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_NTP | 2018-12-01 09:17:11.183810 | 2018-12-01 10:51:39.778786 |
| BENIGN | 2018-12-01 09:17:12.634569 | 2018-12-01 10:51:33.630519 |

Official member contents confirm these literal strings, not their interpretation
as capture calendar dates. The discrepancy with published schedules/year and
exporter timezone remain unresolved. Archive names do not establish capture dates.

### Whole-combined overlap screen and prefix evidence

Scanned all 5,291,694 combined raw rows using the same literal parsed-row
SHA256 method as the UDPLag audit (matching column names/order, header-edge
trimming only; no value normalization). Found **54,271** matching unique official
rows: DrDoS_NTP 49,177 and BENIGN 5,094. Excluding only Unnamed: 0 produced the
same count. No duplicate full-row or index-excluded fingerprints exist within
this official member. Cryptographic fingerprints have the usual theoretical
collision limitation; they are not byte-for-byte CSV-line comparisons.

A separate direct positional comparison aligned official data rows 1–300,000
with combined data rows 600,001–900,000 (one-based, header excluded). **Every
row matches index, Flow ID, Source IP, Destination IP, Timestamp and Label in
order**. Prefix label totals exactly match the combined block. 54,271 rows match
all 88 fields literally; 127,122 match all values after exact Decimal comparison
removes numeric spelling differences. The remaining 172,878 rows have at least
one Decimal-unequal numeric cell. Across this block, 149,900 differing strings
represent equal Decimal numbers and 345,873 cells differ numerically, spanning
24 numeric columns. Example: Fwd Packets/s 0.39543659838478384 in the official
row versus 0.3954365983847838 in the derivative; Flow IAT Std
4053643.3624163987 versus 4053643.362416399. These examples are consistent with
serialization/rounding, but neither the processing script nor the cause or
model-input impact of every difference is verified. No data was repaired.

Together with the UDPLag finding, this establishes ordered source-prefix
correspondence for **two specific 300,000-row blocks**. It strongly supports
first-N truncation for these members, rather than random selection of their
metadata identities. It does not establish the rule for the other source files,
original merge program or numeric precision policy. Literal fingerprint
nonmatches must not be labelled unused: numeric text changes hide known reuse.
The recorded exact matches are positive evidence, not an exhaustive numeric/
near-duplicate equivalence screen.

### Independence decision and next action

Reject this complete member as capture-independent evaluation data because the
known derivative already represents its prefix/source window. The suffix contains
917,007 rows including 1,577 benign flows, but its exclusion from the derivative
does not create independent capture data. Exact fitting/validation/test membership
for individual source rows remains unreconstructed; no claim of unused windows
is justified without source capture/flow boundary evidence. Correlated flows
limit generalization, and all independent accuracy/recall/FPR acceptance claims
remain unassessed. No frozen-candidate evaluation was run.

Next provenance member: Syn.csv (637,312,127 uncompressed bytes), the smallest
remaining uninspected CSV; perform complete labels/timestamps/overlap before
drawing any coverage conclusions. Its earlier preview only showed Syn examples.
To obtain independent performance evidence, prioritize a demonstrably unused
complete labelled capture/session with benign-rich traffic and compatible pinned
exporter/configuration, or a manifest proving unused capture/window coverage.
Another same-capture suffix or mirror is not a substitute.

### Evidence and preservation

New separate directory: artifacts/metrics/official-ntp-audit-2026-10-09/.
member-audit.json contains complete labels/timestamps and all literal-match
positions; prefix-comparison.json contains the positional/Decimal diagnostic;
member-and-model-hashes.json records the member and unchanged frozen model hash.
Read-only scripts audit_member.py and compare_prefix.py reproduce the scans.
Ruff lint/format checks pass. The preceding audit's 20 ML/contract regression
tests passed; production code and those tests were unchanged during this audit.
Full combined SHA256 was rechecked and still equals
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; the frozen
model still equals 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
No cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, split, prior report or original dataset was modified.

## Complete Syn member provenance audit — 2026-10-09

Read all 1,582,681 rows of 01-12/Syn.csv directly from the verified official
CSV-01-12.zip. Compressed member bytes: 64,087,383; uncompressed: 637,312,127.
Member SHA256: 05a272a7005be14262d3929ad16877db42fc74a03032a3a5b58d0230ab08896a.
No extraction, scoring, preprocessing changes or original-data writes occurred.
The 88 stripped column names agree with the combined CSV; malformed rows: zero.
The saved preview verified all 80 frozen feature names in order after trimming
header whitespace, but units/definitions/exporter configuration remain unresolved.

### Complete labels and literal timestamps

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| Syn | 1582289 | 299953 | 1282336 |
| BENIGN | 392 | 47 | 345 |
| Total | 1582681 | 300000 | 1282681 |

Full binary counts: BENIGN 392; ATTACK 1,582,289. The entire member has fewer
benign flows than the existing 947-row benign test subset. No independent
performance, acceptance requirement or FPR interval was measured.

All 1,582,681 date strings begin 2018-12-01, with zero literal ISO parse failures
and zero timestamp regressions. No timezone or corrected calendar date is inferred.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| Syn | 2018-12-01 13:30:30.741451 | 2018-12-01 13:34:27.403143 |
| BENIGN | 2018-12-01 13:30:30.741913 | 2018-12-01 13:34:15.032966 |

These are original field strings, not a resolution of the discrepancy with
published capture dates/year or a proof of source-session boundaries.

### Overlap and prefix truncation evidence

The exhaustive scan of all 5,291,694 combined raw rows found **192,621** unique
literal complete-row fingerprint matches: Syn 192,605 and BENIGN 16. Excluding
only Unnamed: 0 gives the same count. The official member contains no duplicate
full-row or index-excluded fingerprints. Method is SHA256 of compact JSON arrays
of parsed CSV strings aligned by trimmed column names; values remain unmodified.
This is cryptographic parsed-row equality, not equality of CSV line bytes, and
theoretical hash collisions remain possible. Nonmatches do not establish unused
flows or exclude numeric/near duplicates.

Direct positional comparison aligns official rows 1–300,000 with combined data
rows 1,800,001–2,100,000 (one-based, header excluded). **All 300,000 rows match
in order on index, Flow ID, Source IP, Destination IP, Timestamp and Label.**
The prefix labels agree exactly with the combined block. 192,621 rows match all
88 fields literally; 224,060 match after exact Decimal comparison removes numeric
spelling differences. The remaining 75,940 rows have at least one Decimal-unequal
numeric cell. Across the block, 31,446 differing strings represent equal Decimal
numbers and 184,515 cells differ numerically, spanning 21 columns. Example:
Fwd Packets/s 0.16407697216915176 versus 0.1640769721691517; Idle Mean
16281982.714285715 versus 16281982.714285716. Examples are consistent with
serialization/rounding, but the cause and model-input equivalence of every
numeric change remain unverified. No repair or numeric substitution was applied.

This is the third specific source member with ordered first-300,000-row metadata
correspondence, alongside UDPLag and DrDoS_NTP. It strongly supports prefix
truncation for these three blocks, not a proven universal preparation rule.

### Independence decision and accumulated evidence

Reject the complete Syn member and its suffix as capture-independent evaluation
data. It is a represented source/window, not a new capture merely because the
full official CSV has more rows. The suffix includes only 345 benign flows.
Exact per-row fitting/validation/test membership and complete flow-window
boundaries remain unreconstructed. Correlation, unresolved exporter semantics
and numeric representation changes remain limitations. No model evaluation ran.

| Audited member | Full rows | Full benign | Represented prefix | Literal matching rows | Benign outside prefix |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDPLag.csv | 370605 | 3705 | 300000 | 168645 | 2 |
| DrDoS_NTP.csv | 1217007 | 14365 | 300000 | 54271 | 1577 |
| Syn.csv | 1582681 | 392 | 300000 | 192621 | 345 |

None is presently a suitable independent capture candidate. Additional source
audits can establish lineage but cannot turn known same-capture omissions into
independent evaluation. For continued provenance coverage, DrDoS_LDAP.csv is
the smallest remaining uninspected member by uncompressed size (917,302,277
bytes); its labels, timestamps and overlap have not yet been audited. For the
actual independent evaluation goal, prioritize original source/preparation and
exporter manifests or a new complete benign-rich labelled capture/session.
Do not substitute 200 ms windows for completed-flow feature definitions.

### Evidence and checks

Separate directory artifacts/metrics/official-syn-audit-2026-10-09/:
member-audit.json (full counts/timestamps/all matching positions),
prefix-comparison.json (positional/Decimal comparison), member-and-model-hashes.json
(member and frozen-model hashes), and two reproducible read-only diagnostic scripts.
Both scripts pass Ruff lint/format checks. Production code and tests were unchanged;
the earlier 20 ML/contract regression tests passed. The combined raw SHA256 was
rechecked and matches 5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694;
frozen model hash matches prior evidence. Saved preprocessing, all 80 features,
threshold 0.06613759832355048, splits, cleaned data and earlier reports remain
unchanged. All independent acceptance requirements remain unassessed.

## Complete DrDoS_LDAP member provenance audit — 2026-10-09

Read all 2,181,542 rows directly from 01-12/DrDoS_LDAP.csv inside the verified
official CSV-01-12.zip. Compressed member bytes: 60,227,865; uncompressed:
917,302,277. Member SHA256:
fbc836bfb01d9eb5f5a2b4aae3428d7c17f449ede5466273249a9ce6095338b0.
No bulk extraction, model inference, raw-data rewriting or threshold changes occurred.

### Complete original-label and binary counts

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_LDAP | 2179930 | 299947 | 1879983 |
| BENIGN | 1612 | 53 | 1559 |
| Total | 2181542 | 300000 | 1881542 |

Full frozen binary mapping counts: BENIGN 1,612; ATTACK 2,179,930. These are
full-member totals, not preview estimates. No accuracy, recall, FPR or independent
acceptance result was measured.

### Raw timestamps and schema

Every date prefix is 2018-12-01. All 2,181,542 timestamps parse literally as ISO
strings; zero timestamp regressions and zero malformed CSV rows. Raw ranges:

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_LDAP | 2018-12-01 11:22:40.254769 | 2018-12-01 11:32:32.915361 |
| BENIGN | 2018-12-01 11:22:40.970628 | 2018-12-01 11:32:29.693088 |

No date repair, month/day swap, capture-year assignment or timezone inference
was applied. Official-member strings do not resolve their relationship to the
published capture schedule or original capture/window boundaries.

There are 88 columns. After header-edge trimming, all 80 saved feature names
appear in the frozen order; no missing features or renamed fields beyond
header whitespace. Additional fields: Unnamed: 0, Flow ID, Source IP, Destination
IP, Timestamp, Fwd Header Length.1, SimillarHTTP and Label. Capture/Window
evaluation metadata is absent. Feature-name agreement does not verify units,
packet inclusion, direction, timeouts, missing-value conventions or exporter
revision/configuration. No alternate definitions or 200 ms summaries were substituted.

### Whole-combined overlap and ordered prefix evidence

Scanned all 5,291,694 combined raw rows. The literal parsed-row SHA256 screen
found only **134 unique complete-row matches**: DrDoS_LDAP 103; BENIGN 31.
Excluding only Unnamed: 0 gives the same count. There are no duplicate full-row
or index-excluded fingerprints within this official member. Hashes align
columns by trimmed names and preserve every value string; they compare parsed
rows, not CSV line bytes, and have theoretical collision limitations.

A separate direct positional comparison of official rows 1–300,000 against
combined data rows 3,000,001–3,300,000 (one-based, header excluded) found that
**all 300,000 match index, Flow ID, Source IP, Destination IP, Timestamp and
Label in order**. Their complete label totals agree. Thus the low literal-match
count is not evidence of independence.

134 rows match all 88 fields literally; 292,884 match after exact Decimal
comparison removes numeric spelling differences. The remaining 7,116 rows have
at least one Decimal-unequal numeric cell. Across the block, 304,832 differing
strings represent equal Decimal numbers, while 9,219 cells differ numerically.
Differences span 17 numeric columns; Flow Bytes/s text differs in 299,793 rows.
Example Decimal-unequal pairs: Flow Packets/s 399999.99999999994 versus 400000.0;
Flow Bytes/s 5.7725490196078435E7 versus 57725490.19607844. Notation and rounding
are consistent explanations for observed examples, but the preparation script,
precision policy and impact of every difference on frozen float32 inputs remain
unverified. No numeric repair or feature substitution was performed.

LDAP is the fourth member with ordered first-300,000-row metadata correspondence,
after UDPLag, NTP and SYN. This strongly supports prefix truncation for these
four specific blocks. It does not prove a universal sampling/truncation rule,
merge implementation or deduplication policy for all remaining sources.

### Independence decision and next action

Reject this complete member and its suffix as capture-independent evaluation
data. The suffix contains 1,881,542 rows including 1,559 benign flows, but remains
part of the same represented source member/window. Individual fitting/validation/
test membership and complete flow-window boundaries were not reconstructed;
no unused status is inferred from literal nonmatches or omitted rows. Numeric
format changes here demonstrate why literal hash non-overlap alone is inadequate.
Broad numeric/near-duplicate equivalence and source exporter lineage remain open.

For continued provenance coverage, DrDoS_SSDP.csv is the smallest remaining
uninspected member by uncompressed size (1,252,686,219 bytes). No label totals
or unused status are inferred for it. For independent performance evidence,
prioritize original capture/preparation/exporter manifests or a new complete,
benign-rich labelled capture/session with verified compatibility to all frozen
features. More known same-capture suffixes will not establish independence.

### Separate evidence and preservation

artifacts/metrics/official-ldap-audit-2026-10-09/ contains member-audit.json
(full counts/timestamps/literal-match positions), prefix-comparison.json
(positional/Decimal diagnostic), schema-comparison.json, member-and-model-hashes.json,
and reproducible read-only audit scripts. Ruff lint and format checks pass.
Production code/tests were unchanged; the preceding 20 ML/contract regression
tests passed. Full combined raw SHA256 again matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; frozen model
SHA256 again matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original data, cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports remain unchanged. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete DrDoS_SSDP member provenance audit — 2026-10-09

Read every row directly from 01-12/DrDoS_SSDP.csv in the verified official
CSV-01-12.zip. Member compressed size: 157,884,813 bytes; uncompressed:
1,252,686,219 bytes. Member SHA256:
0bc1a2bb6dbef3851b7a2177ef74bd801dcf592b69ef5bbe5044821e695423c1.
No bulk extraction, scoring or original-data modification occurred.

### Full labels and raw timestamps

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_SSDP | 2610611 | 299878 | 2310733 |
| BENIGN | 763 | 122 | 641 |
| Total | 2611374 | 300000 | 2311374 |

Binary counts under frozen mapping: BENIGN 763; ATTACK 2,610,611. These are
complete-member counts. Malformed rows: zero. All 2,611,374 raw date prefixes
are 2018-12-01; literal ISO parsing has zero failures and zero timestamp
regressions. No date correction or timezone assignment was applied.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_SSDP | 2018-12-01 12:23:13.663425 | 2018-12-01 12:36:57.627789 |
| BENIGN | 2018-12-01 12:23:13.728803 | 2018-12-01 12:36:53.173501 |

These original strings do not resolve published capture-date/year discrepancies
or prove flow-window boundaries. The 88-column header contains all 80 frozen
feature names in order after header-edge trimming; no features are missing.
Additional fields are Unnamed: 0, Flow ID, Source IP, Destination IP, Timestamp,
Fwd Header Length.1, SimillarHTTP and Label. Capture/Window evaluation metadata
is absent. Units, packet inclusion/direction, flow timeouts, missing-value
conventions and exporter revision/configuration remain unresolved. Header parity
is not definition parity, and no completed-flow/200 ms equivalence is assumed.

### Exhaustive overlap and positional comparison

Scanned all 5,291,694 combined rows. Literal parsed-row SHA256 matching found
**46,702** unique official rows: DrDoS_SSDP 46,654; BENIGN 48. Excluding only
Unnamed: 0 gives the same result. There are no duplicate complete-row or
index-excluded fingerprints within the official member. Header names are
trimmed/aligned; every value string remains untouched. Fingerprint equality
is cryptographic parsed-row equality, not original CSV-byte equality, and
theoretical hash collisions are not ruled out.

For this audit, the impossible-match prefilter additionally skips combined
rows whose literal timestamp lies outside the member's observed literal
minimum/maximum, as well as absent date prefixes. Exact rows necessarily share
the same timestamp string; this cannot discard a literal match. No parsed-date
repair, numeric normalization or near-duplicate search is performed in that screen.

A separate direct positional comparison aligns official rows 1–300,000 with
combined data rows 300,001–600,000 (one-based, header excluded). **Every row
matches index, Flow ID, Source IP, Destination IP, Timestamp and Label in order.**
Prefix label totals agree exactly. 46,702 rows match all 88 fields literally;
208,363 match after exact Decimal comparison removes numeric spelling differences.
The remaining 91,637 rows have at least one Decimal-unequal numeric cell. Across
the prefix, 175,898 differing strings represent equal Decimal numbers and
153,920 cells differ numerically across 23 numeric columns. Examples include
Flow Packets/s 399999.99999999994 versus 400000.0 and Flow Bytes/s
4.6166666666666664E7 versus 46166666.66666666. These are consistent with numeric
serialization/rounding, but the preparation tool, precision policy and impact
of every difference on frozen model inputs remain unverified. No repair was made.

This is the fifth specific source block with ordered first-300,000-row metadata
correspondence, after UDPLag, NTP, SYN and LDAP. It strongly supports prefix
truncation for these five members, not a verified universal preparation rule.
Literal nonmatches cannot be labelled unused rows.

### Independence decision, next action and preservation

Reject the complete SSDP member and its suffix as capture-independent evaluation
candidates. The suffix has 2,311,374 rows including only 641 benign flows and
remains part of the represented source member/window. Its exclusion from the
derivative does not establish independence. Per-row fit/validation/test usage,
source capture boundaries and broad numeric/near-duplicate equivalence remain
unresolved. No independent model metrics, FPR interval or acceptance result was
measured; correlated flows and exporter parity remain limitations.

Next provenance member by remaining uncompressed size: DrDoS_UDP.csv
(1,506,039,371 bytes). Its full labels/timestamps/overlap are not yet audited.
For actual independent evaluation, obtain original capture/preparation/exporter
manifests establishing unused complete windows or acquire a new complete
benign-rich labelled session with verified frozen-feature compatibility. Another
same-capture suffix or mirror is insufficient.

Separate evidence: artifacts/metrics/official-ssdp-audit-2026-10-09/, containing
member-audit.json, prefix-comparison.json, schema-comparison.json,
member-and-model-hashes.json and reproducible read-only diagnostic scripts.
Ruff lint/format checks pass. Production code/tests were unchanged; the preceding
20 ML/contract regression tests passed. Full combined SHA256 again matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; frozen model
hash matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original raw/cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports were not changed. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete DrDoS_UDP member provenance audit — 2026-10-09

Read all 3,136,802 rows directly from 01-12/DrDoS_UDP.csv in the verified
official CSV-01-12.zip. Member compressed size: 192,070,764 bytes; uncompressed:
1,506,039,371 bytes. Member SHA256:
85c54bf54f987586e1d8da14b76d1167baa4636755cae24e648067e5242d679a.
No extraction, model inference or original-data rewriting occurred.

### Full labels and literal timestamp coverage

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_UDP | 3134645 | 299022 | 2835623 |
| BENIGN | 2157 | 978 | 1179 |
| Total | 3136802 | 300000 | 2836802 |

Full binary counts: BENIGN 2,157; ATTACK 3,134,645. No WebDDoS label occurs
in this complete member; that label was observed and counted in UDPLag.csv.
These are complete counts, not preview inferences. Malformed rows: zero.
Every raw date prefix is 2018-12-01; literal ISO parsing succeeds for all rows,
with zero timestamp regressions. No calendar correction or timezone is inferred.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_UDP | 2018-12-01 12:36:57.628026 | 2018-12-01 13:04:45.928382 |
| BENIGN | 2018-12-01 12:37:02.186488 | 2018-12-01 13:04:43.436232 |

Original timestamp spelling does not resolve the published capture-date/year
discrepancy, timezone, capture identity or complete flow-window boundaries.
The 88-column schema includes all 80 frozen feature names in order after
header-edge trimming; missing fields: none. Additional fields are Unnamed: 0,
Flow ID, Source IP, Destination IP, Timestamp, Fwd Header Length.1, SimillarHTTP
and Label. Capture/Window evaluation metadata remains absent. Names/order do
not verify units, packet direction/inclusion, timeouts, missing-value conventions
or exporter revision/configuration. No completed-flow/window substitutions were made.

### Full combined overlap and prefix correspondence

Scanned all 5,291,694 combined raw rows. Literal parsed-row SHA256 matching
found **54,992** unique official rows: DrDoS_UDP 54,607; BENIGN 385. Excluding
only Unnamed: 0 gives the same count. No duplicate full-row or index-excluded
fingerprints occur within the official member. Headers are trimmed/aligned;
value strings remain untouched. This is parsed-row cryptographic equality,
not CSV-line byte equality, with theoretical collision limitations. The
impossible-match filter checks date prefixes and literal member timestamp
bounds, which exact rows necessarily share; no timestamp conversion is applied.

A separate positional comparison aligns official rows 1–300,000 with combined
data rows 1,500,001–1,800,000 (one-based, header excluded). **All 300,000 match
index, Flow ID, Source IP, Destination IP, Timestamp and Label in order**, with
exactly agreeing prefix label counts. 54,992 rows agree on all 88 fields literally;
197,615 agree after exact Decimal comparison removes numeric spelling differences.
The remaining 102,385 rows have at least one Decimal-unequal numeric cell. Across
the prefix, 151,127 differing strings represent equal Decimal values and
173,784 cells differ numerically across 24 columns. Examples: Packet Length
Variance 1130.1428571428567 versus 1130.1428571428569; Flow Bytes/s
12918.249105979541 versus 12918.24910597954. These examples are consistent with
serialization/rounding, but the preparation tool, precision policy and impact
of every difference on frozen model inputs remain unverified. No repair was made.

This is the sixth source block with ordered first-300,000-row metadata
correspondence, after UDPLag, NTP, SYN, LDAP and SSDP. It strongly supports
prefix truncation for these six specific blocks, not a universal rule for
remaining sources. Numeric text changes mean literal nonmatches do not establish
unused or independent rows. Broad numeric/near-duplicate equivalence is not claimed.

### Independence decision and next action

Reject this complete member and its suffix as capture-independent evaluation
candidates. The omitted suffix contains 2,836,802 rows including 1,179 benign
flows but remains part of the represented source member/window. Per-row
fit/preprocessing/validation/test usage and complete capture/window boundaries
remain unreconstructed. Correlated flows and exporter parity are unresolved.
No model performance, Wilson interval or acceptance requirement was measured.

Next provenance member by remaining uncompressed size: DrDoS_NetBIOS.csv
(1,697,479,829 bytes), whose full label/timestamp/overlap coverage is unmeasured.
For actual independent evaluation, prioritize original capture/preparation/
exporter manifests establishing unused complete windows or a new benign-rich
labelled session with verified frozen-feature compatibility. A same-capture
suffix or another mirror is insufficient.

### Separate evidence and preservation

artifacts/metrics/official-udp-audit-2026-10-09/ contains member-audit.json
(full counts/timestamps/match positions), prefix-comparison.json,
schema-comparison.json, member-and-model-hashes.json and reproducible read-only
diagnostic scripts. Ruff lint/format checks pass. Production code/tests were
unchanged; the preceding 20 ML/contract regression tests passed. The combined
raw SHA256 again matches 5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694;
frozen model hash matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original data, cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports remain unchanged. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete DrDoS_NetBIOS member provenance audit — 2026-10-09

Read all 4,094,986 rows directly from 01-12/DrDoS_NetBIOS.csv inside the
verified official CSV-01-12.zip. Compressed member: 109,398,007 bytes;
uncompressed: 1,697,479,829 bytes. Member SHA256:
b0dbf6d712a021380cade45f753531a5860d0bfd4d338b4013ea5566d968329e.
No extraction, scoring, model/threshold selection or original-data rewriting occurred.

### Full labels and raw timestamps

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_NetBIOS | 4093279 | 299401 | 3793878 |
| BENIGN | 1707 | 599 | 1108 |
| Total | 4094986 | 300000 | 3794986 |

Full binary mapping counts: BENIGN 1,707; ATTACK 4,093,279. These are complete
member totals, not preview estimates. Malformed rows: zero. All 4,094,986 raw
date prefixes are 2018-12-01; zero literal ISO parse failures or timestamp
regressions. No date repair, month/day swap or timezone assumption was applied.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_NetBIOS | 2018-12-01 11:47:08.463789 | 2018-12-01 12:00:13.902732 |
| BENIGN | 2018-12-01 11:47:08.491667 | 2018-12-01 12:00:02.611548 |

These literal strings do not resolve the published schedule/year discrepancy,
timezone or original capture/window boundaries. All 80 frozen feature names
are present in order after header-edge trimming, with 88 total columns.
Additional fields: Unnamed: 0, Flow ID, Source IP, Destination IP, Timestamp,
Fwd Header Length.1, SimillarHTTP and Label. Capture/Window metadata is absent.
Units, packet inclusion/direction, flow timeouts, missing-value conventions
and exporter revision/configuration remain unresolved; header agreement alone
is not feature-definition parity. No live architecture or deadline claim changes.

### Exhaustive overlap and ordered prefix evidence

Scanned all 5,291,694 combined raw rows. Literal parsed-row SHA256 matching
found **9,506** unique official rows: DrDoS_NetBIOS 9,279; BENIGN 227. Excluding
only Unnamed: 0 produces the same count. No duplicate complete-row or
index-excluded fingerprints occur within the official member. Headers are
trimmed/aligned, but values remain literal strings. The date-prefix and literal
member timestamp-bound prefilters discard only impossible exact matches.
Fingerprints compare parsed-row values, not CSV-line bytes, and carry theoretical
collision limitations. Broad numeric or near-duplicate equivalence is not claimed.

A separate direct positional comparison aligns official rows 1–300,000 with
combined data rows 1–300,000 (one-based, header excluded). **All 300,000 match
index, Flow ID, Source IP, Destination IP, Timestamp and Label in order**, with
identical prefix label totals. 9,506 rows match literally on all 88 fields;
284,970 agree after exact Decimal comparison removes numeric spelling differences.
The remaining 15,030 rows have at least one Decimal-unequal numeric cell. Across
the prefix, 284,162 differing strings represent equal Decimal values and 16,055
cells differ numerically across 24 columns. Flow Bytes/s text differs in 281,294
rows. Examples: Flow Bytes/s 1.9958333333333332E7 versus 19958333.33333333;
Flow Packets/s 41666.666666666664 versus 41666.66666666666. These are consistent
with serialization/rounding, but the preparation script, precision policy and
model-input impact of every numeric change remain unverified. No repair was made.

This is the seventh specific source block with ordered first-300,000-row metadata
correspondence, after UDPLag, NTP, SYN, LDAP, SSDP and UDP. It strongly supports
prefix truncation for these seven members, not a universal rule for the remaining
sources. Low literal overlap is not evidence of independence.

### Independence decision and next action

Reject this complete member and its suffix as capture-independent evaluation
data. The suffix has 3,794,986 rows including 1,108 benign flows but remains
part of the represented source member/window. Individual fitting/preprocessing/
validation/test membership and original capture/flow-window boundaries remain
unreconstructed; omissions or numeric-text nonmatches do not establish unused
captures. Correlated flows and exporter parity remain limitations. No frozen
model performance, FPR interval or independent acceptance result was measured.

Next provenance member by remaining uncompressed size: DrDoS_MSSQL.csv
(1,889,181,756 bytes), whose full counts/timestamps/overlap are not yet audited.
For independent evaluation, prioritize capture/preparation/exporter manifests
proving unused complete windows or acquire a new benign-rich labelled session
with verified frozen-feature compatibility. Another same-capture suffix or
mirror is insufficient, and completed-flow features cannot silently become
200 ms statistics.

### Evidence and preservation

Separate directory artifacts/metrics/official-netbios-audit-2026-10-09/ contains
member-audit.json, prefix-comparison.json, schema-comparison.json,
member-and-model-hashes.json and reproducible read-only diagnostic scripts.
Ruff lint/format checks pass. Production code/tests were unchanged; preceding
20 ML/contract regression tests passed. Combined raw SHA256 again matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; frozen model
hash matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original raw/cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports remain unchanged. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete DrDoS_MSSQL member provenance audit — 2026-10-09

Read all 4,524,498 rows directly from 01-12/DrDoS_MSSQL.csv inside the
verified official CSV-01-12.zip. Compressed member: 194,141,881 bytes;
uncompressed: 1,889,181,756 bytes. Member SHA256:
534ebd8bb98a571b6e0a65a65091cb22b09156fa4db82e5752a92df02ea5402b.
No extraction, inference, model/threshold selection or original-data rewriting occurred.

### Complete labels and raw timestamps

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_MSSQL | 4522492 | 299342 | 4223150 |
| BENIGN | 2006 | 658 | 1348 |
| Total | 4524498 | 300000 | 4224498 |

Binary mapping counts: BENIGN 2,006; ATTACK 4,522,492. These are full-member
counts, not preview estimates. Malformed rows: zero. Every raw date prefix
is 2018-12-01; zero literal ISO parse failures or timestamp regressions.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_MSSQL | 2018-12-01 11:32:32.915441 | 2018-12-01 11:47:08.463107 |
| BENIGN | 2018-12-01 11:32:35.074888 | 2018-12-01 11:47:08.374832 |

No date repair, month/day swap or timezone was assigned. Raw strings do not
resolve the discrepancy with published capture dates/year or prove original
capture/window boundaries. All 80 frozen feature names occur in saved order
after header-edge trimming, within an 88-column schema. Additional fields:
Unnamed: 0, Flow ID, Source IP, Destination IP, Timestamp, Fwd Header Length.1,
SimillarHTTP and Label. Capture/Window metadata is absent. Names/order do not
verify units, packet inclusion/direction, flow timeouts, missing-value handling
or exporter revision/configuration. No completed-flow/window substitution is made.

### Whole-combined overlap and positional diagnostic

Scanned all 5,291,694 combined raw rows. Literal parsed-row SHA256 matching
found **473** unique official rows: DrDoS_MSSQL 224; BENIGN 249. Excluding only
Unnamed: 0 gives the same count. The official member has no duplicate full-row
or index-excluded fingerprints. Headers are trimmed/aligned; values remain
literal strings. Date-prefix and literal member timestamp-bound filters discard
only impossible exact matches. Hashes compare parsed-row values, not CSV-line
bytes, and retain theoretical collision limitations. Broad numeric/near-duplicate
equivalence is not claimed.

A separate direct positional comparison aligns official rows 1–300,000 with
combined data rows 2,100,001–2,400,000 (one-based, header excluded). **All 300,000
match index, Flow ID, Source IP, Destination IP, Timestamp and Label in order**,
with identical prefix label totals. 473 rows match literally on all 88 fields;
288,653 agree after exact Decimal comparison removes numeric spelling differences.
The remaining 11,347 rows have at least one Decimal-unequal numeric cell. Across
the prefix, 303,304 differing strings represent equal Decimal values and 13,910
cells differ numerically across 24 columns. Flow Bytes/s text differs in 299,100
rows. Examples: Flow IAT Mean 1939.9394822533386 versus 1939.9394822533384;
Flow Packets/s 399999.99999999994 versus 400000.0. These examples are consistent
with serialization/rounding, but the preparation script, precision policy and
impact of every numeric change on frozen inputs remain unverified. No repair was made.

This is the eighth source block with ordered first-300,000-row metadata
correspondence, after UDPLag, NTP, SYN, LDAP, SSDP, UDP and NetBIOS. It strongly
supports prefix truncation for these eight specific members, not a universal
rule for remaining sources. Literal nonmatches must not be treated as unused.

### Independence decision and next action

Reject this complete member and its suffix as capture-independent evaluation
data. The suffix has 4,224,498 rows including 1,348 benign flows but remains
part of the represented source member/window. Individual fitting/preprocessing/
validation/test membership and original capture/flow-window boundaries remain
unreconstructed. Correlated flows and exporter parity remain limitations. No
model performance, FPR interval or independent acceptance result was measured.

Next provenance member by remaining uncompressed size: DrDoS_DNS.csv
(2,133,307,948 bytes). Its full labels/timestamps/overlap are not yet audited.
For independent evaluation, prioritize source/preparation/exporter manifests
proving unused complete windows or a new benign-rich labelled capture/session
with verified frozen-feature compatibility. A same-capture suffix or mirror
is insufficient. Completed-flow statistics must not silently become 200 ms features.

### Evidence and preservation

Separate directory artifacts/metrics/official-mssql-audit-2026-10-09/ contains
member-audit.json, prefix-comparison.json, schema-comparison.json,
member-and-model-hashes.json and reproducible read-only scripts. Ruff lint/format
checks pass. Production code/tests were unchanged; preceding 20 ML/contract
regression tests passed. Combined raw SHA256 again matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; frozen model
hash matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original raw/cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports remain unchanged. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete DrDoS_DNS member provenance audit — 2026-10-09

Read all 5,074,413 rows directly from 01-12/DrDoS_DNS.csv inside the verified
official CSV-01-12.zip. Compressed member: 151,204,845 bytes; uncompressed:
2,133,307,948 bytes. Member SHA256:
eee1a2cf10be29129f00930e250236c237b97d2941e8cea766006db82047df83.
No extraction, inference, threshold/model selection or original-data rewriting occurred.

### Complete labels and raw timestamp coverage

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_DNS | 5071011 | 298203 | 4772808 |
| BENIGN | 3402 | 1797 | 1605 |
| Total | 5074413 | 300000 | 4774413 |

Full frozen binary mapping counts: BENIGN 3,402; ATTACK 5,071,011. These are
complete-member totals, not preview estimates. Malformed rows: zero. Every
raw date prefix is 2018-12-01, with zero literal ISO parse failures or timestamp
regressions. No date correction or timezone assumption was applied.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_DNS | 2018-12-01 10:51:39.813448 | 2018-12-01 11:22:40.254719 |
| BENIGN | 2018-12-01 10:51:40.379825 | 2018-12-01 11:22:19.811888 |

These original strings do not resolve the published capture schedule/year
discrepancy, exporter timezone or complete capture/flow-window boundaries.
All 80 frozen feature names appear in order after header-edge trimming, in
an 88-column schema. Additional fields: Unnamed: 0, Flow ID, Source IP,
Destination IP, Timestamp, Fwd Header Length.1, SimillarHTTP and Label.
Capture/Window evaluation metadata is absent. Units, packet inclusion/direction,
timeouts, missing-value conventions and exporter revision/configuration remain
unresolved; name agreement is not definition parity. No live-window substitution
or architecture/deadline claim was made.

### Exhaustive overlap and positional prefix evidence

Scanned all 5,291,694 combined raw rows. Literal parsed-row SHA256 matching
found **6,788** unique official rows: DrDoS_DNS 6,110; BENIGN 678. Excluding
only Unnamed: 0 gives the same count. No duplicate full-row or index-excluded
fingerprints occur within this official member. Headers are trimmed/aligned;
values remain literal strings. Date-prefix and literal member timestamp-bound
filters discard only impossible exact matches. Fingerprint equality compares
parsed rows rather than CSV-line bytes and retains theoretical collision
limitations. Broad numeric/near-duplicate equivalence was not established.

A separate direct positional comparison aligns official rows 1–300,000 with
combined data rows 2,700,001–3,000,000 (one-based, header excluded). **All 300,000
match index, Flow ID, Source IP, Destination IP, Timestamp and Label in order**,
with identical prefix label totals. 6,788 rows match literally on all 88 fields;
281,142 agree after exact Decimal comparison removes numeric spelling differences.
The remaining 18,858 rows have at least one Decimal-unequal numeric cell. Across
the prefix, 296,379 differing strings represent equal Decimal values and 27,240
cells differ numerically across 24 columns. Flow Bytes/s text differs in 287,148
rows. Examples: Flow Bytes/s 1502023.5790955483 versus 1502023.5790955485;
Flow IAT Mean 242.89949748743717 versus 242.8994974874372. These examples are
consistent with serialization/rounding, but the preparation tool, precision
policy and impact of every numeric change on frozen inputs remain unverified.
No repair or substitution was made.

This is the ninth specific source block with ordered first-300,000-row metadata
correspondence, after UDPLag, NTP, SYN, LDAP, SSDP, UDP, NetBIOS and MSSQL.
It strongly supports prefix truncation for these nine members, not a universal
rule for remaining sources. Literal nonmatches do not establish unused traffic.

### Independence decision and next action

Reject this complete member and its suffix as capture-independent evaluation
data. The suffix contains 4,774,413 rows including 1,605 benign flows but remains
part of the represented source member/window. Individual fitting/preprocessing/
validation/test membership and original capture/window boundaries remain
unreconstructed. Correlated flows and exporter parity remain limitations. No
performance metric, FPR interval or independent acceptance result was measured.

Next provenance member by remaining uncompressed size: DrDoS_SNMP.csv
(2,172,579,815 bytes); TFTP.csv remains after that. Their full label/timestamp/
overlap coverage is not yet audited. For independent evaluation, prioritize
source/preparation/exporter manifests proving unused complete windows or a new
benign-rich labelled capture/session with verified frozen-feature compatibility.
Another same-capture suffix or mirror is insufficient; completed-flow statistics
cannot silently become 200 ms window features.

### Separate evidence and preservation

artifacts/metrics/official-dns-audit-2026-10-09/ contains member-audit.json,
prefix-comparison.json, schema-comparison.json, member-and-model-hashes.json
and reproducible read-only diagnostic scripts. Ruff lint/format checks pass.
Production code/tests were unchanged; preceding 20 ML/contract regression tests
passed. Full combined raw SHA256 again matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; frozen model
hash matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original raw/cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports remain unchanged. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete DrDoS_SNMP member provenance audit — 2026-10-09

Read all 5,161,377 rows directly from 01-12/DrDoS_SNMP.csv in the verified
official CSV-01-12.zip. Compressed member: 160,993,620 bytes; uncompressed:
2,172,579,815 bytes. Member SHA256:
a74a411a37fbb1a4d4acd20bb8a7e93714992e34d9fb08b3b2c5e1795c867eb7.
No extraction, model inference, threshold selection or original-data rewriting occurred.

### Full labels and raw timestamps

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| DrDoS_SNMP | 5159870 | 299506 | 4860364 |
| BENIGN | 1507 | 494 | 1013 |
| Total | 5161377 | 300000 | 4861377 |

Full binary mapping counts: BENIGN 1,507; ATTACK 5,159,870. These are complete
member totals, not preview estimates. Malformed rows: zero. All raw date prefixes
are 2018-12-01, with zero literal ISO parse failures or timestamp regressions.
No date correction, month/day swap or timezone assignment was applied.

| Label | Minimum raw timestamp | Maximum raw timestamp |
| --- | --- | --- |
| DrDoS_SNMP | 2018-12-01 12:00:13.902782 | 2018-12-01 12:23:13.663368 |
| BENIGN | 2018-12-01 12:00:14.523748 | 2018-12-01 12:23:12.976196 |

Original strings do not resolve the published schedule/year discrepancy, exporter
timezone or complete capture/flow-window boundaries. All 80 frozen feature names
occur in order after header-edge trimming, within an 88-column schema. Additional
fields: Unnamed: 0, Flow ID, Source IP, Destination IP, Timestamp, Fwd Header
Length.1, SimillarHTTP and Label. Capture/Window evaluation metadata is absent.
Units, packet inclusion/direction, timeouts, missing-value handling and exporter
revision/configuration remain unresolved. Name/order agreement does not establish
definition parity or completed-flow/200 ms equivalence.

### Exhaustive overlap and ordered prefix diagnostic

Scanned all 5,291,694 combined raw rows. Literal parsed-row SHA256 matching
found **14,823** unique official rows: DrDoS_SNMP 14,627; BENIGN 196. Excluding
only Unnamed: 0 gives the same count. No duplicate complete-row or index-excluded
fingerprints occur within this official member. Headers are trimmed/aligned;
values remain literal strings. Date-prefix and literal member timestamp-bound
filters discard only impossible exact matches. Fingerprints compare parsed-row
values, not CSV-line bytes, with theoretical collision limitations. Broad numeric/
near-duplicate equivalence is not claimed.

Separate direct positional comparison aligns official rows 1–300,000 with
combined data rows 2,400,001–2,700,000 (one-based, header excluded). **All 300,000
match index, Flow ID, Source IP, Destination IP, Timestamp and Label in order**,
with identical prefix label totals. 14,823 rows agree literally on all 88 fields;
282,372 agree after exact Decimal comparison removes numeric spelling differences.
The remaining 17,628 rows have at least one Decimal-unequal numeric cell. Across
the prefix, 272,977 differing strings represent equal Decimal values and 18,527
cells differ numerically across 24 columns. Flow Bytes/s text differs in 273,319
rows. Examples: Flow Packets/s 41666.666666666664 versus 41666.66666666666;
Flow Bytes/s 9346938.775510205 versus 9346938.775510203. These examples are
consistent with serialization/rounding, but the preparation tool, precision policy
and impact of every numeric change on frozen inputs remain unverified. No repair was made.

This is the tenth source block with ordered first-300,000-row metadata
correspondence, after UDPLag, NTP, SYN, LDAP, SSDP, UDP, NetBIOS, MSSQL and DNS.
It strongly supports prefix truncation for these ten specific members, not yet
a verified rule for TFTP or other unavailable sources. Literal nonmatches do not
establish unused traffic.

### Independence decision and next action

Reject this complete member and its suffix as capture-independent evaluation
data. Its suffix contains 4,861,377 rows including 1,013 benign flows but remains
part of the represented source member/window. Individual fitting/preprocessing/
validation/test membership and original capture/window boundaries remain
unreconstructed. Correlated flows and exporter parity remain limitations. No
performance metric, FPR interval or independent acceptance result was measured.

TFTP.csv is the only remaining member in this archive without a complete
provenance audit (9,302,011,115 uncompressed bytes). Its audit should stream
counts/timestamps and use a memory-bounded overlap method rather than retain
all member rows/fingerprints in RAM. No full labels or unused status are inferred
for it. For independent performance evidence, prioritize source/preparation/
exporter manifests proving unused complete windows or a new benign-rich labelled
capture/session with verified frozen-feature compatibility. A same-capture suffix
or mirror is insufficient.

### Evidence and preservation

Separate directory artifacts/metrics/official-snmp-audit-2026-10-09/ contains
member-audit.json, prefix-comparison.json, schema-comparison.json,
member-and-model-hashes.json and reproducible read-only scripts. Ruff lint/format
checks pass. Production code/tests were unchanged; preceding 20 ML/contract
regression tests passed. Combined raw SHA256 again matches
5e05241bb125adff00f056b765e74564aa235356a42939d2506e471b09684694; frozen model
hash matches 816e3ef0d2143c88ef8c59cfa7f17970cfae7b2e89a5684fccbba43d463e7c0b.
Original raw/cleaned data, saved preprocessing, feature order, threshold
0.06613759832355048, splits and earlier reports remain unchanged. Independent
accuracy/attack recall/benign recall/FPR requirements remain unassessed.

## Complete TFTP member and consolidated archive audit — 2026-10-09

Read every row of 01-12/TFTP.csv directly from the verified official ZIP;
no extraction or original-data rewriting occurred. Member compressed bytes:
1,104,982,049; uncompressed: 9,302,011,115. Member SHA256: b56314cca3f68c9027e9fa684c7c565df6fc5c510c87f12b1c00390364e44d7c.

| Original label | Full member | First 300,000 rows | Remaining suffix |
| --- | ---: | ---: | ---: |
| TFTP | 20082580 | 299129 | 19783451 |
| BENIGN | 25247 | 871 | 24376 |
| Total | 20107827 | 300000 | 19807827 |

Full binary counts: BENIGN 25,247; ATTACK 20,082,580. All 20,107,827 date
prefixes are 2018-12-01; zero malformed rows, literal ISO parse failures or
timestamp regressions. TFTP raw timestamps range from
2018-12-01 13:34:27.403713 to 2018-12-01 17:16:38.374659; BENIGN from
2018-12-01 13:34:28.579374 to 2018-12-01 17:16:19.388501. No correction or
timezone was applied; the capture calendar/year discrepancy remains unresolved.

All 80 frozen feature names appear in saved order after trimming header-edge
whitespace, in the same 88-column schema. Additional fields are Unnamed: 0,
Flow ID, Source IP, Destination IP, Timestamp, Fwd Header Length.1,
SimillarHTTP and Label. Capture/Window evaluation metadata is absent.
Units, packet inclusion/direction, timeouts, missing-value handling and exporter
revision/configuration remain unverified. Header agreement is not feature-definition
parity; completed-flow statistics are not interchangeable with 200 ms windows.

### Bounded full-member overlap screen and validation

All 5,291,694 combined rows were scanned, retaining 335,158 TFTP/BENIGN
candidates with an explicit 400,000-row memory cap. The complete member was
streamed; its final label vocabulary was asserted to be within those candidate
labels, so label filtering cannot hide an exact match. Candidate identity uses
Flow ID, source/destination IP, literal Timestamp and Label, then full parsed-row
SHA256 comparison with and without Unnamed: 0. Headers are trimmed/aligned;
values remain literal strings. Fingerprints have theoretical collision limitations
and compare parsed rows rather than CSV-line bytes. No numeric/near-duplicate
non-overlap claim is made.

Exactly 300,000 official rows matched candidate metadata. Found 197,197 unique
literal complete-row matches, unchanged when index is excluded: TFTP 196,864;
BENIGN 333. Matched official-row multiplicities are also 197,197. Unlike the
smaller-member audits, a global within-TFTP duplicate screen was not performed;
only candidate overlap multiplicities were checked. No global duplicate-free
claim applies to this member.

The bounded method was independently replayed on the complete NTP member:
all 17 compared count/timestamp/overlap/range fields agree with the prior
exhaustive audit. Evidence: candidate-screen-validation.json and validation-ntp/.
The initial tool kernel timeout stopped the first workers; scans were restarted
as hidden background processes after authorized escalation because the sandbox
helper failed. The completed prefix output was preserved. No partial result was
reported as complete.

Direct prefix comparison aligns official rows 1–300,000 with combined data
rows 900,001–1,200,000 (one-based, header excluded). All 300,000 match index,
Flow ID, source/destination IP, Timestamp and Label in order, with identical
label totals. 197,197 rows match all 88 fields literally; 229,699 agree after
exact Decimal comparison removes numeric spelling differences. The other
70,301 rows contain at least one Decimal-unequal numeric cell. Across the prefix,
33,966 differing strings represent equal Decimal values and 121,218 cells
differ numerically across 24 columns. Example: Flow Packets/s
0.33777404875227957 versus 0.3377740487522795. Serialization/rounding is consistent
with examples, but the preparation tool, precision policy and impact of every
change on frozen model inputs remain unresolved. No repair was applied.

### Consolidated complete archive findings

The eleven CSV members contain **50,063,112 rows**: **56,863
BENIGN** and **50,006,249 ATTACK**, with 13 original labels (BENIGN,
ten other attack names plus UDP-lag and WebDDoS). The saved summary contains the
precise vocabulary/counts; archive names are not used to assign capture dates.
Every audited member has a complete ordered 300,000-row metadata correspondence.
The combined file's first 3,300,000 rows therefore correspond to the first
300,000 rows of each member in this verified source-block merge order:

| Combined source block | Full rows | Full benign | Prefix benign | Literal matching rows |
| --- | ---: | ---: | ---: | ---: |
| 01-12/DrDoS_NetBIOS.csv | 4094986 | 1707 | 599 | 9506 |
| 01-12/DrDoS_SSDP.csv | 2611374 | 763 | 122 | 46702 |
| 01-12/DrDoS_NTP.csv | 1217007 | 14365 | 12788 | 54271 |
| 01-12/TFTP.csv | 20107827 | 25247 | 871 | 197197 |
| 01-12/UDPLag.csv | 370605 | 3705 | 3703 | 168645 |
| 01-12/DrDoS_UDP.csv | 3136802 | 2157 | 978 | 54992 |
| 01-12/Syn.csv | 1582681 | 392 | 47 | 192621 |
| 01-12/DrDoS_MSSQL.csv | 4524498 | 2006 | 658 | 473 |
| 01-12/DrDoS_SNMP.csv | 5161377 | 1507 | 494 | 14823 |
| 01-12/DrDoS_DNS.csv | 5074413 | 3402 | 1797 | 6788 |
| 01-12/DrDoS_LDAP.csv | 2181542 | 1612 | 53 | 134 |

This block order differs from ZIP member order and is not chronological or
alphabetical. The preparation program is still unknown, but ordered metadata
correspondence establishes first-N source selection for all eleven represented
blocks, with numeric representations changed in some cells. It is not proof
of an original capture date, pinned exporter, deduplication implementation or
preparation lineage for the unacquired second archive/day family.

The represented prefixes contain 22,110 benign
rows; omitted suffixes contain 34,753. The derivative
therefore changes source label prevalence. These full-source and prefix counts
are descriptive, not independent performance evidence or proof of the original
traffic generator's complete natural prevalence.

### Independence decision and concrete next step

No complete member in this archive is established capture-independent. Reject
all eleven members and their same-source omitted suffixes as independent capture
evaluation candidates. TFTP alone has 24,376 benign suffix flows, but their
omission does not make a new capture. Exact per-row fitting/preprocessing/
validation/test membership and complete capture/window boundaries are not
reconstructed. Literal nonmatches also hide known reuse through numeric text
changes; correlated flows and broader numeric/near duplicates remain limitations.

Archive member provenance inspection is now complete. The next concrete action
for independent evaluation is to obtain a source/preparation/exporter manifest
proving a complete capture/window unused across all fitting, preprocessing,
selection and prior testing, or acquire a new complete benign-rich labelled
session with compatible pinned exporter definitions/configuration and preserved
PCAP/ground-truth hashes. Do not download the second archive by default or call
another mirror independent. Only after that review should the frozen pipeline
be scored once at score >= 0.06613759832355048, without tuning. No accuracy,
attack/benign recall, FPR interval or independent acceptance result was measured.

### Evidence and preservation

Separate TFTP evidence: artifacts/metrics/official-tftp-audit-2026-10-09/.
Consolidated per-member labels, counts, ranges, hashes and combined block order:
artifacts/metrics/official-archive-summary-2026-10-09/summary.json. The new method's
NTP replay validation passes. Full combined raw and frozen model hashes match
prior evidence; the cleaned SHA256 was rechecked and matches. Scripts pass Ruff
lint/format checks. Production code/tests are unchanged; the earlier 20 ML/contract
regression tests passed. All original data, model, preprocessing, feature order,
threshold, splits and earlier reports remain unchanged.

Final archive-audit verification: Ruff lint passed and all five scripts are formatted; the bounded candidate screen agrees with the exhaustive NTP reference on all 17 compared fields. ML/contract regression tests: 20 passed on a fresh repository-local pytest temp directory. The first attempt had four setup errors from denied access to the old system pytest temp directory (16 tests passed); no production fix was needed. Evidence: official-tftp-audit-2026-10-09/final-validation.json.


### Next acquisition protocol prepared — 2026-10-09

See [independent-capture-plan.md](independent-capture-plan.md) for the smallest next acquisition: source/preparation/exporter provenance first, followed by one genuinely unused compatible complete labelled session or a newly captured controlled lab session. The repository exporter is a scaffold and the shared feature manifest remains empty/draft; no new capture or independent evaluation was performed. Missing operational inputs are the unused source location and lineage, or authorized lab hosts/interfaces and scenarios. Historical exporter revision/configuration and complete-flow feature parity remain unresolved. The frozen pipeline and all existing data/reports are unchanged.

### Official packet archive development audit — 2026-10-27

The newly supplied `pcaps/PCAP-01-12_0-0249.zip` is 7,882,529,451 bytes,
SHA256 `e7a59b0e24a366d87982345e9a4197bf45061c89b83a8300dd7ddfbe7e63471e`.
All 250 extensionless PCAP members passed full streaming record inspection and
ZIP CRC verification without extraction. They contain 87,534,461 records with
encoded epoch timestamps from 2018-12-01 13:17:10.711517Z through
15:08:58.669878Z. Total uncompressed size is 50,000,086,131 bytes; available
space is only about 18 GiB. Sanitized acquisition metadata corroborates the CIC
download endpoint; no source-side checksum manifest was supplied.

A bounded comparison found 439 official NTP CSV rows matching directional
packet tuples and exact start timestamps after adding four hours to the naive
CSV clock. This strengthens shared-source evidence with the already-reused NTP
CSV prefix. Encoded PCAP date/UTC instants are verified; the capture's named
timezone/clock accuracy and published-calendar discrepancies remain unresolved.
Keep tree datasets/splits unchanged and do not call this independent evaluation.
Some matching early TCP/HTTP flows carry DrDoS_NTP labels, so neither a
pre-timetable interval nor an entire labelled interval establishes packet ground
truth. Original logs remain absent.

Treat the supplied rollover family as one partial recording group for LSTM
development; no independent validation/test sessions are established. See
[the LSTM data report](lstm-data-report.md) and
[draft sequence review](../contracts/v1/lstm-sequence-review.md) for fields,
validity/label gaps, contiguous interval recommendations and storage budgets.
Separate evidence: `artifacts/metrics/pcap-audit-2026-10-27/`. Archive/model hashes
match preserved values; 27 relevant tests and new-code Ruff checks passed.
No extraction, training, replay or live architecture changes were performed.
