# ADR-015: NTP mode-7 format review and selective v3.3 labels

> Historical v3.3 sample-only decision. The bounded census result and v3.4
> current label gate are recorded in [ADR-016](ADR-016-ntp-mode7-census-label-gate.md);
> this decision and its artifacts remain preserved.

Date: 2026-10-28. Status: accepted for the v3.3 reference-label pilot.

This decision supersedes ADR-013's mode-4-only compatibility gate for new
evidence. ADR-013 and its v3.2 artifact remain the historical record; no v3.2
label or output was rewritten.

## References

- [`ntpdc` documentation](https://www.ntp.org/documentation/4.2.8-series/ntpdc/):
  the utility communicates using mode 7.
- [RFC 9327](https://www.rfc-editor.org/rfc/rfc9327.html#appendix-A), Appendix
  A: Remote Facility message layout and length rules; request codes are
  implementation-specific.
- [NTP BUG 1532](https://www.ntp.org/support/securitynotice/ntpbug1532/):
  amplification is associated with specific `monlist` request codes. It does
  not map the local observed implementation/request values to that mechanism.

## Findings

The saved attack examples supplied the member and ordinal, packet tuple, source
flow row, and `CONCORDANT` flow-set decision, but retained only the first-octet
mode interpretation. Three complete member streams were read to recover those
samples. Their current hashes matched the earlier inventory and ZIP CRC checks
passed: `_0` (267,138 records), `_07` (403,352), and `_013` (403,224). No full
archive census or SYN scan was repeated.

Twelve selected minute records across bins 716, 953, and 1199 have a consistent
mode-7 response header: `R=1`, `M=1`, version 2, mode 7, `A=0`, implementation
3, request code 42, error 0, count 6, `MBZ=0`, item size 72, and 432 data bytes.
The UDP application payload is 440 bytes including the 8-byte header, and
declared IPv4/UDP lengths match the full captured records. Each sample has an
exact packet/flow tuple and a concordant source `DrDoS_NTP` flow association
under the scoped +14,400-second coordinate. The source/destination ports are
nonstandard and port 123 is absent. The More bit is set, so the samples are
non-final response fragments; the exchange sequence was not reconstructed.

The early candidate in bin 680 is a concrete false positive for the old
first-octet heuristic. Its payload begins with ASCII `OPTIONS ` (`4f 50 54 49
4f 4e 53 20`), which happens to yield mode bits 7. The parsed alleged header has
`MBZ=5`, count 3918, item size 800, and only 410 un-authenticated data bytes.
It cannot satisfy RFC 9327's mode-7 field and length rules. Both saved records
in the bin fail. The matching publisher annotation and tuple association are
retained, but the bin remains UNKNOWN; the payload is not relabelled BENIGN.

Seven deterministic source-BENIGN UDP examples were also checked. They are
outbound broadcast/mDNS-like records and do not pass the mode-7 response
shape. These do not provide a BENIGN ingress UDP comparison.

The 12 structurally consistent minute samples show plausible NTP Remote
Facility format. They do not identify request code 42 for implementation 3;
the matching daemon build/configuration is unavailable. Therefore there is no
`monlist` claim, verified attack subtype, or amplification factor. The
publisher label is the binary annotation axis; packet/flow association,
protocol-format evidence, and capture health are stored separately.

The TCP/80 contamination warning is unchanged: the scoped source contains 81
`DrDoS_NTP` TCP/80 flows and 550 associated capture records, including HTTP
GET/response examples and ordinary TCP control packets. They remain excluded
from NTP transfer and UNKNOWN.

## Decision

Apply the rule only to current bins with a saved packet witness that passes the
full mode-7 response checks and has the other evidence axes. Three minute bins
are promoted to publisher-derived ATTACK references. The early bin 680 remains
UNKNOWN with contradicted protocol-shape evidence. The other 472 v3.2 candidate
ATTACK bins remain UNKNOWN; they were not automatically restored.

The v3.3 result is 3 ATTACK, 10 BENIGN, and 5,987 UNKNOWN bins, with 13 known
current-target sequences out of 5,844 overlapping sequences. No final split or
training run was performed. Independent ground truth and capture health remain
unestablished. The v3.2 labels, source captures, and RF/XGBoost artifacts are
preserved.

A larger labeled training export is not justified yet. The minimum collection
gap is a known BENIGN inbound UDP context plus trustworthy capture-to-flow
mapping and separate session groups. To attribute implementation 3/request 42,
obtain a matching pinned daemon source/version or a short paired request/
response capture from that implementation. Such a capture can explain the
protocol code; publisher annotation or a separately verified scenario is still
needed for attack intent. Event logs are useful but not the only route to
packet/flow evidence.

See the [v3.3 report](../lstm-reference-label-pilot-v3.3-report.md) and
[contract](../../contracts/v1/lstm-reference-labels-v3.3.md).
