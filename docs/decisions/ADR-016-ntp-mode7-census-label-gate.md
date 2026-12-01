# ADR-016: NTP mode-7 census and direct packet-flow label gate

Date: 2026-10-28. Status: accepted for the v3.4 publisher-reference pilot.

## Context

ADR-013 downgraded 476 candidate bins because mode 7 was only retained as a
first-octet mode-bit observation. ADR-015 reviewed representative payloads and
confirmed that a complete RFC 9327 mode-7 message can be structurally
plausible, but its three positive bins and one early counterexample did not
resolve the other candidate bins. The v3.2 and v3.3 outputs remain preserved.

## Decision

Mode 7 must not be rejected solely because it is not mode 4. Neither mode
alone proves attack activity. Separate publisher annotation, packet/flow
association, protocol/mechanism evidence, and capture-health uncertainty.

Run one bounded census over the already selected intervals. The census reads
the 14 PCAP members identified by the saved inventory and the already audited
`01-12/DrDoS_NTP.csv` member. For a new v3.4 ATTACK label, require a current-bin
inbound full-shape mode-4 or successful mode-7 response, exact packet/source
flow tuple and scoped-time association, no conflicting binary candidate for
that witness packet, and a complete concordant source-flow packet set. Other
unmatched and ambiguous records remain recorded and do not erase an unrelated
supported witness.

The +14,400-second source/capture coordinate remains scoped to the two saved
intervals and is not a timezone correction. `DrDoS_NTP` remains the publisher's
binary annotation, not independent ground truth. Do not infer `monlist`, a
specific implementation request meaning, or amplification from the observed
victim-side packets. Capture health remains UNKNOWN.

The TCP/80 `DrDoS_NTP` contamination warning remains explicit. Its flows and
records are not restored as NTP labels. Preserve ADR-014's SYN finding; no
failed SYN scan is repeated. The +4-hour location for expected SYN traffic
remains a hypothesis outside this archive's verified range.

## Evidence and outcome

The full selected-interval census scanned 5,508,153 capture records in 14
members, with member SHA256 and ZIP CRC verification, no timestamp reversals,
and matching prior per-bin UDP record totals. It streamed 1,217,007 NTP flow
rows and verified the saved member SHA256 and ZIP CRC. Of 476 candidate
publisher ATTACK bins, 475 had a direct compatible packet-flow witness with a
concordant complete flow set. The early bin 680 `OPTIONS `-like counterexample
has two malformed mode-7-like packets; it remains UNKNOWN.

v3.4 contains 475 ATTACK, 10 unchanged BENIGN, and 5,515 UNKNOWN bins. Its
5,844 overlapping sequences have 485 known current-bin targets. No training or
split assignment was performed. See the [v3.4 report](../lstm-reference-label-pilot-v3.4-report.md)
and [contract](../../contracts/v1/lstm-reference-labels-v3.4.md).

## Consequences and next step

A larger same-session publisher-reference export around the mode-7 activity is
justified for onset, bursts, and recovery analysis. It is not sufficient for
independent evaluation or a broad supervised detector: all ATTACK bins are
from one UDP-ingress context, existing BENIGN UDP bins are outbound, and a
separate session is needed before claiming capture independence. The smallest
additional useful collection is a known benign UDP-ingress session to the
protected service with its capture clock and packet/flow mapping recorded.
No event log is the only acceptable evidence route.
