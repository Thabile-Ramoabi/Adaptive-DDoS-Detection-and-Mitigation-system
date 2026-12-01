# Reference-derived current-bin labels v3.3

> Historical contract for the selective sample review. The v3.4 census gate
> supersedes it for new labels; v3.3 records remain unchanged. See
> [v3.4 contract](lstm-reference-labels-v3.4.md) and
> [ADR-016](../../docs/decisions/ADR-016-ntp-mode7-census-label-gate.md).

This contract supersedes the mode-4-only ATTACK compatibility gate in v3.2 for
new v3.3 decisions. The v3.2 output remains immutable and its historical labels
are not rewritten. These labels remain publisher-reference labels, not
independently verified ground truth.

## Evidence axes

Store the following separately; one axis cannot substitute for another:

- **Publisher binary annotation:** the source flow's BENIGN or attack label.
  Preserve attack-family text as publisher metadata; do not treat an
  unverified family as a verified mechanism.
- **Packet/flow association:** protocol, addresses, ports, direction, tuple
  equality, flow-set quality, time-coordinate hypothesis, and any membership
  ambiguity.
- **Protocol/mechanism evidence:** parsed wire fields and whether the packet is
  standard NTP mode 4, a plausible NTP Remote Facility mode-7 message, another
  UDP payload, malformed, or unresolved.
- **Capture health:** a separate value. CRC, timestamp continuity, and flow-set
  agreement do not establish complete observation. Keep UNKNOWN unless there
  is separate collection-health evidence.

## NTP packet compatibility

Mode 4 is not required when a complete, structurally plausible mode-7 response
is present. Conversely, a mode value, source flow annotation, destination port,
or filename alone never establishes an attack.

For standard server mode 4, require a complete captured UDP datagram to the
protected group, IPv4/UDP length consistency, NTP version 1–4, mode 4, and the
48-byte base NTP message length. Keep the UDP ports as evidence and record when
port 123 is absent.

For mode 7, parse the full 8-byte RFC 9327 Appendix A header after UDP:

- Response `R` and More `M` bits;
- version, mode, authentication bit, and sequence number;
- implementation and request code;
- error, count, reserved `MBZ`, and item-size fields;
- declared UDP/IP/captured lengths and the data-length relationship.

The format checks include mode 7, version 1–4, `MBZ=0`, count and item size in
the RFC range 0–500, no unsupported implementation sentinel, valid listed
error code, consistent IPv4 and UDP lengths, and sufficient data for
`Count × Size`. Unauthenticated requests have exactly 40 data bytes;
unauthenticated responses have 0–500 data bytes. If the authentication bit is
set and the implementation-specific trailer length cannot be established,
protocol evidence remains unresolved. A mode-7 request is a valid packet shape
but is not a reflection-response witness. A response with a nonzero error does
not support a successful-operation witness.

The request-code meaning is implementation-specific. Do not map a code to
`monlist`, infer an attack mechanism, or calculate an amplification factor
without the matching pinned daemon implementation and request-side evidence.
Nonstandard ports are reported but are not a substitute for packet parsing or
a hard rejection by themselves.

## Reference ATTACK and BENIGN rules

**ATTACK** is a publisher-derived binary reference label for the current
half-open 50 ms bin. It requires all of:

1. source-flow binary annotation `DrDoS_NTP`;
2. exact packet/flow tuple association with saved `CONCORDANT` flow-set
   evidence, under an explicitly scoped time mapping;
3. inbound direction to the configured protected destination; and
4. a plausible complete NTP mode-4 packet shape, or a plausible successful
   mode-7 response shape under the checks above.

The label means the packet evidence is compatible with the publisher's binary
ATTACK annotation. It does not prove independent malicious intent, a specific
attack subtype, or complete observation. Other records in that bin stay
reported as unresolved unless separately reviewed.

**BENIGN** retains the v3.2 requirement: a nonempty bin whose complete observed
protected-group traffic is accounted for by concordant source-BENIGN
associations, with no conflicting annotations or relevant unresolved records.
An empty bin is UNKNOWN.

**UNKNOWN** covers insufficient or conflicting evidence, an unsupported or
malformed packet shape, a mode-7 request where a response is needed, an error
response, incomplete capture/flow evidence, and candidate bins not yet
packet-reviewed. A contradicted source attack annotation stays UNKNOWN; it does
not become BENIGN.

## Known exclusions and partitioning

Keep the TCP/80 `DrDoS_NTP` annotation-contamination warning explicit. The
scoped evidence includes TCP/80 flows and HTTP request/response examples;
these are excluded from NTP attack transfer and remain UNKNOWN.

Keep raw timestamps unchanged. The +14,400-second correspondence is limited to
the audited intervals and is not a universal timezone/date correction.
Preserve capture-edge/gap uncertainty. Do not infer labels from traffic volume,
filenames, schedules, model predictions, or prior bins. Overlapping sequences
are correlated; reserve complete sessions/capture groups before final splits.

See the [v3.3 report](../../docs/lstm-reference-label-pilot-v3.3-report.md),
[ADR-015](../../docs/decisions/ADR-015-ntp-mode7-format-review.md), and the
preserved [v3.2 contract](lstm-reference-labels-v3.2.md).
