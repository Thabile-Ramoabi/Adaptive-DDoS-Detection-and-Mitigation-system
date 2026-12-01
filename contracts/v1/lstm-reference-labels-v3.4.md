# Reference-derived current-bin labels v3.4

This contract governs new v3.4 current-bin labels. The v3.2 and v3.3 labels
and outputs remain preserved as historical stages. The labels are publisher
reference annotations, not independently verified ground truth.

## Evidence axes

Keep these fields separate:

- **Publisher binary annotation:** original source flow label and its binary
  mapping. Keep family text such as `DrDoS_NTP` as publisher metadata.
- **Packet/flow association:** tuple, direction, candidate flow rows,
  tuple/time membership, complete flow-set count/direction/start/end result,
  and membership ambiguity.
- **Protocol/mechanism evidence:** parsed packet fields and protocol-shape
  result. A plausible NTP format does not itself establish malicious intent
  or an attack subtype.
- **Capture health:** UNKNOWN unless separate evidence establishes coverage.
  ZIP CRC and flow concordance are not capture-health proof.

## Current-bin ATTACK rule

The target is attack activity directed at the configured protected group in the
current half-open 50 ms bin. Prior bins in the sequence history do not label
the current bin.

Label a candidate bin **ATTACK** only when at least one inbound packet:

1. has a complete, supported NTP mode-4 packet shape or a successful RFC 9327
   mode-7 response shape;
2. matches a source flow by exact transport tuple and timestamp under the
   explicitly scoped time coordinate;
3. has only attack-binary candidate source flows for that packet, with at
   least one candidate annotated `DrDoS_NTP`; and
4. is associated with a `DrDoS_NTP` flow whose complete observed flow set has
   concordant packet counts, forward/reverse direction counts, first packet
   time, and last packet time across the scanned members.

Other unmatched, malformed, or ambiguous records in the bin remain reported;
they do not cancel a separate supported positive witness. If candidate flows
for the witness packet disagree in binary label, that packet is not a witness.
The evidence does not prove independent malicious intent, capture completeness,
or a particular reflection request.

## Mode-7 format checks

Mode 7 is not rejected solely for differing from mode 4, and a mode bit alone
is never NTP or attack evidence. Parse the complete 8-byte RFC 9327 Appendix A
header, including response/more bits, version, mode, authentication, sequence,
implementation, request code, error, count, reserved `MBZ`, and item size.
Check IP/UDP/captured length consistency, version and field ranges, reserved
bits, and `Count × Size` payload fit. Requests require exactly 40 data bytes;
unauthenticated responses require no more than 500 data bytes. If an
implementation-specific authentication trailer cannot be resolved, retain
UNKNOWN. A mode-7 request, error response, or malformed candidate is not a
successful response witness. Sequence continuity is not inferred from one
packet.

Implementation and request-code meaning remain unknown unless the matching
daemon version or pinned source is available. Do not infer `monlist`, attack
mechanism, or amplification from victim-side traffic alone. Nonstandard ports
are reported, not accepted as a substitute for parsing or rejected solely by
port.

## BENIGN and UNKNOWN

**BENIGN** retains the existing strict v3.2 rule: a nonempty bin whose complete
observed protected-group traffic is accounted for by concordant source-BENIGN
associations, with no conflicting annotations or relevant unresolved records.
An empty bin is UNKNOWN.

**UNKNOWN** covers bins with no direct concordant packet-flow witness,
conflicting binary candidates for the potential witness, malformed or
unresolved packet shape, incompatible or incomplete association evidence, and
all bins whose labels have not been reviewed. Invalid mode-7-like low bits do
not by themselves prove the source annotation false or make a bin BENIGN.

Keep the TCP/80 `DrDoS_NTP` contamination warning explicit; those records are
not NTP attack evidence and remain UNKNOWN. Keep raw timestamps unchanged and
limit the +14,400-second mapping to the named audited intervals. Preserve
capture-edge and collection-health uncertainty. Overlapping sequence windows
are correlated examples; reserve complete capture groups before splitting.

See the [v3.4 report](../../docs/lstm-reference-label-pilot-v3.4-report.md),
[ADR-016](../../docs/decisions/ADR-016-ntp-mode7-census-label-gate.md), and
the preserved [v3.3 contract](lstm-reference-labels-v3.3.md).
