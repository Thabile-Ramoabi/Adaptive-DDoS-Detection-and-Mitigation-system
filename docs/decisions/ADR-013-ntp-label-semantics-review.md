# ADR-013: NTP mode-7 packet evidence is insufficient for attack labels

Date: 2026-10-28. Status: accepted for the current reference-label pilot.

> The next-action recommendation to reconcile the local `Syn.csv` row is now
> completed and refined by [ADR-014](ADR-014-syn-flow-pcap-partition-mismatch.md).
>
> Historical v3.2 policy: the mode-4-only gate is superseded for new evidence
> by [ADR-015](ADR-015-ntp-mode7-format-review.md). The original v3.2 label
> decision and outputs remain preserved.
>
> The later bounded census and v3.4 packet/flow gate are recorded in
> [ADR-016](ADR-016-ntp-mode7-census-label-gate.md). This ADR remains the
> historical record of the original mode-4-only downgrade decision.

## Decision

Preserve the complete v3.1 capture and flow census, but revise all 476 v3.1
ATTACK candidate bins to UNKNOWN. The saved deterministic attack samples use
NTP mode 7. RFC 1305 reserves mode 7 for private use and allows the following
packet content to be arbitrary. No capture-specific implementation definition
was supplied, and the census did not persist a full per-record mode histogram.
The saved evidence therefore cannot establish a sufficiently supported packet
association for each candidate bin. This is a conservative evidence limit, not
a claim that the capture contains no mode-4 packets.

Future positive transfer requires a concordant source `DrDoS_NTP` flow and
inbound UDP packet with a plausible standard server-mode (mode 4) header. Mode 7
alone stays UNKNOWN. The existing source-flow annotation is never treated as
independent ground truth.

## Capture and annotation findings

The official CIC description associates flow labels with timestamps, endpoint
addresses/ports and protocol. It classifies NTP as UDP and documents second-day
NTP activity at 10:35–10:45 with the second-day server at `192.168.50.4`; it
identifies `192.168.50.1` as the first-day server. The local scoped flow
timestamps correspond under an explicit +4-hour hypothesis, but the capture
day and target `.1` versus `.4` context are not resolved. This is additional
ambiguity, not a reason to infer labels from the timetable.

The census also found 81 candidate source flows annotated `DrDoS_NTP` on
TCP/80. Across the selected windows 550 corresponding capture records were
observed; samples include 60 HTTP GET requests and 60 HTTP responses, alongside
TCP handshakes/ACK/FIN records. These are excluded from NTP attack transfer and
remain UNKNOWN.

## Scope and consequences

The versioned v3.2 label view changes labels and sequence eligibility only.
Feature rows remain byte-identical to the v3.1 output. BENIGN still requires
complete observed-group accounting and concordant source-BENIGN associations.
Capture health and independent ground truth remain UNKNOWN. No model was
trained, no partitions were assigned, and no raw archive or tree-model artifact
was changed.

See [the current pilot report](../lstm-reference-label-pilot-v3-report.md),
[the v3.2 label contract](../../contracts/v1/lstm-reference-labels-v3.2.md),
and the preserved [v3.1 report](../lstm-reference-label-pilot-v3.1-historical.md).
