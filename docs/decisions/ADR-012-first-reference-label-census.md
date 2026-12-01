# ADR-012: Local, reference-derived labels from complete observed-record censuses

Date: 2026-10-27. Status: superseded for NTP packet semantics by ADR-013.

> The immutable v3.1 census remains historical evidence. Its mode-7
> interpretation as a MONLIST response was unsupported; do not use its ATTACK
> bins as current labels. See [ADR-013](ADR-013-ntp-label-semantics-review.md)
> and the current [v3.2 report](../lstm-reference-label-pilot-v3-report.md).

Replace the earlier global abstention approach with explicit local rules in a
new output version. A sufficiently supported source-positive association labels
the current bin ATTACK even if other records are unresolved. BENIGN requires
nonempty, completely accounted observed group traffic. Conflicting candidates
invalidate their association, not unrelated evidence throughout the collection.
Membership-consensus labels are distinct from unique membership and ground truth.

Investigate source annotation meaning using packet behaviour. NTP-labelled
TCP/80 includes HTTP control-path requests and cannot support transfer as NTP
attack data; keep it UNKNOWN. UDP positives require both source attack annotation
and compatible NTP mode-7 MONLIST response structure, not filename, schedule,
traffic volume or model predictions. The policy is a reference definition,
not an assertion of independent maliciousness verification.

Run full observed-record censuses of the existing minute and an early 90-second
interval. Keep v2 features unchanged, unknown health and observed inactivity.
Use a bounded derived flow index and verify association strengths before labels.
Preserve prior outputs, raw data and tree artifacts. No training or final splits.

See [the current v3.2 contract](../../contracts/v1/lstm-reference-labels-v3.2.md)
for exact rules, [the current report](../lstm-reference-label-pilot-v3-report.md)
for revised counts, and the [preserved v3.1 report](../lstm-reference-label-pilot-v3.1-historical.md)
for the original census interpretation.
