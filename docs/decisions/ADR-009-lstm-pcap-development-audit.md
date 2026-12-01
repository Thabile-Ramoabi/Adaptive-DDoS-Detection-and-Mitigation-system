# ADR-009: Read-only PCAP audit before LSTM feature construction

Date: 2026-10-27. Status: development preparation; labels and contract pending.

Inventory/hash the user-supplied PCAP archive and stream its ZIP members without
whole-archive extraction. Count every parsable PCAP record and validate ZIP CRCs;
sample every thousandth record only for protocol/endpoint/flag inspection.
Distinguish complete record totals from sampled packet-field summaries. Preserve
all source downloads and existing RF/XGBoost datasets, models, thresholds and
reports; no network replay, attack generation or router change is authorized.

The 50 ms / 40-bin proposal is a separate experimental window contract. Do not
reuse completed-flow feature names or claim a detection deadline. Use explicit
group configuration and telemetry validity; no observed traffic is not proof of
healthy capture or a benign label. Do not derive packet maliciousness solely
from attack schedule or CSV family label.

The bounded clock comparison links 439 CSV rows to observed directional packet
tuples and exact start times after adding four hours to the naive CSV clock.
This supports a shared source with already-used tree-model data; it is LSTM
development data, not independent evaluation. Epoch timestamps identify December
1, 2018 for the observed packets. The named original timezone and published
capture schedule/date discrepancies remain unresolved; preserve the original
data and split rather than rewriting dates.

Treat the supplied rollover members as a single recording family. Reserve it
for development; require new evidenced sessions for independent validation/test.
Draft feature/validity questions are in
[the sequence review](../../contracts/v1/lstm-sequence-review.md); measured
inventory and storage details are in [the data report](../lstm-data-report.md).
