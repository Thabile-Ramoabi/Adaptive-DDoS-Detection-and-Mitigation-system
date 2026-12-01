# ADR-010: Bounded ZIP-to-window development prototype

Date: 2026-10-27. Status: implementation and prototype run; no detector training.

Use the verified packet archive directly, with explicit timestamp interval and
group configuration. Sort selected members by verified temporal inventory, scan
each fully and recheck hashes/counts/CRC/order. Preserve encoded UTC, original
downloads, models, tree thresholds and prior reports. No extraction or network
changes are needed.

Two protected-.1 wildcard-service protocol groups use 50 ms bins and 40-bin
sequence indices, with stride one and an 8 MiB output cap. Export 30 distinct
capture-record window features with computability masks; preserve unknown labels
and observation coverage. Length fields are not verified wire/payload bytes.
No source/port state, labels, scaling or fitted preprocessing are introduced.

Conservatively suppress sequences touching global observed-record gaps over
50 ms or capture-edge uncertainty. A gap is not necessarily collection loss;
unknown physical coverage persists even when no such gap is observed. Do not
split this one-minute same-session prototype into train/validation/test.

Formula/eligibility details are in
[the prototype contract](../../contracts/v1/lstm-window-prototype.md). Measured
execution evidence and limitations are in
[the run report](../lstm-window-prototype-report.md). This changes no live
architecture or existing feature-record schema.
