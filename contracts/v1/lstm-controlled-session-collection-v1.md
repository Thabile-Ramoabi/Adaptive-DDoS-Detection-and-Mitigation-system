# Controlled LSTM session collection v1

This contract governs the planned isolated namespace collection in
`config/lstm-controlled-sessions-v1.json`. No session is considered collected
until the capture and action acknowledgements are accompanied by packet-level
verification at the configured Tier 3 detection point.

For this collection contract, Tier 3 performs detection and Tier 2 subscribes
to and enforces published verdicts. The current `AGENTS.md` and
`docs/architecture.md` still assign detection to Tier 2 and enforcement to
Tier 3. Resolve that architecture discrepancy before attaching tier names to
a live runtime mapping. The collector uses explicit namespace mappings and
does not infer a runtime role from a tier or router name.

## Observation and features

- Observe at one explicitly mapped Ethernet interface on the protected-side
  path at the Tier 3 detection point. Use the same interface and filter for
  every session. The runtime map must include evidence that this interface
  observes both inbound and return traffic.
- Protect `192.168.50.1`; group TCP and UDP separately with the exact groups in
  `config/lstm-prototype-groups.json`.
- Use 50 ms half-open bins and 40 consecutive past/current bins. The label
  target is activity directed at the configured group in the current bin.
- Apply the exact 30-feature order and definitions in
  `ml/data/build_lstm_bins.py`. This is an offline exporter contract; it does
  not claim live feature parity or a detection deadline.
- Keep captured length, original packet-record length, and IP-declared length
  distinct. Do not call captured-record lengths physical wire throughput.
- Keep raw addresses and scenario/evidence metadata out of predictor vectors.

## Labels and evidence

- Keep `SCHEDULED_ACTION`, generator start/stop acknowledgements, and
  `TARGET_OBSERVED` as distinct evidence fields.
- A scheduled attack without matching inbound attack-generator records at the
  capture point is not an ATTACK label. Do not label unmatched packets BENIGN.
- BENIGN/ATTACK may be assigned only after offline packet reconciliation
  supports the action and target observation for the complete current bin.
- Leave empty bins and bins intersecting uncertain action transitions UNKNOWN.
- Keep capture health separate and UNKNOWN absent separate capture-integrity
  evidence. Observed quiet time is not proof of complete observation.
- Keep CIC v3.4 publisher-reference labels separate from lab scenario labels.
  Do not treat a CIC ATTACK plus lab BENIGN pairing as a trained-source
  comparison.

## Session partitioning

Reserve whole sessions before collection: `lab-train-*` for training,
`lab-validation-*` for development and model selection, and `lab-test-*` for
the final held-out session comparison. No source session or overlapping
sequence may cross these partitions. `lab-smoke-benign-01` is a separate
benign-only commissioning run and is excluded from every modeling partition.
The current reservations are a plan, not evidence that data has been collected
or that the session count is sufficient.

## Execution bounds

The versioned plan uses one 240-second capture, a 512 MiB capture-file cap,
fixed protected IP, bounded SYN and UDP/NTP request rates, and an aggregate
output cap. Collection requires an existing isolated Linux namespace lab,
pre-existing routes and services, and explicit operator acknowledgement.
Execution requires `--runtime-map` using schema
`lstm-lab-runtime-map-v1`, with all four actual namespace roles, protected
address, Ethernet interface, inbound/outbound path evidence and isolation
evidence. The session manifest stores hashes of the exact config and runtime
map used. Plan mode may omit the runtime map and then emits null runtime names;
it never substitutes placeholder names from the plan for execution.

The schedule starts after capture readiness. The collector monitors owned
generator process groups during scheduling, enforces action and session
deadlines, records process-exit observation bounds, and cleans up its owned
groups after failure or interruption. Capture-edge uncertainty is carried into
the feature-grid mask. The tooling does not create namespaces, alter routes,
configure routers, enable mitigation, or start traffic in plan mode.
The UDP attack condition is a direct bounded high-rate NTPv4 request load,
not a reflection or amplification experiment.

See `docs/lstm-reference-expansion-v3.5-report.md` and ADR-017 for current
evidence, limitations, and the planned session reservations.
