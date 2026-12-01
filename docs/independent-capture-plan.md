# Independent capture acquisition plan

Prepared 2026-10-09. This is a proposed acquisition protocol, not a capture or measured evaluation. The first official archive audit is complete; its eleven members all contribute prefixes to the existing combined CSV. Their omitted suffixes cannot establish capture independence.

## Smallest useful next acquisition

Obtain a small provenance package before any large download: original capture object identifiers and SHA256 hashes, complete capture/window boundaries and timezone evidence, row-to-source mapping for the combined file, preparation code/revision and parameters, and the original CICFlowMeter V3 revision and configuration. That package can rule out reuse and determine feature compatibility without another archive. The exact historical exporter revision/configuration is currently unknown; a current exporter with matching column names is insufficient evidence.

If an unused compatible labelled source is available, request one complete session containing both benign and attack traffic with its original label vocabulary and independently recorded ground truth. Preserve its natural distribution; do not select rows by predicted score or balance classes after acquisition. Prefer substantially more than 947 benign flows. A planning target of at least 10,000 benign flows across multiple sessions is useful for precision but neither guarantees FPR <=1% nor resolves flow correlation. Actual session duration and storage requirements remain unknown until capture rates and exporter expiry are established.

Otherwise prepare a fresh controlled lab capture on systems and networks authorized for the experiment. Seeiso owns labels, provenance and frozen evaluation; Thabile owns capture placement and lab scenarios; both review feature parity. Do not start packet capture or generate attack traffic until the lab hosts, interfaces, permitted scenarios and storage location are specified. A new capture can establish new-source provenance, but its feature compatibility still requires the unresolved historical exporter evidence.

## Records to preserve before scoring

1. Assign immutable capture/session IDs and record start/end in an evidenced timezone, host roles, capture interfaces, topology, capture tool/version, clock synchronization, packet-loss counters and file hashes. Keep PCAPs and raw exports out of Git.
2. Record benign workload and attack ground truth independently of model predictions, including scenario start/end, participants and original labels. Document mixed or ambiguous flows; do not silently label them by schedule alone.
3. Pin exporter source revision, dependencies and configuration: flow key and forward direction, TCP termination, inactivity/lifetime expiry, active/idle gaps, subflow/bulk rules, packet/byte inclusion, timestamp units/precision, zero-duration behavior and missing-value sentinels.
4. Review every saved feature against contracts/v1/offline-frozen-feature-review.md. Resolve formulas/units using original source evidence and trace-level checks. Do not substitute 200 ms statistics for completed-flow features.
5. Declare complete windows before examining model scores. Include flow termination/expiry context at boundaries; record how crossing flows are assigned and whether the capture contains the packets needed to complete them. Reject incomplete windows until this is resolved.
6. Check capture/day/window lineage against all model fitting, preprocessing fitting, validation/threshold selection and previous evaluation, plus exact normalized row and near-duplicate risks. A new filename, mirror, suffix or zero literal-hash overlap does not establish independence.
7. Preserve raw sources separately, then create the strict evaluation CSV and evidence-backed manifest described in docs/frozen-evaluation-input.md. Placeholder or unverified feature definitions do not qualify.

## Evaluation gate and result reporting

Use ml/evaluate_frozen.py only after the provenance and feature reviews pass. Preserve the exact saved pipeline, fitted preprocessing, feature order and ATTACK rule score >= 0.06613759832355048. Do not tune after observing results. Save into a new output directory.

Report accuracy >=90%, attack recall >=90% and benign recall >=90% separately, plus FPR <=1%, false positives and benign support. Include the explicit BENIGN,ATTACK confusion-matrix order, precision, macro F1, balanced accuracy, ranking metrics when defined, original-attack and capture/window breakdowns, and the 95% Wilson FPR interval. Explain that correlated flows limit row-level interval generalization. At present all independent acceptance requirements remain unassessed.

## Current live gap and immediate handoff

The feature manifest is draft with no approved features or observation window; the user-space exporter contains only a scaffold comment. The existing frozen-feature worksheet records unresolved definitions and completion semantics. This protocol changes no live interface or architecture and demonstrates no detection deadline.

The next operational input is either a path and provenance package for an unused labelled source, or a lab inventory identifying authorized capture hosts/interfaces, workload/scenarios, clock/timezone evidence and storage. Until it is supplied, capture execution and independent scoring cannot be completed. No second archive acquisition is scheduled.
