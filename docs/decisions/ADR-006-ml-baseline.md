# ADR-006: First ML baseline and accuracy target

Status: Accepted for the first offline experiment; live feature contract remains open.

## Context

The combined CIC-DDoS2019 CSV has been cleaned conservatively, but no exact 78-column
feature list has been defined or sourced. The CSV also lacks the proposed entropy
and JA3/JA4 fields. Raw timestamps and flow/IP identifiers are available for
leakage-aware splitting and audit.

## Decision

- Begin with binary `BENIGN` versus `ATTACK` classification using the cleaned CSV.
- Treat at least 98% test accuracy as a target, not a claim. Always report attack
  recall, false-positive rate, macro F1, per-label recall, and the confusion matrix.
- Use chronological, timestamp-aware train, validation, and test partitions.
- Keep protocol, ports, and `Inbound` as candidate model inputs and measure their
  effect with ablations. Keep timestamps, flow IDs, and raw IP addresses as
  metadata for the first baseline.
- Do not describe the input as 78 features until its exact list and a supporting
  source are established.
- Defer entropy and other packet-derived features to a separate experiment using
  a small PCAP sample and a documented flow/window label alignment.
- Do not change `contracts/v1/feature-manifest.yaml` to imply every offline
  feature is available in XDP. Freeze live fields only after parity review with
  the dataplane implementation.

## Consequences

Implementation uses a fixed random forest (100 trees, max depth 20, minimum
leaf size 2, balanced subsample weights, seed 42) and threshold 0.5. The same
70/15/15 timestamp-tie-preserving split and training sample cap of 25,000 per
original label apply to both feature sets. The context ablation excludes
Protocol, Inbound and source/destination ports. Training-only medians and
training-only empty-feature decisions prevent holdout preprocessing leakage.
Chunked feature reads and predictions bound memory. Package versions, exact
features, original-label support and split time ranges are recorded in metrics.
The raw CSV is read-only; the existing cleaner writes the processed gzip copy.

Naive source timestamps are assigned UTC for ordering, without asserting the
source capture timezone. Timestamp ties stay together, but overlapping flows
and campaign identity can still cross these boundaries; this is not a claim of
campaign-independent or live deployment performance. No contract is changed.

The first model can be evaluated without downloading the full PCAP collection.
The held-out test metrics may be lower than random-split results; that is useful
evidence about generalization. A failure to reach 98% will prompt analysis of
class-specific errors and split difficulty rather than leakage-prone test tuning.

## Related documents

The first measured runs on 2026-10-07 did not meet the target: test accuracy
was 30.7219% with 80 features and 26.4359% without the four context features.
The frozen split and model settings were retained after evaluation. Full
metrics and dataset provenance limitations are recorded in the baseline plan.
Future threshold/calibration experiments must use validation data and must
not reclassify these test results as untouched model-selection evidence.

- [ML baseline plan](../ml-baseline-plan.md)
- [Offline/live feature parity](ADR-003-feature-parity.md)
- [Feature window and response timing](ADR-002-feature-window.md)

## Follow-up decision and measured audit: 2026-10-08

Reuse the saved 80-feature model and unchanged chronological partitions for a
validation-only threshold experiment. For this follow-up, acceptance requires
accuracy, attack recall and benign recall each >=90%; threshold selection uses
validation FPR <=1%. Search distinct scores including endpoints, define attack
as score >= threshold, maximize attack recall, then minimize FPR, then maximize
threshold. Save the decision before test evaluation and never revise it from
test results. Preserve original reports and model.

The measured selected threshold is **0.06613759832355048**. Validation has
accuracy 99.998236%, attack recall 100%, benign recall 99.731286%, and 14/5210
false positives (0.268714%). Test has accuracy 99.999748%, attack recall 100%,
benign recall 99.788807%, and 2/947 false positives (0.211193%). All follow-up
acceptance requirements pass. The original threshold-0.5 metrics, near-perfect
AUC, exact split and sampled-row membership were reproduced. Saved imputer
medians match reconstructed training-sample medians exactly. No probability
mapping or metric row-alignment error was found. The original >0.5/float32 rule
is separately preserved; >=0.5/float64 yields identical test decisions.

The fitted sample contains 25,000 benign and 301,873 attack rows, including
25,000 Syn and 1,873 UDPLag; five original attack labels have zero training
support. Per-label sampling and balanced_subsample weights change the fitted
mixture; observed feature shifts and score distributions are documented in
the baseline plan and separate artifacts. No retraining or broad tuning search
was performed. Recommend independent capture-window evaluation with more
benign traffic and verified provenance before further model changes. The
existing test is a diagnostic benchmark; test-informed changes require a fresh
held-out evaluation for final claims. Offline/live parity remains unverified.

Reproduce with `python ml/threshold_analysis.py`; outputs are in
`artifacts/models/cic-ddos-binary/threshold-analysis-all/`. Thirteen ML/contract
tests and Ruff checks passed. Full measured tables, per-attack counts, limitations
and policy are in [the baseline plan](../ml-baseline-plan.md).
