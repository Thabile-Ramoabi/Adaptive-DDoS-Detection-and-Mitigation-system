# ADR-008: One XGBoost comparison on the existing RF memberships

Date: 2026-10-09. Status: completed diagnostic experiment; independent evaluation pending.

Compare one XGBoost baseline with the saved all-features Random Forest on the
same cleaned input, 80 features, sampled fitting rows and chronological holdouts.
Reject reconstruction if the input/model hashes, original boundaries and
partition counts/labels, or saved sampled training-index hash differ. Reuse a
copy of the RF training-fitted median imputer, without fitting it again; verify
its statistics against the reconstructed training medians exactly.

Use seed 42, two workers, CPU histogram trees, 128 bins, depth 6, learning rate
0.1, at most 300 rounds, minimum child weight 5, row/column subsampling 0.8 and
L2 regularization 1. Keep the sampled binary training unweighted for this single
baseline; RF retains its existing balanced-subsample weighting. This difference
is disclosed and no exhaustive architecture superiority claim is supported.
Validation logloss selects iteration with patience 20; validation scores select
the operating threshold. Installed XGBoost 3.1.2 supports early stopping in the
constructor, not fit. The sklearn predictor uses best_iteration automatically;
record both best iteration and total stored rounds. See the
[official API documentation](https://xgboost.readthedocs.io/en/release_3.1.0/python/python_api.html).

Use the existing distinct-score threshold selector: maximize validation attack
recall subject to FPR <=1%; ties favor lower FPR then higher threshold. Save the
candidate and policy before scoring test once. Report threshold 0.5 and the
selected threshold using >=, explicitly differing from the original RF >0.5
legacy convention. Keep the RF frozen threshold unchanged.

Recommend using validation detection quality and measured operating cost:
first consider the recall/false-positive tradeoff under the FPR constraint and
90% recall requirements, then latency and artifact size when quality is
comparable. Record tradeoffs if one model has higher recall but more false
positives. Test results describe limitations and must not change configuration
or threshold. Previously inspected test rows make this a diagnostic same-dataset
comparison, not independent validation or a replacement for the frozen RF's
pending independent evaluation.

Benchmark identical deterministic validation rows with fitted preprocessing,
warm-up and repeated single-row/256-row/4096-row prediction calls. Exclude CSV
I/O, feature extraction and enforcement. These are offline inference timings;
no live deadline or architecture change follows. Record physical RAM and process
working-set checkpoints/peak; do not represent checkpoints as continuous free
memory monitoring. RF training duration was not saved and will not be recreated
by retraining.

All outputs and disk-backed working arrays use a new artifact directory. Raw
data, existing cleaned data, models, split records, reports and independent
evaluation tooling remain unchanged.

The initial fit and validation succeeded, but XGBClassifier.save_model failed
on a removed sklearn _estimator_type attribute before the selection record or
test scoring. Preserve that attempt and its saved joblib candidate. Export the
native Booster directly instead, with a focused round-trip regression test;
the joblib pipeline continues to preserve estimator/preprocessor metadata.
Replay the unchanged configuration into a separate directory and require exact
serialized fitted-Booster byte equality and identical validation threshold to
the first candidate before test. This is compatibility recovery and timing
recovery, not a second configuration or a test-informed model revision.

Completed evidence: [comparison report](../xgboost-comparison-2026-10-09.md).
Replay verified exact Booster bytes and threshold; the RF selected-threshold
metrics reproduced the existing validation/test reference exactly. XGBoost's
selected threshold is 0.005002391524612904. Its test accuracy and both recalls
pass 90%, but FPR is 13/947 (1.373%), exceeding 1%. Do not substitute threshold
0.5 after inspecting test. Retain RF as primary for independent evaluation based
on its better validation detection quality; keep XGBoost as a lower-cost
secondary frozen candidate. The completed fit took 148.57 seconds. Tests: 24
passed; Ruff lint/format checks passed. These outcomes do not demonstrate capture
independence, live feature parity or a live response deadline.
