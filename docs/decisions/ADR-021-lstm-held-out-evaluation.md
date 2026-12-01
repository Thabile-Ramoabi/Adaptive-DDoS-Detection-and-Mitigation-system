# ADR-021 — LSTM held-out test evaluation

## Status

Accepted.

## Context

The LSTM temporal binary classifier (ADR-020, `ml/models/lstm.py`) was trained
on the `train` split of `lstm-lab-collection-v1` and early-stopped against
the `validation` split.  The `test` split was held out throughout training and
threshold selection, consistent with the frozen-evaluation discipline of ADR-007.

The test split comprises two independent lab sessions:

| Session     | Clock drift | TCP ATTACK bins | UDP ATTACK bins |
|-------------|-------------|-----------------|-----------------|
| lab-test-01 | −10.4 s     | 189             | 195             |
| lab-test-02 | none        | 200             | 194             |

Both sessions were collected after training sessions in time and were never
inspected during model development.

## Decision

Run `ml/evaluate_lstm.py` against the frozen weights
(`lstm_weights.npz`, SHA256 `ff5aa3f35ff280d5b52653828d22b8a203bdf621186d5143ecb063e43ab85066`)
using a decision threshold selected on the **validation** split under the
FPR ≤ 1 % constraint (identical to `threshold_analysis.select_threshold`).
No re-training, recalibration, or second threshold search on test data.

Selected threshold: **0.769386** (val FPR = 0.00 %, val recall = 100 %).

## Results (test split, N = 3 329 sequences)

### Aggregate

| Metric | Value | 95 % Wilson CI |
|---|---|---|
| ROC-AUC | 0.9996 | — |
| PR-AUC | 0.9991 | — |
| Attack recall (sensitivity) | **98.16 %** | [96.87 %, 98.92 %] |
| False positive rate | **0.04 %** | [0.01 %, 0.22 %] |
| F1 | 0.9900 | — |
| Accuracy | 98.59 % | — |
| Confusion | TN=2623, FP=1, FN=13, TP=692 | — |
| Support | ATTACK=705, BENIGN=2624 | — |

### Per traffic group

| Group | ROC-AUC | Recall | FPR | F1 |
|---|---|---|---|---|
| TCP (SYN flood) | 0.9995 | 98.01 % | 0.06 % | 0.9885 |
| UDP (NTP flood) | 1.0000 | 98.31 % | 0.00 % | 0.9915 |

### Per session

| Session | ROC-AUC | Recall | FPR | F1 |
|---|---|---|---|---|
| lab-test-01 (clock-drift) | 1.0000 | **100.00 %** | 0.00 % | 1.0000 |
| lab-test-02 (no drift) | 0.9990 | 96.70 % | 0.06 % | 0.9820 |

The 13 missed attack sequences all fall in lab-test-02 (no-drift session):
7 in the TCP group and 6 in the UDP group.  The clock-drift session (test-01)
achieves a perfect score, confirming that the Phase 3 label-reconciliation fix
(ADR-019) correctly aligned observed-window timestamps without overcorrection.

## Interpretation

The lab dataset presents a clean separation: 3 000-packet-rate SYN and NTP
floods against iperf3 and low-rate NTP background traffic, observed at 50 ms
resolution.  Perfect or near-perfect AUC is therefore expected and is not a
generalisation claim beyond the controlled lab setting.  The 13 missed
sequences are likely at attack boundary bins (onset/teardown) where the
traffic signature is transitional.

The single false positive (FP=1) across 2 624 benign sequences corresponds to
FPR = 0.04 %, well within the ≤ 1 % constraint used for threshold selection.

This evaluation is the basis for cross-classifier comparison (pending) and
does not constitute an independent evaluation under the CIC-DDoS2019 track
(ADR-007), which remains blocked pending provenance resolution.

## Artefacts

- `artifacts/models/lstm-lab-v1-eval/lstm_eval_report.json` — full report
  (gitignored)
- `ml/evaluate_lstm.py` — evaluation script (version-controlled)
