# ADR-020 — LSTM temporal binary classifier (Increment 2)

## Status

Accepted.

## Context

Phase 3 label reconciliation (`reconcile_lstm_session_labels.py`) produced
verified ATTACK/BENIGN bin labels for all six lab sessions (two per split).
Coverage gates passed at the split-aggregate level:

| Split      | Group | ATTACK bins |
|------------|-------|-------------|
| train      | TCP   | 444 ≥ 200 ✓ |
| train      | UDP   | 390 ≥ 200 ✓ |
| validation | TCP   | 427 ≥ 50 ✓  |
| validation | UDP   | 311 ≥ 50 ✓  |
| test       | TCP   | 389 ≥ 50 ✓  |
| test       | UDP   | 389 ≥ 50 ✓  |

The sequence index (`feature-export/sequences.jsonl`) defines 3 200 sliding
windows per session, each 40 bins × 50 ms = 2 s.  Label resolution uses the
target bin (`end_bin_exclusive − 1`) looked up in `label-export/labels.jsonl`.
Only ATTACK and BENIGN sequences enter training; UNKNOWN sequences are dropped.

The existing dependency set (`ml` extras: numpy, scikit-learn, joblib) has no
deep-learning framework.  The PyPI proxy allowlist blocks `download.pytorch.org`.

## Decision

Implement a pure-numpy LSTM binary classifier in `ml/models/lstm.py`.

**Architecture**
- Single LSTM layer: input 30 → hidden 64.
- Linear + sigmoid output head: 64 → 1.
- Xavier-uniform weight initialisation; forget-gate bias initialised to 1.

**Training**
- Loss: binary cross-entropy over the target-bin label.
- Optimiser: Adam (lr = 1 × 10⁻³, β = (0.9, 0.999)).
- Batch size: 128; maximum epochs: 50.
- Early stopping: patience = 7 epochs; monitored metric = validation ROC-AUC.
- Feature normalisation: `StandardScaler` fitted on the training flat feature
  matrix `(N × T, 30)` and applied to train/val before training.
- `None` features replaced with 0.0.

**Artefacts** (all gitignored per `.gitignore`):
- `artifacts/models/lstm-lab-v1/lstm_weights.npz` — best-epoch weight snapshot.
- `artifacts/models/lstm-lab-v1/scaler.pkl` — fitted `StandardScaler`.
- `artifacts/models/lstm-lab-v1/train_report.json` — epoch history + summary.

**Result on lab collection**
- Train: 2 770 sequences (ATTACK 690, BENIGN 2 080).
- Validation: 2 922 sequences (ATTACK 591, BENIGN 2 331).
- Best validation ROC-AUC: **1.0000** (epoch 1; early-stopped after epoch 8).

The perfect AUC on this controlled, isolated lab dataset is expected: the
attack traffic (SYN flood / UDP flood) is visually distinct from iperf3 and
NTP traffic at the 50 ms bin level.  Held-out test evaluation is deferred to
the frozen-evaluation phase per ADR-007.

## Consequences

The LSTM model provides a third classifier alongside the RF and XGBoost
baselines.  Held-out evaluation against the test split, SHAP explainability,
and cross-classifier comparison remain outstanding.  No baseline threshold or
existing model artefact was changed.
