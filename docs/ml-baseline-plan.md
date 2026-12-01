# ML baseline plan

## Goal

Use the cleaned CIC-DDoS2019 combined CSV to establish a reproducible first
detector. The project target is **at least 98% binary accuracy** on a held-out,
time-aware test set. This is an objective to test, not a measured result or
guarantee. Accuracy alone is not sufficient for a DDoS detector.

## Reproducible commands and outputs

From the project root:

```powershell
python -m pip install -e ".[dev,ml]"
python ml/data/clean.py --input data/raw/cic-ddos-2019.csv --output data/processed/cic-ddos-2019/cleaned.csv.gz
python -m pytest tests/ml tests/contract -q
python ml/train.py
python ml/train.py --feature-set without_context
```

The existing streaming cleaner writes a separate gzip copy and cleaning audit.
Raw data remains in `data/raw/` and is never written by either command.
Models and metrics are written under `artifacts/models/cic-ddos-binary/` with
separate `all` and `without_context` filenames. Data and model artifacts remain
excluded from Git. The JSON reports include package versions, seed, exact feature
names/count, label support, split boundaries, and model settings.

The fixed first classifier is a random forest with 100 trees, depth at most 20,
minimum leaf size 2, balanced subsample class weights, two workers, and seed 42.
The probability threshold is 0.5 (ties predict benign). No search or threshold
tuning is performed on the test set. Context ablation removes Protocol, Inbound,
Source Port and Destination Port; all other settings remain identical.

Metadata is read first to freeze 70/15/15 chronological partitions. Timestamp
ties move together into the later partition, so exact fractions can vary.
Source timestamps are parsed as ISO8601. Naive times are assigned UTC solely for
consistent ordering; their original timezone has not been verified. This split
does not guarantee independence of overlapping flows or capture campaigns.

At most 25,000 rows per original label are sampled from training only. Features
empty in that sample are excluded using training information only. Non-finite
model values become missing, and medians are fitted on training only. Preserved
negative initial-window values remain as supplied. No scaling is needed for
the forest. Feature loading and holdout prediction use 50,000-row chunks.
Validation and test retain every original row and their natural distribution.

The candidate numeric list excludes Label, Timestamp, flow/IP identifiers,
SimillarHTTP, the source row index and the verified header-length duplicate.
The live manifest is unchanged: offline flow statistics are not yet validated
against the border-router exporter. These results establish an offline baseline
only. Undefined rates (for example FPR without benign support) are JSON null.

## First task

Start with binary classification: `BENIGN` versus `ATTACK`. Preserve the supplied
label in the data and derive the binary target in the training pipeline. Once
this is working, add attack-family classification as a separate experiment after
the 19 supplied labels have been mapped and checked.

## Candidate inputs and exclusions

- Start from the cleaned CICFlowMeter numeric/statistical columns.
- Keep protocol, source/destination ports, and `Inbound` as candidate inputs; test
  their contribution with ablation runs.
- Keep timestamp, flow ID, source IP, and destination IP for splitting, grouping,
  traceability, and analysis. Exclude them from the first model to reduce
  capture-specific memorization and identifier leakage.
- Keep `SimillarHTTP` in the cleaned source, but exclude it from the numeric
  baseline unless a later experiment defines a stable, live-available encoding.
- Do not call the model a “78-feature baseline” until the exact list and its
  source are verified. CIC-DDoS2019 exports contain more than 80 fields/features;
  78 is not a universal CICFlowMeter contract.

## Split and fitting rules

1. Parse timestamps and make chronological train, validation, and test partitions.
   Keep flows with the same timestamp on the same side of each boundary.
2. Freeze the test partition before selecting features, thresholds, or model
   settings. Fit imputation, encoding, scaling, and feature selection on training
   data only; use validation data for model and threshold choices. The first
   baseline uses a fixed 0.5 threshold and reports validation separately.
3. If class balancing is needed, apply it to training data only. Report metrics on
   the untouched test distribution.
4. Bound training time by sampling at most 25,000 rows per original label from the
   training partition only. Record the cap and sampled label counts.
5. Record row counts, time ranges, and label counts for each split. If a label or
   benign traffic is absent from a split, report that and revise the split by
   attack window rather than silently using a random row split.
6. Consider the 98% target met only when the held-out test partition contains
   both benign and attack examples.

## Results to report

Report accuracy alongside attack recall, benign recall/specificity, false-positive
rate, macro F1, per-label recall, and a confusion matrix. Include the decision
threshold and the train/validation/test time ranges. A result that reaches 98%
accuracy but misses attack traffic or produces excessive false alarms does not
meet the project goal.

## Entropy and other engineered fields

The supplied CSV does not contain the proposed packet/window entropy fields or
JA3/JA4 fingerprints. Keep the first experiment strictly on the available CSV
fields. If entropy is tested later, derive it from a small, timestamp-verified
PCAP slice and treat it as a separate window-level experiment. Define how those
window records align with labels before combining them with per-flow features.
Do not claim offline/live feature parity until the same trace has been processed
by the userspace/XDP pipeline and compared.

## Live parity

This document defines offline candidate experiments only. It does not add all
CICFlowMeter statistics to the shared live manifest. The live feature list and
observation window remain pending agreement with the XDP/userspace implementation
and must be achievable at the border routers within the approved architecture.

## Dataset provenance caveat

The local file is named CIC-DDoS2019 but its supplied timestamps span
2018-11-03 through 2018-12-01. They are preserved as supplied. Verify the
combined export's provenance and date conversion before comparing these
results with published CIC-DDoS2019 capture-day benchmarks.

## Measured first runs: 2026-10-07

Both requested commands completed using Python 3.14.2, numpy 2.3.5, pandas
2.3.3, scikit-learn 1.8.0 and joblib 1.5.2. Raw-file SHA256 was unchanged
across cleaning. The cleaner retained 5,291,694 rows and wrote 86 columns.

| Feature set | Features | Validation accuracy | Test accuracy | Test attack recall | Test FPR | Test macro F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| all | 80 | 94.6579% | 30.7219% | 30.6392% | 0.0000% | 0.236249 |
| without_context | 76 | 93.5663% | 26.4359% | 26.3480% | 0.0000% | 0.210152 |

The **98% accuracy target was not met**. These are the fixed initial settings;
no test-driven changes or threshold tuning were made. Removing context reduced
test accuracy by 4.2861 percentage points. The very high ROC AUC alongside low
recall at threshold 0.5 suggests score calibration/threshold behavior deserves
validation-only investigation in a separately specified follow-up experiment.
It does not justify changing the threshold using these test results.

Frozen partitions contained 3,704,185 training, 793,754 validation and 793,755
test rows. The training sample contained 326,873 rows in each run. Split
boundaries were `2018-12-01T12:00:42.467190+00:00` and
`2018-12-01T13:29:49.067347+00:00`. Test support was 947 benign and 792,808
attack rows. Zero measured FPR is based on those 947 benign rows and does not
establish deployment-wide zero false alarms. TFTP, UDP-lag and WebDDoS were
absent from the chronological training partition; original label counts and
per-attack recall are preserved in the JSON reports.

Confusion matrices use rows=true and columns=predicted in benign/attack order:
`all`: `[[947, 0], [549898, 242910]]`; `without_context`:
`[[947, 0], [583919, 208889]]`.

Reports are `artifacts/models/cic-ddos-binary/metrics-all.json` and
`metrics-without_context.json`; each has a corresponding random-forest joblib
artifact. Both input SHA256 values were
`75e998095ab8d16324ac5763e95dee864895cf5c1093391b8d1ab255f3522c2c`;
both sampled-row index SHA256 values were
`5dc36cc39e83345e7f8de847eb4bcfb1ab47f6426eba46997faf99f394abdaf5`.
All nine project tests passed, as did Ruff checks for baseline modules/tests.

## Measured scoring audit and validation threshold: 2026-10-08

Command executed from the repository root, using the original system Python
3.14.2 ML environment (the local .venv lacks joblib):

```powershell
python ml/threshold_analysis.py
```

This follow-up uses acceptance targets of accuracy >=90%, attack recall >=90%,
and benign recall >=90%, with the stricter validation threshold constraint
FPR <=1%. These are targets, not deployment guarantees. The original 98%
objective and its failed fixed-threshold results above remain historical.

The saved 80-feature model was reused without fitting or changing features,
labels, sampling or splits. Selected threshold: **0.06613759832355048**, with
ATTACK defined as score >= threshold. The search evaluates every distinct
validation score boundary as an indivisible tie group, including all-attack
and all-benign endpoint decisions. It maximizes attack recall subject to FPR
<=0.01, then chooses lower FPR, then higher threshold. The threshold and policy
were saved in selection-frozen-before-test.json before scoring test once.
No test-driven revision was performed.

| Evaluation | Accuracy | Attack recall | Benign recall | FPR (FP) | Precision | Macro F1 | Balanced accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Validation, original >0.5 | 94.657917% | 94.622621% | 100.000000% | 0.000000% (0) | 100.000000% | 0.584816391 | 97.311310% |
| Validation, selected | 99.998236% | 100.000000% | 99.731286% | 0.268714% (14) | 99.998225% | 0.999322873 | 99.865643% |
| Test, original >0.5 | 30.721948% | 30.639196% | 100.000000% | 0.000000% (0) | 100.000000% | 0.236249178 | 65.319598% |
| Test, selected | 99.999748% | 100.000000% | 99.788807% | 0.211193% (2) | 99.999748% | 0.999470828 | 99.894403% |
| Test, always ATTACK | 99.880694% | 100.000000% | 0.000000% | 100.000000% (947) | 99.880694% | 0.499701556 | 50.000000% |

Validation support: 5,210 benign / 788,544 attack. Test support: 947 benign /
792,808 attack. Selected confusion matrices (actual rows, predicted columns;
BENIGN then ATTACK): validation [[5196,14],[0,788544]], test
[[945,2],[0,792808]]. All three 90% requirements pass on validation and test;
validation FPR 0.268714% also passes the 1% selection constraint. The original
test fails accuracy and attack recall, and passes benign recall. Always-ATTACK
passes accuracy and attack recall but fails benign recall (947 false positives),
showing why the 99.880694% majority-class accuracy is insufficient. Each test
false positive changes FPR by 0.105597 percentage points; 947 benign examples
cannot establish deployment-wide false-alarm performance.

### Scoring and reconstruction audit

- BENIGN maps to 0; each other supplied label maps to 1. Saved classes_ is [0,1];
  the selected probability column is located by class identity, not position.
- AUC uses continuous attack scores on exactly the rows/targets used for all
  other metrics. Original validation AUC 0.9999999194316742 and test AUC
  0.9999999800210226 were reproduced. Every original saved metric matched
  exactly, including both confusion matrices. No scoring inversion or AUC
  row-alignment error was found.
- Original training evaluates float32 probabilities with >0.5 (ties benign).
  This audit retains float64 probabilities and uses >= threshold. Test results
  at >=0.5 are identical to the original; that rule change does not explain
  the improvement. High ranking quality coexists with many attack scores
  below 0.5; the scores should not be assumed to be calibrated probabilities.
- Exact ISO8601 parsing, strip/casefold binary mapping, category conversion,
  stable timestamp ordering and later-side timestamp ties were reused, without
  filtering any rows. Input hash, split boundaries, original-label counts and
  partition sizes match the saved report. Sample-row SHA256 also matches
  5dc36cc39e83345e7f8de847eb4bcfb1ab47f6426eba46997faf99f394abdaf5.
- Every saved imputer median exactly equals the reconstructed training-sample
  median. Code inspection confirms fit only on training and identical float32
  CSV/non-finite handling for holdouts. This reconstructs the fitted sample;
  it does not prove the original execution history beyond saved evidence.

### Validation scores

The full quantiles (min, 0.1%, 1%, 5%, 25%, median, 75%, 95%, 99%, 99.9%, max)
for BENIGN, ATTACK and each original validation attack label are saved in the
report. The SVG plot is a quantile-sampled empirical CDF, with a selected
threshold line; the search itself uses all scores.

| Validation label | Rows | Minimum | Median | 99th percentile | Maximum |
| --- | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 5210 | 0.0000000 | 0.0000000 | 0.019775133 | 0.21519392 |
| ATTACK | 788544 | 0.066137598 | 1.0000000 | 1.0000000 | 1.0000000 |
| DrDoS_SNMP | 87073 | 0.23527781 | 1.0000000 | 1.0000000 | 1.0000000 |
| DrDoS_SSDP | 299878 | 0.066137598 | 1.0000000 | 1.0000000 | 1.0000000 |
| DrDoS_UDP | 299022 | 0.15632073 | 1.0000000 | 1.0000000 | 1.0000000 |
| UDP-lag | 102158 | 0.19044059 | 0.75597043 | 1.0000000 | 1.0000000 |
| WebDDoS | 413 | 0.085252761 | 0.84815034 | 1.0000000 | 1.0000000 |

### Test attack families

| Original label | Rows | Recall at original 0.5 | Recall at frozen threshold |
| --- | ---: | ---: | ---: |
| Syn | 299953 | 18.136508% | 100.000000% |
| TFTP | 299129 | 55.072226% | 100.000000% |
| UDP-lag | 193707 | 12.262334% | 100.000000% |
| WebDDoS | 19 | 100.000000% | 100.000000% |

### Fitted sample, shifts and next controlled experiment

The reconstructed actual fitted sample has 326,873 rows: 25,000 BENIGN and
301,873 ATTACK. Each of DrDoS_DNS, DrDoS_LDAP, DrDoS_MSSQL, DrDoS_NTP,
DrDoS_NetBIOS, DrDoS_SNMP, MSSQL, LDAP, Portmap, NetBIOS, Syn and UDP has
25,000 rows; UDPLag has 1,873. DrDoS_UDP, DrDoS_SSDP, TFTP, UDP-lag and WebDDoS
have zero sampled training rows. UDPLag and UDP-lag remain distinct original
labels; neither was silently merged. The per-original-label cap changes the
training mixture, and balanced_subsample weights rebalance binary classes
within each tree bootstrap; they do not balance original attack families.

Training-to-validation marginal shifts are measured in feature-shifts.json:
source-port median 900 -> 43,063; flow-duration median 1 -> 3 and 75th percentile
49 -> 108,571; Flow Packets/s median 2,000,000 -> 666,666.6875, with missingness
2.961089% -> 1.543803%. These marginal differences also reflect the changed
label mixture and do not establish a causal explanation. No broad tuning was
launched, and no retraining was necessary.

Next, keep this model and threshold fixed and evaluate independent,
provenance-verified capture windows with substantially more benign traffic and
attack-family coverage. Verify date conversion, flow/campaign independence,
and offline/live feature parity before making a final performance claim. Any
model change informed by this test requires a fresh held-out evaluation:
**the existing test is now a diagnostic benchmark**. Near-perfect AUC is
reproducible, but does not establish campaign-independent or live performance.
The previous timezone/provenance and overlapping-flow caveats still apply.

New artifacts are isolated under
artifacts/models/cic-ddos-binary/threshold-analysis-all/: report.json,
selection-frozen-before-test.json, feature-shifts.json and
validation-score-distribution.svg. The saved model and original reports remain
unchanged; artifacts stay excluded from Git. Prediction uses 50,000-row reads;
metadata, scores, and at most one holdout feature matrix remain in memory.
Focused tests cover class-probability mapping, score ties, both endpoints,
selection tie-breaking and exhaustive small-boundary FPR checks. Relevant
ML/contract tests: 13 passed. Ruff checks for ml and tests/ml passed.

## Independent evaluation preparation: 2026-10-08

The [provenance audit](independent-evaluation-audit.md) found one raw combined
CSV and its cleaned derivative, with current hashes matching prior evidence.
No demonstrably unused labelled capture or complete capture window is available.
No independent performance was measured; accuracy >=90%, attack recall >=90%,
benign recall >=90% and FPR <=1% remain **not assessed independently**.
Unsampled training rows and resampled prior test rows are not evidence of
independent capture performance. Missing original exporter, capture membership,
date conversion and ground-truth lineage must be recovered.

The candidate is frozen by full model hash, saved preprocessing/80-feature order,
and threshold 0.06613759832355048. A reusable command and [precise new-data
requirements](frozen-evaluation-input.md) now exist: ml/evaluate_frozen.py. It
requires a reviewed provenance manifest and rejects prior-row fingerprint matches;
zero matches alone do not prove source/campaign independence. Reports include
all requested metrics per capture/window and row-level 95% Wilson FPR intervals,
with explicit correlated-flow limitations. Focused fixtures are software checks,
not dataset performance evidence.

The [80-feature compatibility worksheet](../contracts/v1/offline-frozen-feature-review.md)
retains the exact saved feature order. Source formulas/units are largely unknown;
all live extractors are unimplemented scaffolds, and the live feature manifest
is empty. Completed-flow statistics cannot be substituted by 200 ms windows.
No architecture or live-deadline claim changed. Next: recover exporter/source
lineage, obtain new complete labelled captures with substantially more benign
traffic, review independence/parity, then evaluate the frozen pipeline once.

Verification for independent-evaluation tooling: 20 ML/contract tests passed;
Ruff lint and formatting passed. No independent data was scored.

Further provenance investigation confirmed the user-supplied Kaggle acquisition
URL and recomputed the entire raw label distribution. Exact leading 300,000-row
blocks support an upstream cap; timestamp month/day history remains unresolved.
See [the follow-up audit](independent-evaluation-audit.md#acquisition-provenance-follow-up--2026-10-08).
Earlier natural-distribution statements refer to the untouched local derivative,
not verified full-capture prevalence. Frozen splits, model and threshold remain
unchanged.

### Official-source overlap confirmation — 2026-10-09

The [complete UDPLag audit](independent-evaluation-audit.md#complete-udplag-member-provenance-audit--2026-10-09) counted 370,605 official rows (3,705 benign) and found 168,645 literal complete-row fingerprint matches in the combined dataset. All 300,000 rows in its combined UDP-lag block match the official member prefix in order on flow metadata, index, timestamp and label; numeric spelling/rounding differences reduce literal matches. This supports prefix truncation for this member, not a verified rule for every source. The remaining 70,605 same-source rows contain only two benign flows and are not independent capture data. No independent performance was measured; all acceptance requirements remain unassessed independently. Raw/cleaned/model hashes remain unchanged. Diagnostic Ruff checks and 20 ML/contract regression tests passed.

### NTP source-prefix confirmation — 2026-10-09

The [complete NTP audit](independent-evaluation-audit.md#complete-drdos_ntp-member-provenance-audit--2026-10-09) counted 1,217,007 official rows, including 14,365 benign, and found 54,271 literal complete-row matches in the combined dataset. All 300,000 rows of the combined NTP block correspond to the official prefix in order on flow metadata, index, timestamp and label. Numeric spelling/rounding differences again hide substantial reuse from literal hashes. The omitted suffix has 1,577 benign flows and is same-source traffic, not capture-independent evaluation data. Prefix correspondence is now established for NTP and UDPLag specifically; other source preparation remains unverified. No independent acceptance metric was measured. Model and raw hashes are unchanged; diagnostic Ruff checks passed.

### SYN source-prefix confirmation — 2026-10-09

The [complete Syn audit](independent-evaluation-audit.md#complete-syn-member-provenance-audit--2026-10-09) counted 1,582,681 rows, including only 392 benign, and found 192,621 literal complete-row matches. All 300,000 rows of the combined SYN block match the official prefix metadata in order; numeric spelling/rounding differences hide additional reuse. The suffix has 345 benign flows and remains same-source traffic. Ordered source-prefix correspondence is now confirmed for UDPLag, NTP and SYN specifically; independent acceptance remains unassessed. Raw/model hashes match; diagnostic Ruff checks passed.

### LDAP source-prefix confirmation — 2026-10-09

The [complete LDAP audit](independent-evaluation-audit.md#complete-drdos_ldap-member-provenance-audit--2026-10-09) counted 2,181,542 rows, including 1,612 benign. Only 134 rows match literally on every field, yet all 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises complete-value agreement to 292,884. Numeric representation changes therefore hide substantial known reuse. The omitted suffix has 1,559 benign flows and is not capture-independent data. Four specific source blocks now support prefix truncation. Frozen features/model/threshold remain unchanged; independent acceptance remains unassessed. Raw/model hashes and diagnostic Ruff checks passed.

### SSDP source-prefix confirmation — 2026-10-09

The [complete SSDP audit](independent-evaluation-audit.md#complete-drdos_ssdp-member-provenance-audit--2026-10-09) counted 2,611,374 rows, including 763 benign, and found 46,702 literal complete-row matches. All 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises full-value agreement to 208,363. The suffix has 641 benign flows and is same-source traffic, not independent capture data. Five specific source blocks now support prefix truncation. Frozen model/raw hashes and diagnostic Ruff checks passed; independent acceptance remains unassessed.

### UDP source-prefix confirmation — 2026-10-09

The [complete UDP audit](independent-evaluation-audit.md#complete-drdos_udp-member-provenance-audit--2026-10-09) counted 3,136,802 rows, including 2,157 benign, and found 54,992 literal complete-row matches. All 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises full-value agreement to 197,615. The suffix has 1,179 benign flows and remains same-source traffic, not independent capture data. Six specific source blocks now support prefix truncation. Full UDP contains no WebDDoS labels; those occur in UDPLag. Frozen raw/model hashes and diagnostic Ruff checks passed; independent acceptance remains unassessed.

### NetBIOS source-prefix confirmation — 2026-10-09

The [complete NetBIOS audit](independent-evaluation-audit.md#complete-drdos_netbios-member-provenance-audit--2026-10-09) counted 4,094,986 rows, including 1,707 benign, and found 9,506 literal complete-row matches. All 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises full-value agreement to 284,970. The suffix has 1,108 benign flows and remains same-source traffic, not independent capture data. Seven specific source blocks now support prefix truncation. Frozen raw/model hashes and diagnostic Ruff checks passed; independent acceptance remains unassessed.

### MSSQL source-prefix confirmation — 2026-10-09

The [complete MSSQL audit](independent-evaluation-audit.md#complete-drdos_mssql-member-provenance-audit--2026-10-09) counted 4,524,498 rows, including 2,006 benign, and found 473 literal complete-row matches. All 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises full-value agreement to 288,653. The suffix has 1,348 benign flows and remains same-source traffic, not independent capture data. Eight specific source blocks now support prefix truncation. Frozen raw/model hashes and diagnostic Ruff checks passed; independent acceptance remains unassessed.

### DNS source-prefix confirmation — 2026-10-09

The [complete DNS audit](independent-evaluation-audit.md#complete-drdos_dns-member-provenance-audit--2026-10-09) counted 5,074,413 rows, including 3,402 benign, and found 6,788 literal complete-row matches. All 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises full-value agreement to 281,142. The suffix has 1,605 benign flows and remains same-source traffic, not independent capture data. Nine specific source blocks now support prefix truncation. Frozen raw/model hashes and diagnostic Ruff checks passed; independent acceptance remains unassessed.

### SNMP source-prefix confirmation — 2026-10-09

The [complete SNMP audit](independent-evaluation-audit.md#complete-drdos_snmp-member-provenance-audit--2026-10-09) counted 5,161,377 rows, including 1,507 benign, and found 14,823 literal complete-row matches. All 300,000 prefix rows match the combined block metadata in order; exact Decimal normalization raises full-value agreement to 282,372. The suffix has 1,013 benign flows and remains same-source traffic, not independent capture data. Ten specific source blocks now support prefix truncation; TFTP remains unaudited. Frozen raw/model hashes and diagnostic Ruff checks passed; independent acceptance remains unassessed.

### Official archive audit complete — 2026-10-09

The [complete archive audit](independent-evaluation-audit.md#complete-tftp-member-and-consolidated-archive-audit--2026-10-09) counted 50,063,112 source rows, including 56,863 benign, across all eleven members. Every member has an ordered 300,000-row prefix represented in the combined file; together these are its first 3,300,000 rows. Prefixes retain 22,110 benign rows; suffixes contain 34,753 but remain same-source traffic. TFTP has 25,247 benign total and 24,376 in its suffix; neither is capture-independent. Numeric formatting hides reuse from literal hashes. No suitable independent capture or independent acceptance result is established. Original capture/window/exporter lineage remains unresolved. The bounded TFTP overlap method agrees with the prior exhaustive NTP audit; hashes and diagnostic checks pass. Next: obtain unused complete-capture provenance and exporter compatibility, or collect a new benign-rich labelled session.

### Independent acquisition preparation — 2026-10-09

The [capture acquisition plan](independent-capture-plan.md) specifies source/exporter evidence, complete-session collection, predeclared windows and the frozen evaluation gate. No compatible independent source or lab inventory is currently established. Acceptance remains unassessed; live exporter implementation and completed-flow parity remain open.


### XGBoost diagnostic comparison — 2026-10-09

See [the measured comparison](xgboost-comparison-2026-10-09.md). Exact fitting membership and the RF training-fitted imputer were reused; one XGBoost configuration used validation-only early stopping and threshold selection. Selected XGBoost threshold: 0.005002391524612904. Both attempts and the compatibility failure are preserved separately; the successful replay exactly reproduced the fitted Booster and threshold before test. 24 relevant tests and Ruff checks passed. Retain the frozen Random Forest as the primary candidate for independent evaluation: validation had full attack recall with 14 false positives, versus XGBoost with three missed attacks and 25 false positives. XGBoost is a promising secondary frozen candidate because its single-row prediction was about 16 times faster and its pipeline artifact about 7.7 times smaller; if operating cost becomes decisive, assess that tradeoff on fresh data. This recommendation uses validation quality and measured cost. The selected XGBoost test FPR of 13/947 (1.373%) exceeds 1% and is a limitation, not a reason to change its threshold. Although threshold 0.5 performs well on the inspected test, do not promote it as a newly test-selected candidate. Next obtain a genuinely unused compatible benign-rich labelled session for independent evaluation. Test remains a previously inspected same-dataset diagnostic; neither capture independence nor live timing has been established. Existing frozen RF, data, splits, reports and independent-evaluation tooling remain unchanged.
