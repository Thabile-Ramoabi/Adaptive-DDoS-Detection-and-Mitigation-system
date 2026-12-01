# XGBoost versus frozen Random Forest — 2026-10-09

Diagnostic same-dataset comparison, **not independent validation**. The test has already been inspected extensively. One configuration was declared before fitting; test results did not change it or the threshold.

## Membership and preprocessing

All 80 saved features and binary BENIGN=0/other supplied labels=1 mapping were reused. The exact 326,873 fitted training rows (25,000 benign, 301,873 attack) match the original index hash. Full chronological partitions are train 3,704,185, validation 793,754 and test 793,755 rows. Boundaries, row counts and original-label/target counts match existing records; new partition index hashes record reconstruction because the old report lacks those hashes. Existing input and RF hashes were verified before and after the run. Original raw data, cleaned data, splits, RF models/reports/threshold and independent-evaluation tooling were not changed.

Training index SHA256: `5dc36cc39e83345e7f8de847eb4bcfb1ab47f6426eba46997faf99f394abdaf5`. The saved RF imputer was copied without fitting; its medians match the reconstructed training sample exactly. No validation/test preprocessing fit occurred. Full hashes, feature order and membership arrays are in the separate artifact directory.

## Configuration and selection

XGBoost 3.1.2: CPU histogram, depth 6, 128 bins, learning rate 0.1, at most 300 rounds, min child weight 5, subsample/column subsample 0.8, L2=1, two workers, seed 42. Training is unweighted; the preserved RF uses balanced-subsample weights. This single baseline does not isolate weighting effects or establish exhaustive algorithm superiority. Validation logloss and patience 20 select the best iteration. Installed fit/constructor API was checked before implementation.

Fit duration: **148.57 seconds**, including fit-time matrix construction and validation monitoring; metadata/CSV loading and pre-fit imputation are excluded. Best iteration **258** (zero-based), with **279** stored rounds. Sklearn prediction automatically uses best iteration. Native Booster consumers must use iteration_range=(0, best_iteration+1). RF original training duration was not recorded; it was not retrained.

XGBoost threshold: **0.0050023915246129036**; RF remains **0.066137598323550484**. Each decision is ATTACK iff score >= threshold. XGBoost selection maximizes validation attack recall subject to FPR <=1%; ties choose lower FPR then higher threshold, over distinct score boundaries and an above-maximum endpoint. Classes were [0,1], with ATTACK probability column 1. Model, threshold, policy and validation results were saved in selection-frozen-before-test.json before the sole completed test scoring scan. The report also evaluates >=0.5; the original legacy RF used >0.5.

## Detection results

| Split | Model | Threshold | Accuracy % | Attack recall % | Benign recall % | FPR % | False positives |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| validation | RF | 0.5 | 94.657917 | 94.622621 | 100.000000 | 0.000000 | 0 |
| validation | RF | selected | 99.998236 | 100.000000 | 99.731286 | 0.268714 | 14 |
| validation | XGBoost | 0.5 | 99.982110 | 99.981992 | 100.000000 | 0.000000 | 0 |
| validation | XGBoost | selected | 99.996472 | 99.999620 | 99.520154 | 0.479846 | 25 |
| test | RF | 0.5 | 30.721948 | 30.639196 | 100.000000 | 0.000000 | 0 |
| test | RF | selected | 99.999748 | 100.000000 | 99.788807 | 0.211193 | 2 |
| test | XGBoost | 0.5 | 99.999370 | 99.999369 | 100.000000 | 0.000000 | 0 |
| test | XGBoost | selected | 99.998110 | 99.999748 | 98.627244 | 1.372756 | 13 |

| Split/model/threshold | Attack precision | Macro F1 | Balanced accuracy | ROC-AUC | Average precision |
| --- | ---: | ---: | ---: | ---: | ---: |
| validation/RF/0.5 | 1.0000000000 | 0.5848163909 | 0.9731131047 | 0.9999999194 | 0.9999999995 |
| validation/RF/selected | 0.9999822461 | 0.9993228726 | 0.9986564299 | 0.9999999194 | 0.9999999995 |
| validation/XGBoost/0.5 | 1.0000000000 | 0.9932327646 | 0.9999099606 | 0.9999998087 | 0.9999999987 |
| validation/XGBoost/selected | 0.9999682969 | 0.9986447102 | 0.9975988655 | 0.9999998087 | 0.9999999987 |
| test/RF/0.5 | 1.0000000000 | 0.2362491784 | 0.6531959819 | 0.9999999800 | 1.0000000000 |
| test/RF/selected | 0.9999974773 | 0.9994708281 | 0.9989440338 | 0.9999999800 | 1.0000000000 |
| test/XGBoost/0.5 | 1.0000000000 | 0.9986819410 | 0.9999968467 | 0.9999997856 | 0.9999999997 |
| test/XGBoost/selected | 0.9999836028 | 0.9960122642 | 0.9931349583 | 0.9999997856 | 0.9999999997 |

Confusion matrices: actual rows/predicted columns, class order **BENIGN, ATTACK**.

| Split/model/threshold | TN | FP | FN | TP |
| --- | ---: | ---: | ---: | ---: |
| validation/RF/0.5 | 5210 | 0 | 42403 | 746141 |
| validation/RF/selected | 5196 | 14 | 0 | 788544 |
| validation/XGBoost/0.5 | 5210 | 0 | 142 | 788402 |
| validation/XGBoost/selected | 5185 | 25 | 3 | 788541 |
| test/RF/0.5 | 947 | 0 | 549898 | 242910 |
| test/RF/selected | 945 | 2 | 0 | 792808 |
| test/XGBoost/0.5 | 947 | 0 | 5 | 792803 |
| test/XGBoost/selected | 934 | 13 | 2 | 792806 |

| Split/model/threshold | Accuracy >=90% | Attack recall >=90% | Benign recall >=90% | FPR <=1% |
| --- | --- | --- | --- | --- |
| validation/RF/0.5 | PASS | PASS | PASS | PASS |
| validation/RF/selected | PASS | PASS | PASS | PASS |
| validation/XGBoost/0.5 | PASS | PASS | PASS | PASS |
| validation/XGBoost/selected | PASS | PASS | PASS | PASS |
| test/RF/0.5 | FAIL | FAIL | PASS | PASS |
| test/RF/selected | PASS | PASS | PASS | PASS |
| test/XGBoost/0.5 | PASS | PASS | PASS | PASS |
| test/XGBoost/selected | PASS | PASS | PASS | FAIL |

Undefined class rates cannot pass. Validation has 5,210 benign rows; test has only 947 benign rows. High accuracy on this attack-heavy test is insufficient alone.

## Original attack breakdown at selected thresholds

| Split | Original label | Support | RF recall % | XGBoost recall % |
| --- | --- | ---: | ---: | ---: |
| validation | DrDoS_SNMP | 87073 | 100.000000 | 100.000000 |
| validation | DrDoS_SSDP | 299878 | 100.000000 | 99.999667 |
| validation | DrDoS_UDP | 299022 | 100.000000 | 99.999331 |
| validation | UDP-lag | 102158 | 100.000000 | 100.000000 |
| validation | WebDDoS | 413 | 100.000000 | 100.000000 |
| test | Syn | 299953 | 100.000000 | 100.000000 |
| test | TFTP | 299129 | 100.000000 | 99.999331 |
| test | UDP-lag | 193707 | 100.000000 | 100.000000 |
| test | WebDDoS | 19 | 100.000000 | 100.000000 |

Threshold-0.5 per-original-attack support/recall is also preserved in report.json.

## Operating cost

Hardware: 11th Gen Intel(R) Core(TM) i5-1145G7 @ 2.60GHz, 4 cores/8 logical processors, Windows, two model workers each. Identical 4,096 evenly spaced validation benchmark rows were used. Each size had three warm-up calls; timed repeats were 50 for single-row, 20 for 256-row and 10 for 4,096-row batches. Single-row calls rotate through benchmark rows. Timings include fitted imputation, predict_proba and probability validation; they exclude DataFrame slicing, CSV I/O and feature extraction. Models were timed serially RF then XGBoost on a shared machine without isolation; cache/load/order effects limit generalization. These are offline inference timings, not live detection or mitigation latency.

| Rows/call | RF median ms | XGBoost median ms | RF p95 ms | XGBoost p95 ms |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 40.3462 | 2.4914 | 63.1809 | 4.6740 |
| 256 | 46.8374 | 4.1077 | 94.5981 | 6.0813 |
| 4096 | 59.0494 | 27.5638 | 69.7941 | 45.2839 |

Pipeline artifact bytes: RF 2271095; XGBoost 293777. Native XGBoost Booster: 283379 bytes (preprocessor/metadata remain in joblib).

| RAM checkpoint | Available physical GiB | Worker working set GiB | Worker lifetime peak GiB |
| --- | ---: | ---: | ---: |
| before | 1.462 | 0.150 | 0.150 |
| before_fit | 0.801 | 0.762 | 0.914 |
| after_fit | 0.908 | 0.766 | 0.975 |
| completed | 1.298 | 0.538 | 0.975 |

Physical RAM: 15.710 GiB. Validation matrices were disk-backed and CSV reads chunked at 50,000 rows. Available-memory readings are checkpoints, not continuous monitoring or a dedicated training peak. Working-set peak spans the complete worker lifetime.

## Failure, checks and recommendation

XGBClassifier.save_model: _estimator_type undefined with XGBoost 3.1.2/scikit-learn 1.8. Initial joblib candidate preserved; test not reached. Native Booster export; unchanged config replay checked for exact fitted-booster bytes and selected threshold before test. The native-export round-trip regression passed. The replay Booster bytes matched exactly and the validation threshold was unchanged; the initial failed attempt never reached test. The reported training duration is the completed replay's timed fit, not a combined duration for both attempts.

Checks: 24 ML/contract tests passed; Ruff lint and format checks passed. RF selected-threshold validation/test metrics reproduce the existing threshold-analysis report exactly. No test-informed revision followed.

Retain the frozen Random Forest as the primary candidate for independent evaluation: validation had full attack recall with 14 false positives, versus XGBoost with three missed attacks and 25 false positives. XGBoost is a promising secondary frozen candidate because its single-row prediction was about 16 times faster and its pipeline artifact about 7.7 times smaller; if operating cost becomes decisive, assess that tradeoff on fresh data. This recommendation uses validation quality and measured cost. The selected XGBoost test FPR of 13/947 (1.373%) exceeds 1% and is a limitation, not a reason to change its threshold. Although threshold 0.5 performs well on the inspected test, do not promote it as a newly test-selected candidate. Next obtain a genuinely unused compatible benign-rich labelled session for independent evaluation.

Capture independence and historical exporter/live feature parity remain unresolved. Completed-flow features cannot be replaced with 200 ms window statistics. Obtain a genuinely unused compatible labelled capture or a new controlled session before independent acceptance claims. Keep the original RF frozen while reviewing this diagnostic candidate.

## Commands and artifacts

```powershell
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/compare_xgboost.py --output-dir artifacts/models/xgboost-comparison-2026-10-09
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -u ml/compare_xgboost.py --output-dir artifacts/models/xgboost-comparison-replay-2026-10-09 --verify-replay-of artifacts/models/xgboost-comparison-2026-10-09/xgboost-all.joblib
& 'C:/Users/CypherTeQ/AppData/Local/Programs/Python/Python314/python.exe' -m pytest tests/ml tests/contract -q -p no:cacheprovider --basetemp artifacts/metrics/xgboost-replay-final-pytest-2026-10-09
& .venv/Scripts/python.exe -m ruff check ml/compare_xgboost.py tests/ml/test_compare_xgboost.py
& .venv/Scripts/python.exe -m ruff format --check ml/compare_xgboost.py tests/ml/test_compare_xgboost.py
```

Dependency versions: {"joblib": "1.5.2", "numpy": "2.3.5", "pandas": "2.3.3", "scikit-learn": "1.8.0", "xgboost": "3.1.2"}; Python 3.14.2. Optional installation for another environment: python -m pip install -e ".[dev,ml,xgboost]"; no installation or upgrade was needed here.

Separate complete artifacts: artifacts/models/xgboost-comparison-replay-2026-10-09/ (pipeline/native model, fitted preprocessing, exact features, config, dependencies, membership hashes/arrays, scores, learning curve, selection-before-test, repeated timings and memory evidence). Logs/hardware: artifacts/metrics/xgboost-replay-2026-10-09/ and xgboost-run-2026-10-09/. Initial attempt: artifacts/models/xgboost-comparison-2026-10-09/.
