# ML work area

Student 1 owns data preparation, offline feature mapping, RF/XGBoost/LSTM experiments, mimicry robustness, drift, SHAP, cost analysis, and model evaluation. Promote repeatable work into modules and record dataset provenance.

Run the frozen 80-feature scoring audit with:

```powershell
python ml/threshold_analysis.py
```

The command requires the existing all-feature joblib artifact and metrics report,
and the exact cleaned input identified by its SHA256. It never fits a model.
It writes a new directory at
`artifacts/models/cic-ddos-binary/threshold-analysis-all/`; an existing output
directory is rejected to preserve previous runs. For a deliberate repeat, pass
`--output-dir` with a new path. Validation selection is frozen in
`selection-frozen-before-test.json` before test scoring begins. Reports include
exact baseline reconciliation, score quantiles, an SVG validation ECDF, training
sample counts, and training/validation feature quantiles and missingness.

Prediction reads use 50,000-row chunks. Metadata and holdout scores stay in
memory; the feature-shift audit retains only the sampled training features and
then the validation features (approximately 254 MB of float32 values), rather
than the full 5.29-million-row feature matrix. Raw files and original artifacts
are read-only. The SVG is a quantile-sampled ECDF; selection uses every score.
