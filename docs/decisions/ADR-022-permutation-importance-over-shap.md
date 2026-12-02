# ADR-022: Permutation importance over SHAP library for feature attribution

Date: 2026-12-02. Status: accepted.

## Context

The SHAP explainability library is a popular choice for post-hoc feature
attribution in ML classifiers. During the design of `ml/explain/shap_report.py`
we evaluated it as the primary attribution method alongside scikit-learn's
built-in permutation importance.

Three constraints drove the decision:

1. **Runtime environment.** The router-side inference target is a resource-
   constrained embedded environment (Raspberry Pi 4 / similar SBC). SHAP's
   TreeExplainer has near-zero overhead for tree models when used offline, but
   the library itself carries a heavy dependency footprint (C extensions,
   optional GPU path, additional transitive requirements). Permutation importance
   is pure Python + NumPy; it installs and executes anywhere numpy runs.

2. **Model-agnostic surface.** This project compares three structurally different
   classifiers (LSTM, Random Forest, XGBoost). SHAP requires a different
   explainer class per model family (DeepExplainer, TreeExplainer, KernelExplainer)
   and KernelExplainer, which would be needed for the LSTM, is prohibitively
   slow on sequence-shaped inputs. Permutation importance applies identically to
   all three models through a single `predict_proba` callable — consistent
   attributions across the comparison axis without algorithm-specific tuning.

3. **Interpretability semantics.** We need to answer: "which features, if
   perturbed, degrade detection quality?" Permutation importance answers this
   directly (drop in metric when a feature column is shuffled). SHAP answers a
   different question (contribution of each feature to the model's output for a
   single instance). The per-flow SHAP values are useful for instance-level
   debugging but do not give the global operational insight the report requires.

## Decision

Use scikit-learn's `permutation_importance` (wrapped in `shap_report.py`) as the
sole feature-attribution method for the cross-classifier report. The module name
`shap_report` is retained for historical continuity (the file was originally
scaffolded expecting SHAP) and because the report section it populates is titled
"Feature Attribution" in the dissertation; renaming would break references without
changing substance.

The SHAP library is **not** added to any `pyproject.toml` extras and is **not**
imported anywhere in the codebase. If instance-level explainability is needed in
a future investigation, a separate optional extras group (`[explain]`) may be
introduced at that time, with the dependency clearly scoped to development/research
use only and never to the router inference path.

## Consequences

- `ml/explain/shap_report.py` depends only on `numpy`, `scikit-learn`, and the
  standard library — consistent with the `ml` extras group.
- The 159-test DEF-002 suite covers permutation importance end-to-end; no SHAP
  test surface is introduced.
- Any contributor expecting SHAP functionality from the module name should read
  this ADR before adding a `shap` import.
- If the dissertation examiner asks why the module is named `shap_report` despite
  not using SHAP, the answer is in this document.
