# Frozen evaluation input requirements

The command evaluates the existing all-feature joblib plus fitted imputer at
**score >= 0.06613759832355048**. There are no tuning, training, threshold or
model-path options. SHA256 pins the complete saved pipeline; saved feature order
is checked against the pipeline and baseline report. Raw files are read-only.

From the repository root, once reviewed new data is available:

```powershell
python ml/evaluate_frozen.py --input data/processed/independent/new-labelled.csv.gz --manifest data/processed/independent/provenance.json --output-dir artifacts/metrics/frozen-independent/capture-batch-001
```

An existing output directory is rejected. No such new dataset is currently
available; the command above is an input example, not an experiment performed.

## CSV

UTF-8 CSV or .csv.gz, exactly the 80 saved feature columns plus Timestamp,
Label, Capture, Window, Flow ID, Source IP and Destination IP. CSV column order
may differ: input is explicitly reordered into the saved feature order. Missing,
duplicate or extra columns, malformed numeric cells and unapproved/blank labels
fail. Identity/capture/window fields must be nonblank. Timestamp must parse as
ISO8601 under the documented timezone conversion; declared windows are half-open
[start,end). Retain supplied original labels (including distinct UDPLag and
UDP-lag), keep the natural distribution and include every row of each declared
complete capture/window. Capture/Window are metadata, never model features.

Use the same source feature definitions, units, direction, timeout, numerical
precision and completed-flow export semantics. Names alone do not establish
compatibility. Input must already have the original conservative cleaning:
negative Fwd Header Length, Bwd Header Length and min_seg_size_forward become
blank; preserve -1 initial-window sentinels. Numeric blanks and the original pandas default NA tokens become missing;
nonfinite values become missing; values are converted to float32 and passed to
the saved training-fitted median imputer. Never replace missing *columns* with
zeros/medians. No scaling/refitting occurs. The independent CSV is not a raw
combined export: excluded source index/header duplicate/SimillarHTTP columns
must not be passed as features. Keep original sources separately and read-only.
Do not supply 200 ms window statistics under completed-flow column names.

## JSON provenance manifest

Required fields (all evidence must be real, not placeholders):

- csv_sha256: SHA256 of the exact evaluation CSV/gzip bytes.
- source_uri and source_capture_sha256: acquisition/manifest location and original
  source hash evidence, including all contributing capture objects.
- exporter_version and exporter_config: pinned implementation and configuration,
  including directional flow keys, expiry, subflow/bulk/idle rules and sentinels.
- feature_definitions: dictionary keyed by exactly all 80 frozen names. Each entry
  has nonempty strings definition, units and evidence, verified against the
  original exporter. The unresolved draft worksheet is not verified evidence.
- timezone_and_date_conversion: original capture clock, timezone, parsing and any
  date conversion, with evidence; label_ground_truth: label derivation/evidence.
- label_mapping: explicit approved original-label vocabulary to integer binary
  targets. Trimmed casefold BENIGN maps to 0; every other approved label maps
  to 1. Unknown labels fail rather than automatically becoming attacks. Explicit
  approval requires unambiguous attack ground truth.
- captures: dictionary keyed by CSV Capture ID. Each value has source_sha256 and
  windows, a dictionary keyed by CSV Window ID with ISO8601 start and end fields.
- independence_review: reviewer, evidence, definition_parity_review,
  capture_day_window_overlap, near_duplicate_review and complete_windows_review
  must explain the review. unused_in_fitting_preprocessing_validation_test must
  be the JSON boolean true. Review evidence must cover all prior experiments,
  sample membership, source capture/day/window grouping and completeness; an
  assertion alone does not establish independence.

The program checks required structure, hashes, labels, feature names and
window bounds. It cannot verify truth of external attestations or formulas
from numeric CSVs alone. Review by both students is necessary while original
exporter provenance remains missing; incompatible or unresolved semantics
preclude a valid independent-performance claim.

## Overlap screen and report

The command reads the pinned prior cleaned dataset and screens normalized
float32 feature values plus Timestamp/Flow ID/IP identities using two seeded
64-bit pandas fingerprints, excluding labels and new capture/window names.
Any matching prior row rejects the evaluation. It conservatively screens all
prior training-partition rows, including unsampled rows. Zero matches are not
proof of independence: fingerprints are not collision-free canonical records,
and approximate duplicates, changed flow identities, shared campaigns and
packet-level overlap need source-level review. Exact CSV label changes cannot
bypass the screen. Reference input hash is verified before the screen.

Feature reads/predictions are batched at 50,000 rows. Candidate fingerprints,
metadata and continuous scores remain in memory for exact ranking metrics;
memory therefore grows with candidate row count. Full feature matrices for all
prior rows are never retained. Runtime includes a scan of the prior gzip.

report.json includes overall, per-capture and per-window row/label counts,
timestamp ranges, confusion matrices (actual rows/predicted columns in
BENIGN,ATTACK order), accuracy, both recalls, FPR and false-positive count,
attack precision, macro F1, balanced accuracy, ROC-AUC, average precision,
per-original-attack recall/support, benign sample count and 95% Wilson FPR
intervals. Undefined rates/AUC/AP are null. Acceptance accuracy/attack recall/
benign recall >=90% and FPR <=1% are reported separately; absent classes do not
pass their undefined requirement. A benign-only/attack-only window remains
reportable, but cannot alone establish all requirements.

Wilson intervals assume independent Bernoulli rows. Flows sharing captures,
hosts or campaigns are correlated, so row-level intervals do not establish
capture-level or deployment confidence. Do not revise the frozen candidate after
observing this evaluation. Any subsequent test-informed change needs fresh data.
