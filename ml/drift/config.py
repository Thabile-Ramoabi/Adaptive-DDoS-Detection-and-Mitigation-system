"""Drift detection configuration constants.

All tunable parameters for the River-based online drift detection system
live here so callers never hard-code detector arguments.

ADWIN parameters
----------------
delta : float
    Confidence parameter.  Smaller = more sensitive (more false alarms).
    River default is 0.002; we use 0.002 for feature monitors (track
    distributional shift early) and 0.002 for the prediction monitor
    (same sensitivity — attack recall is precious).

DDM parameters (error-rate drift)
----------------------------------
warm_start : int
    Minimum samples before DDM starts signalling.  River default is 30.
    Set higher here because lab sequences are short and early transients
    should not trigger alarms.
warning_threshold / drift_threshold : float
    Standard-deviation multipliers from the original DDM paper
    (Gama et al. 2004).  River defaults: warning=2.0, drift=3.0.

Window / streaming defaults
----------------------------
FEATURE_WINDOW_SIZE : int
    Number of time steps in one LSTM input window (must match LSTM config).
N_FEATURES : int
    Width of the LSTM feature vector (30 bins).
FEATURE_NAMES : list[str]
    Canonical ordered list of the 30 LSTM window features.  Kept here so
    the monitoring layer does not import ml.compare_classifiers directly.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# ADWIN — used for per-feature and prediction-score distribution monitoring
# ---------------------------------------------------------------------------
ADWIN_DELTA: float = 0.002           # River default; conservative

# ---------------------------------------------------------------------------
# DDM — used for binary error-rate drift (requires ground-truth labels)
# ---------------------------------------------------------------------------
DDM_WARM_START: int = 100            # samples before first alarm
DDM_WARNING_THRESHOLD: float = 2.0  # std-dev multiplier (warning zone)
DDM_DRIFT_THRESHOLD: float = 3.0    # std-dev multiplier (drift zone)

# ---------------------------------------------------------------------------
# Streaming / window
# ---------------------------------------------------------------------------
FEATURE_WINDOW_SIZE: int = 40   # LSTM sequence length
N_FEATURES: int = 30            # LSTM feature vector width

FEATURE_NAMES: list[str] = [
    "win_in_records",
    "win_in_captured_length_sum_bytes",
    "win_in_original_length_sum_bytes",
    "win_in_original_length_mean_bytes",
    "win_in_original_length_std_bytes",
    "win_in_original_length_min_bytes",
    "win_in_original_length_max_bytes",
    "win_in_iat_mean_us",
    "win_in_iat_std_us",
    "win_in_iat_min_us",
    "win_in_iat_max_us",
    "win_in_tcp_syn_records",
    "win_in_tcp_ack_records",
    "win_in_tcp_rst_records",
    "win_in_tcp_fin_records",
    "win_out_records",
    "win_out_captured_length_sum_bytes",
    "win_out_original_length_sum_bytes",
    "win_out_original_length_mean_bytes",
    "win_out_original_length_std_bytes",
    "win_out_original_length_min_bytes",
    "win_out_original_length_max_bytes",
    "win_out_iat_mean_us",
    "win_out_iat_std_us",
    "win_out_iat_min_us",
    "win_out_iat_max_us",
    "win_out_tcp_syn_records",
    "win_out_tcp_ack_records",
    "win_out_tcp_rst_records",
    "win_out_tcp_fin_records",
]

assert len(FEATURE_NAMES) == N_FEATURES, (
    f"FEATURE_NAMES length mismatch: {len(FEATURE_NAMES)} != {N_FEATURES}"
)
