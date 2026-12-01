"""Online concept drift detection — O5 implementation.

Entry point for running drift detection over a stream of LSTM windows
and model predictions.  Wraps DriftManager and writes a JSON report.

This module is designed to be called from the Mininet evaluation harness
(O7) or used standalone with a replay of captured sequences.

Usage (CLI)
-----------
    python -m ml.drift.detect \\
        --windows    artifacts/robustness/alpha-sweep-01/windows.npy \\
        --scores     artifacts/robustness/alpha-sweep-01/xgb_scores.npy \\
        --labels     artifacts/robustness/alpha-sweep-01/labels.npy \\
        --threshold  0.005002391524612904 \\
        --output-dir artifacts/drift/run-01

    # Unsupervised (no labels):
    python -m ml.drift.detect \\
        --windows    path/to/windows.npy \\
        --scores     path/to/scores.npy \\
        --output-dir artifacts/drift/run-unsupervised

Outputs
-------
  report.json        — full drift event log and monitor summaries
  drift_timeline.svg — drift event timeline visualisation

Architecture
------------
See drift_manager.py for the unified detection facade.
See feature_monitor.py and prediction_monitor.py for the individual
ADWIN/DDM monitors.
See detectors.py for the thin River wrapper classes.
See config.py for all tunable parameters.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml"))

from drift.config import N_FEATURES  # noqa: E402
from drift.drift_manager import DriftManager  # noqa: E402


# ---------------------------------------------------------------------------
# Visualisation helper (SVG timeline — no matplotlib dependency)
# ---------------------------------------------------------------------------

def _build_timeline_svg(events: list[dict], n_steps: int, path: Path) -> None:
    """Write a simple SVG drift event timeline.

    Each event is drawn as a vertical tick at its sample_index position.
    Drift events are red; warning events are amber.
    """
    W, H, PAD = 900, 200, 40
    tick_h = 60

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}">',
        f'<rect width="{W}" height="{H}" fill="#0d1117"/>',
        f'<text x="{PAD}" y="20" fill="#8b949e" font-size="12" font-family="monospace">'
        f'Drift event timeline — {n_steps} steps</text>',
        # Baseline
        f'<line x1="{PAD}" y1="{H//2}" x2="{W-PAD}" y2="{H//2}" stroke="#30363d" stroke-width="1"/>',
    ]

    scale = (W - 2 * PAD) / max(n_steps, 1)
    for ev in events:
        x = int(PAD + ev["sample_index"] * scale)
        colour = "#f85149" if ev["kind"] == "drift" else "#e3b341"
        label = ev["detector"].split("[")[-1].rstrip("]")[:12]
        lines += [
            f'<line x1="{x}" y1="{H//2 - tick_h//2}" x2="{x}" '
            f'y2="{H//2 + tick_h//2}" stroke="{colour}" stroke-width="1.5"/>',
            f'<text x="{x+2}" y="{H//2 - tick_h//2 - 2}" fill="{colour}" '
            f'font-size="8" font-family="monospace">{label}</text>',
        ]

    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"  timeline → {path}", flush=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run online drift detection over a replay of LSTM windows."
    )
    p.add_argument(
        "--windows", type=Path, required=True,
        help="Path to .npy file of shape (N, T, F) or (N, F) with LSTM windows.",
    )
    p.add_argument(
        "--scores", type=Path, required=True,
        help="Path to .npy file of shape (N,) with attack probability scores.",
    )
    p.add_argument(
        "--labels", type=Path, default=None,
        help="Optional .npy file of shape (N,) with ground-truth binary labels "
             "(1=attack, 0=benign).  Enables DDM supervised monitoring.",
    )
    p.add_argument(
        "--threshold", type=float, default=None,
        help="Decision threshold for binary predictions (required when --labels given).",
    )
    p.add_argument(
        "--output-dir", type=Path, required=True,
        help="Directory to write report.json and drift_timeline.svg.",
    )
    return p.parse_args(argv)


def run(
    windows: np.ndarray,
    scores: np.ndarray,
    labels: np.ndarray | None = None,
    threshold: float | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Run drift detection on pre-loaded arrays.

    Parameters
    ----------
    windows : np.ndarray, shape (N, T, F) or (N, F)
        LSTM input windows.
    scores : np.ndarray, shape (N,)
        Attack probability scores from any classifier.
    labels : np.ndarray | None, shape (N,)
        Ground-truth binary labels.  None → unsupervised mode.
    threshold : float | None
        Required when labels are provided to compute binary predictions.
    output_dir : Path | None
        If set, write report.json and drift_timeline.svg there.

    Returns
    -------
    dict
        Full drift report (same as written to report.json).
    """
    supervised = labels is not None
    if supervised and threshold is None:
        raise ValueError("--threshold is required when --labels are provided.")

    manager = DriftManager(supervised=supervised)
    n = len(windows)

    print(f"Drift detection: {n} steps, supervised={supervised}", flush=True)
    t0 = time.time()

    for i in range(n):
        y_true = int(labels[i]) if supervised else None
        y_pred = int(scores[i] >= threshold) if supervised else None
        manager.step(
            window=windows[i],
            score=float(scores[i]),
            y_pred=y_pred,
            y_true=y_true,
        )

    elapsed = time.time() - t0
    report = manager.report()
    report["elapsed_seconds"] = round(elapsed, 3)
    report["n_steps"] = n

    print(
        f"  Done in {elapsed:.2f}s — {report['total_events']} drift events",
        flush=True,
    )

    if output_dir is not None:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        rp = output_dir / "report.json"
        rp.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"  report  → {rp}", flush=True)
        _build_timeline_svg(report["events"], n, output_dir / "drift_timeline.svg")

    return report


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)

    print(f"Loading windows from {args.windows} ...", flush=True)
    windows = np.load(args.windows)
    scores = np.load(args.scores)
    labels = np.load(args.labels) if args.labels else None

    if windows.ndim == 2:
        # (N, F) — treat each row as a flat feature vector (single time step)
        pass
    elif windows.ndim == 3:
        # (N, T, F) — OK
        if windows.shape[2] != N_FEATURES:
            print(
                f"WARNING: windows.shape[2]={windows.shape[2]} != N_FEATURES={N_FEATURES}",
                file=sys.stderr,
            )
    else:
        print(f"ERROR: unexpected windows shape {windows.shape}", file=sys.stderr)
        sys.exit(1)

    run(
        windows=windows,
        scores=scores,
        labels=labels,
        threshold=args.threshold,
        output_dir=args.output_dir,
    )


if __name__ == "__main__":
    main()
