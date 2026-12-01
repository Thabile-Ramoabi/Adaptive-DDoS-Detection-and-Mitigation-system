"""Add the repo root to sys.path so ``network.mininet.ml_inference`` imports work."""

import sys
from pathlib import Path

# Repo root: tests/network/ → tests/ → repo root
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
