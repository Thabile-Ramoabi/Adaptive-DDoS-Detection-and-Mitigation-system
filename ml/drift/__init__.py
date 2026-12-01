"""ml.drift — online concept drift detection (O5).

Public API
----------
    from ml.drift import DriftManager, DriftEvent
    from ml.drift import FeatureMonitor, PredictionScoreMonitor, ErrorRateMonitor
    from ml.drift import ADWINDetector, DDMDetector

See drift_manager.py for the unified facade.
See detect.py and online_update.py for CLI entry points.
"""

from .drift_manager import DriftManager
from .events import DriftEvent
from .feature_monitor import FeatureMonitor
from .prediction_monitor import ErrorRateMonitor, PredictionScoreMonitor
from .detectors import ADWINDetector, DDMDetector

__all__ = [
    "DriftManager",
    "DriftEvent",
    "FeatureMonitor",
    "PredictionScoreMonitor",
    "ErrorRateMonitor",
    "ADWINDetector",
    "DDMDetector",
]
