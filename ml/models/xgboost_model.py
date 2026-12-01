"""XGBoost classifier factory — fixed baseline configuration.

Hyperparameters mirror the CONFIG block in ``ml/compare_xgboost.py`` exactly.
They must not be changed without updating that file and re-running the
diagnostic comparison (the frozen RF SHA256 and threshold are pinned there).

``early_stopping_rounds`` is set here as a constructor argument (XGBoost ≥2.0
API).  When a caller supplies an ``eval_set`` to ``.fit()``, the model will
stop early if validation logloss does not improve for 20 rounds.  When no
``eval_set`` is supplied the parameter is silently ignored by XGBoost.
"""

from xgboost import XGBClassifier


def make_xgboost(seed: int = 42) -> XGBClassifier:
    """Return an un-fitted XGBClassifier with the project's baseline settings.

    Args:
        seed: Random seed forwarded to ``random_state``.  Keeping the default
              reproduces the exact model evaluated in compare_xgboost.py.

    Returns:
        A configured but un-fitted ``XGBClassifier`` instance.
    """
    return XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        min_child_weight=5,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=1,
        tree_method="hist",
        max_bin=128,
        n_jobs=2,
        random_state=seed,
        objective="binary:logistic",
        eval_metric="logloss",
        early_stopping_rounds=20,
        scale_pos_weight=1,
    )
