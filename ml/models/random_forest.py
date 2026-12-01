"""Fixed first-baseline settings, shared by both feature sets."""

from sklearn.ensemble import RandomForestClassifier


def make_random_forest(seed=42):
    return RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=2,
        random_state=seed,
    )
