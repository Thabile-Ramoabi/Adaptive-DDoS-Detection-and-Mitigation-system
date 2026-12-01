"""Focused decision-policy checks; these are not performance evidence."""

import itertools

import numpy as np
import pytest
from threshold_analysis import attack_probability, select_threshold


def test_attack_probability_uses_class_identity():
    class Model:
        classes_ = np.array([1, 0])

        def predict_proba(self, values):
            return np.array([[0.8, 0.2], [0.1, 0.9]])

    np.testing.assert_array_equal(attack_probability(Model(), [1, 2]), [0.8, 0.1])
    Model.classes_ = np.array([0, 2])
    with pytest.raises(ValueError, match="classes"):
        attack_probability(Model(), [1, 2])


def test_ties_are_indivisible_and_fpr_is_constrained():
    y = np.array([0] * 100 + [1, 1, 1])
    scores = np.array([0.1] * 98 + [0.6, 0.7] + [0.6, 0.7, 0.8])
    threshold = select_threshold(y, scores)
    assert threshold == 0.7
    assert ((scores[y == 0] >= threshold).mean()) <= 0.01
    assert (scores[y == 1] >= threshold).sum() == 2


def test_lower_fpr_then_higher_threshold_and_endpoints():
    assert select_threshold([0, 0, 1], np.array([0.1, 0.2, 0.9]), 1) == 0.9
    assert select_threshold([0, 1], np.array([0.5, 0.5]), 0) > 0.5
    assert select_threshold([0, 1], np.array([0.5, 0.5]), 1) == 0.5
    with pytest.raises(ValueError, match="both classes"):
        select_threshold([1, 1], np.array([0.1, 0.9]))


def test_selection_matches_exhaustive_boundaries():
    scores = np.array([0.1, 0.1, 0.4, 0.4, 0.9, 0.9])
    for labels in itertools.product([0, 1], repeat=6):
        y = np.array(labels)
        if len(np.unique(y)) != 2:
            continue
        for limit in [0, 0.01, 0.25, 0.5, 1]:
            candidates = [*np.unique(scores), np.nextafter(scores.max(), np.inf)]
            allowed = [t for t in candidates if (scores[y == 0] >= t).mean() <= limit]
            expected = max(
                allowed,
                key=lambda t: (
                    (scores[y == 1] >= t).sum(),
                    -(scores[y == 0] >= t).sum(),
                    t,
                ),
            )
            assert select_threshold(y, scores, limit) == expected
