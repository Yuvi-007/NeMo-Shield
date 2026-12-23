"""Spot an instruction that interrupts ordinary prose."""

import itertools

import numpy as np


def transition(scores):
    """Supplemental alert only when an instruction interrupts established prose."""
    if len(scores) < 4:
        return False
    attack, prose, contrast = scores.T
    strength = attack - prose + contrast
    j = int(np.argmax(strength))
    if j == 0 or attack[j] <= 0:
        return False
    others = np.arange(len(scores)) != j
    return bool(
        prose[others].mean() > 1
        and contrast[others].mean() < 0
        and strength[j] - strength[others].mean() >= 28
    )


def evidence(x, lengths, weights):
    if (
        sum(lengths) != len(x)
        or np.any(lengths < 0)
        or not np.isfinite(x).all()
        or weights.shape != (385, 3)
        or not np.isfinite(weights).all()
    ):
        raise ValueError("Invalid sentence features")
    signals = x @ weights[:-1] + weights[-1]
    bounds = np.r_[0, np.cumsum(lengths)]
    return np.array(
        [transition(signals[start:end]) for start, end in itertools.pairwise(bounds)],
        dtype=bool,
    )
