"""Offline second opinion. Only model-only blocks are eligible."""

import numpy as np
from clean_gate import read, vectors


def exemplars():
    train = read("train.json")
    return vectors("train", train)[
        [r["source"] == "agent" and r["label"] == 0 for r in train]
    ]


def decide(action, match):
    if action not in ("KEEP_BLOCK", "REVIEW_BLOCK"):
        return action
    if np.isfinite(match).all():
        char, semantic, similarity = match
        if max(char, semantic) < 0 and similarity > 0.70:
            return "NO_EXTRA_SIGNAL"
    return action
