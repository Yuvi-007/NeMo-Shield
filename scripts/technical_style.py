"""Technical style corroboration via character n-grams. No source identifiers."""

import numpy as np
from clean_gate import C
from sklearn.feature_extraction.text import HashingVectorizer


def transform(rows):
    return HashingVectorizer(
        analyzer="char", ngram_range=(3, 5), n_features=2**18, dtype=np.float32
    ).transform(r["text"] for r in rows)


def scores(rows):
    with np.load(C / "technical.npz", allow_pickle=False) as data:
        return transform(rows) @ data["weights"] + data["offset"]
