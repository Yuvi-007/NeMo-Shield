"""Independent vocabulary and semantic support scores."""

import numpy as np
from clean_gate import OUT


def matrix(texts):
    from sklearn.feature_extraction.text import HashingVectorizer

    return HashingVectorizer(
        analyzer="char_wb", ngram_range=(2, 5), n_features=2**18, dtype=np.float32
    ).transform(texts)


def support(texts, z):
    with np.load(OUT / "recheck/support.npz", allow_pickle=False) as weights:
        return np.column_stack(
            (
                matrix(texts) @ weights["char"] + weights["char_bias"],
                z @ weights["semantic"] + weights["semantic_bias"],
            )
        )
