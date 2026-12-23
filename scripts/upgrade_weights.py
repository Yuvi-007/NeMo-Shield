"""Load the word model from numbers and vocabulary only. Never load pickled objects."""

import json

import numpy as np
from finetune_upgrade import OUT


def load():
    from sklearn.feature_extraction.text import TfidfVectorizer

    vocab = json.loads((OUT / "vocab.json").read_bytes())
    with np.load(OUT / "linear.npz", allow_pickle=False) as data:
        vectors = []
        for name, analyzer, ngram in [
            ("words", "word", (1, 2)),
            ("chars", "char_wb", (3, 5)),
        ]:
            v = TfidfVectorizer(
                analyzer=analyzer,
                ngram_range=ngram,
                sublinear_tf=True,
                vocabulary=vocab[name],
            )
            v.idf_ = data[name]
            vectors.append(v)
        coef = data["coef"]
        offset = data["intercept"].item()

    def score(texts):
        result = np.full(len(texts), offset)
        start = 0
        for v in vectors:
            x = v.transform(texts)
            result += x @ coef[start : start + x.shape[1]]
            start += x.shape[1]
        return result

    return score
