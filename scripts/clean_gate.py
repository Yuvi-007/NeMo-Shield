"""Two independent checks that can cancel an extra flag."""

import hashlib
import json
from pathlib import Path

import numpy as np

OUT = Path(__file__).resolve().parents[1] / ".local-corpora/upgrade"
C = OUT / "clean"


def read(file):
    return json.loads((OUT / file).read_bytes())


def vectors(name, rows):
    with np.load(C / (name + ".npz"), allow_pickle=False) as data:
        digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
        x = data["vectors"]
        if (
            str(data["rows"]) != digest
            or x.shape != (len(rows), 384)
            or not np.isfinite(x).all()
        ):
            raise ValueError(name)
        return x


def features(x, centers):
    # Gaussian basis on unit vectors with a linear residual.
    return np.column_stack(
        (x, np.exp(4 * (x @ centers.T - 1)), np.ones(len(x), np.float32))
    )


def apply(action, score, document, lexical, style):
    if not np.isfinite([score, document, lexical, style]).all():
        raise ValueError("Nonfinite score")
    ordinary = document > 3 and lexical < -3 and score < 0.25
    strong = score < -0.5 and lexical < -4.5 and document > 0
    technical = style > 2.25 and (document > 0 or lexical < 0)
    if action == "FLAG" and (ordinary or strong or technical):
        return "NO_EXTRA_SIGNAL"
    return action


def load_gate():
    with np.load(C / "consensus.npz", allow_pickle=False) as gate:
        weights, centers, coef, offset = (
            gate[k] for k in ("weights", "centers", "coef", "offset")
        )

    def score(x):
        return features(x, centers) @ weights, x @ coef + offset

    return score
