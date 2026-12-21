"""Small learned scorer for attack wording that the fixed signals do not list.

A linear model over single words and word pairs, stored as plain weights in
attack_scorer.json, so it needs no ML library at runtime and scores a prompt in
one pass. Training data, method and measured results: docs/TECHNICAL.md.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from backend.security import drop_codes

_MODEL = json.loads((Path(__file__).with_name("attack_scorer.json")).read_text(encoding="utf-8"))
_WEIGHTS: dict[str, float] = _MODEL["weights"]
KNOWN_WORDS = tuple(w for w in _WEIGHTS if " " not in w and len(w) > 1)
_BIAS: float = _MODEL["bias"]
# Chosen by cross-validation on the training half: about 0.3% and 2% of
# harmless training prompts score above them.
BLOCK_AT: float = _MODEL["block_at"]
FLAG_AT: float = _MODEL["flag_at"]

# Look-alike folding leaves Latin scraps inside, say, Russian words; one or two
# letters only count as a word when they stand alone.
_WORD = re.compile(r"[a-z0-9']{3,}|(?<![^\W_])[a-z0-9']{1,2}(?![^\W_])")


def attack_score(text: str) -> float:
    """Higher means more like a known attack. Each distinct word or pair counts once."""
    words = _WORD.findall(drop_codes(text).lower())
    features = set(words)
    features.update(f"{a} {b}" for a, b in zip(words, words[1:]))
    hits = [_WEIGHTS[f] for f in features if f in _WEIGHTS]
    return _BIAS + (sum(hits) / len(hits) ** 0.5 if hits else 0.0)
