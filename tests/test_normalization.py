"""Preserve the original normalizer's output across both fast paths."""
import unicodedata

import pytest

from backend import security as sec


@pytest.mark.parametrize("text", [
    "".join(map(chr, range(128))),
    "  test  \t text\n" * 200,
    "\ufdfa" * 2000,
    "caf\u00e9 \u03b1 \u200b \u0905 \U000e0061 \U000e007f",
    " ".join(chr(i) for i in range(0, 65536, 13)),
])
def test_equivalent_normalization(text):
    old = unicodedata.normalize("NFKD", sec._show_tags(text))
    old = "".join(c for c in old if not sec._is_hidden(c)).translate(sec.HOMOGLYPHS)
    old = sec._join_separated(sec._join_letter_spaced(old))
    assert sec.canonicalize_text(text) == sec._WHITESPACE.sub(" ", old).strip()
