"""Keep user text inside the strings Colang evaluates.

Colang 2.x builds expressions such as "user said {$text}" by splicing the value
into a quoted string and evaluating the result. nemoguardrails (seen in 0.24.1
and 0.25.0) escapes only the first of two adjacent quotes and never escapes a
backslash, so a prompt could end the string early: the request failed with a
502, or the rest of the prompt ran as a Colang expression.

`install` replaces that escape function with one whose output always evaluates
back to the original text. Upstream made the same change after 0.25.0
(NVIDIA-NeMo/Guardrails#2670); delete this module once the pinned version has it.
"""

from __future__ import annotations

from nemoguardrails.colang.v2_x.runtime import eval as colang_eval

_HOOK = "escape_special_string_characters"

# Besides quotes and backslashes: control characters and lone surrogates are not
# valid in an expression, and Colang rewrites {, } and $name after splicing.
_ESCAPES = {code: f"\\u{code:04x}" for code in (*range(0x20), *range(0xD800, 0xE000), *map(ord, "\\\"'{}$"))}


def escape_for_colang_string(value: str) -> str:
    """Escape `value` so that, inside any Colang string literal, it stays text."""
    return str(value).translate(_ESCAPES)


def install() -> None:
    """Make Colang use the safe escape; fail at startup if the hook has moved."""
    if not hasattr(colang_eval, _HOOK):
        raise RuntimeError(f"nemoguardrails no longer has eval.{_HOOK}: review backend/colang_escape.py")
    setattr(colang_eval, _HOOK, escape_for_colang_string)
