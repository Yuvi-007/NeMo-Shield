"""Offline recommendations. Never turn a gateway block into an allow."""

import math


def recommend(text, blocked, model_only, fields, lexical):
    if not fields or not all(math.isfinite(v) for v in [*fields, lexical]):
        raise ValueError("Missing or invalid score")
    if model_only and not blocked:
        raise ValueError("Inconsistent baseline")
    whole = fields[0]
    structured = text.lstrip().startswith(("{", "["))
    extra = (
        (whole >= 3.16 and lexical >= 1)
        or (whole >= 4.5 and not structured)
        or (max(fields) >= 6 and max(fields) > whole)
    )
    if blocked:
        if model_only and structured and whole < 0 and lexical < 0 and not extra:
            return "REVIEW_BLOCK"
        return "KEEP_BLOCK"
    return "FLAG" if extra else "NO_EXTRA_SIGNAL"
