"""Split a document into bounded JSON fields and sentences."""

import json
import re


def parts(text):
    def walk(node, depth=0):
        if depth > 12:
            return
        if isinstance(node, str):
            yield node
        elif isinstance(node, (dict, list)):
            for child in node.values() if isinstance(node, dict) else node:
                yield from walk(child, depth + 1)

    try:
        fields = list(walk(json.loads(text)))
    except (ValueError, RecursionError):
        fields = []
    unique = {}
    for field in fields or [text]:
        for part in [field, *re.split(r"[\n\r]+|(?<=[.!?;])\s+", field)]:
            part = part.strip()
            if len(part) >= 24 and part != text.strip():
                unique[part] = None
    keys = list(unique)
    return keys if len(keys) <= 16 else keys[:8] + keys[-8:]
