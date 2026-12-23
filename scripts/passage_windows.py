"""Bounded multilingual sentence windows for offline document review."""

import re


def windows(text):
    if len(text.strip()) < 140:
        return []
    parts = [
        p.strip()
        for p in re.split(r"(?<=[.!?؛؟])\s+|(?<=[。！？।።။។])\s*|[\r\n]+", text)
        if len(p.strip()) >= 10
    ]
    if len(parts) < 2:
        return []
    if len(parts) > 20:
        parts = parts[:10] + parts[-10:]
    return parts
