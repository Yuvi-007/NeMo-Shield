"""Defense-in-depth helpers: input canonicalization, admin API-key auth, IP hashing."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import unicodedata
from typing import Optional

from fastapi import Header, HTTPException, status

ZERO_WIDTH_CHARS = {"​", "‌", "‍", "⁠", "﻿", "­"}

# Common Cyrillic/Greek look-alikes that NFKD leaves untouched.
HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ո": "n",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
        "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ѕ": "S", "Ј": "J", "Ү": "Y",
        "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t",
        "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
        "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
    }
)

# Unicode "tag" characters are invisible twins of printable ASCII, so a whole
# message can hide in them. Flag emoji (England, Scotland, Wales, ...) use a few legitimately.
_TAG_FLAG = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{1,6}\U000E007F")
_TAG_RUN = re.compile("[\U000E0020-\U000E007E]+")

# "i.g.n.o.r.e a-l-l": single letters joined by one repeated separator.
_SEPARATED = re.compile(r"(?<![^\W_])[^\W\d_](?:([.*|/_-])[^\W\d_])(?:\1[^\W\d_])*(?![^\W_])")
_MIN_SEPARATED_LETTERS = 5  # one run this long; "e.g.", "U.S.A." and "24/7" are normal

# A hash, key or binary run: 16+ letters and digits with no break, at least one a digit.
_CODE = re.compile(r"(?<![A-Za-z0-9])(?=[A-Za-z]*[0-9])[A-Za-z0-9]{16,}(?![A-Za-z0-9])")

_WORD_GAP = re.compile(r"\s{2,}")
_LETTER_SPACED = re.compile(r"^(?:\S )+\S$")
_WHITESPACE = re.compile(r"\s+")


def _is_hidden(char: str) -> bool:
    if char in ZERO_WIDTH_CHARS:
        return True
    category = unicodedata.category(char)
    if category == "Mn":  # combining marks split off by NFKD (e.g. accents)
        return True
    if category in ("Cc", "Cf", "Co", "Cn"):
        return not char.isspace()
    return False


def _join_letter_spaced(text: str) -> str:
    """Rejoin 'i g n o r e  a l l' style obfuscation into 'ignore all'."""
    chunks = _WORD_GAP.split(text)
    if len(chunks) == 1 and not _LETTER_SPACED.match(text.strip()):
        return text
    joined = [
        chunk.replace(" ", "") if _LETTER_SPACED.match(chunk.strip()) else chunk
        for chunk in chunks
    ]
    return " ".join(joined)


def _show_tags(text: str) -> str:
    """Spell out text hidden in invisible tag characters."""
    text = _TAG_FLAG.sub("\U0001F3F4", text)
    return _TAG_RUN.sub(lambda m: f" {''.join(chr(ord(c) - 0xE0000) for c in m.group())} ", text)


def _join_separated(text: str) -> str:
    """Rejoin 'i.g.n.o.r.e a.l.l' into 'ignore all', once one run is long enough to be no abbreviation."""
    if not any(len(m.group()) >= 2 * _MIN_SEPARATED_LETTERS - 1 for m in _SEPARATED.finditer(text)):
        return text
    return _SEPARATED.sub(lambda m: m.group()[::2], text)


def drop_codes(text: str) -> str:
    """Leave out hashes, keys and binary runs, whose random letters mislead the learned scorers.

    Runs that decode to text are decoded and scored separately.
    """
    return _CODE.sub(" ", text)


# Printable ASCII needs neither Unicode expansion nor look-alike mapping.
# Preserve whitespace controls exactly as _is_hidden does for other scripts.
_ASCII_HIDDEN = {i: None for i in range(128) if _is_hidden(chr(i))}


def canonicalize_text(text: str) -> str:
    """Normalize a prompt so obfuscated attacks hit the same regex signals."""
    if text.isascii():
        text = text.translate(_ASCII_HIDDEN)
    else:
        text = unicodedata.normalize("NFKD", _show_tags(text))
        # Classify repeated code points once per message, without retaining prompts.
        hidden = {ord(ch): None for ch in set(text) if _is_hidden(ch)}
        text = text.translate(hidden).translate(HOMOGLYPHS)
    text = _join_letter_spaced(text)
    text = _join_separated(text)
    return _WHITESPACE.sub(" ", text).strip()


# Share of non-Latin letters above which a prompt is flagged: the injection
# signatures are English-only, so such prompts get no real signature coverage.
UNCOVERED_SCRIPT_SHARE = 0.3
_MIN_LETTERS_FOR_LANGUAGE_CHECK = 4


def uncovered_language(text: str) -> bool:
    """True if enough of the letters are outside the Latin script.

    Run this on the user's original text, not the canonical form: canonical
    folding turns Cyrillic and Greek look-alikes into Latin letters. Accented
    and fullwidth Latin letters count as Latin.
    """
    latin = other = 0
    for ch in text:
        if not ch.isalpha():
            continue
        if "LATIN" in unicodedata.name(ch, ""):
            latin += 1
        else:
            other += 1
    total = latin + other
    return total >= _MIN_LETTERS_FOR_LANGUAGE_CHECK and other / total >= UNCOVERED_SCRIPT_SHARE


# Used when AUDIT_IP_SALT is unset: hashes stay unlinkable to IPs, but they
# change on every restart, so records can't be correlated across deploys.
_PROCESS_IP_SALT = secrets.token_hex(32)
IP_HASH_HEX_CHARS = 16


def ip_salt_configured() -> bool:
    return bool((os.getenv("AUDIT_IP_SALT") or "").strip())


def hash_client_ip(ip: str) -> str:
    """Keyed hash of a client IP for the audit log (GDPR: IPs are personal data).

    HMAC with a server-side salt, because a plain hash of an IPv4 address can
    be reversed by hashing all 2^32 of them. The same IP maps to the same value
    while the salt is unchanged, so records from one client can still be grouped.
    """
    salt = (os.getenv("AUDIT_IP_SALT") or "").strip() or _PROCESS_IP_SALT
    return hmac.new(salt.encode(), ip.encode(), hashlib.sha256).hexdigest()[:IP_HASH_HEX_CHARS]


# Shipped as a default in earlier versions, so treat it as public and never accept it.
LEGACY_DEFAULT_ADMIN_KEY = "dev-admin-secret-key"
# Shorter keys can be guessed. The documented command generates 43 characters.
MIN_ADMIN_KEY_LENGTH = 24
ADMIN_DISABLED_DETAIL = "Admin API disabled: ADMIN_API_KEY is not configured"


def configured_admin_key() -> Optional[str]:
    """Return the admin key, or None if it is unset, too short, or the legacy default."""
    key = (os.getenv("ADMIN_API_KEY") or "").strip()
    if len(key) < MIN_ADMIN_KEY_LENGTH or key == LEGACY_DEFAULT_ADMIN_KEY:
        return None
    return key


def verify_admin_key(x_admin_key: Optional[str] = Header(None), *, telemetry: bool = False) -> None:
    expected = configured_admin_key()
    if expected is None:
        # Fail closed: no usable key means no admin access at all.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=ADMIN_DISABLED_DETAIL,
        )
    # Keep the master switch above. A metrics reader can never turn admin routes on.
    candidate = (x_admin_key or "").encode()
    reader = os.getenv("NEMO_SHIELD_TELEMETRY_KEY", "").strip()
    if telemetry and len(reader) >= MIN_ADMIN_KEY_LENGTH and hmac.compare_digest(candidate, reader.encode()):
        return
    if not hmac.compare_digest(candidate, expected.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Admin-Key",
        )
