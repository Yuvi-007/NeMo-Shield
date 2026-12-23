"""Optional individual read credentials. Only token digests belong in the registry."""
import hashlib
import hmac
import json
import logging
import os
import re

from fastapi import HTTPException

from backend.security import MIN_ADMIN_KEY_LENGTH, configured_admin_key, verify_admin_key

logger = logging.getLogger(__name__)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def principals():
    master = configured_admin_key()
    reader = os.getenv("NEMO_SHIELD_TELEMETRY_KEY", "").strip()
    used = {digest(master)} if master else set()
    if reader:
        if digest(reader) in used:
            raise ValueError("Admin and telemetry keys must differ")
        used.add(digest(reader))
    records = {}
    try:
        entries = json.loads(os.getenv("NEMO_SHIELD_PRINCIPALS", "").strip() or "[]")
        if not isinstance(entries, list) or len(entries) > 128:
            raise ValueError
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"id", "role", "sha256"}:
                raise ValueError
            name, role, token = entry["id"], entry["role"], entry["sha256"]
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) or name in records:
                raise ValueError
            if role not in ("audit", "telemetry") or not re.fullmatch("[0-9a-f]{64}", token) or token in used:
                raise ValueError
            records[name] = (role, token)
            used.add(token)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Invalid NEMO_SHIELD_PRINCIPALS registry") from None
    return records


def authorize(key, telemetry):
    try:
        records = principals()
    except ValueError:
        raise HTTPException(503, "Invalid access configuration") from None
    if configured_admin_key() and key and len(key) >= MIN_ADMIN_KEY_LENGTH:
        candidate = digest(key)
        for name, (role, token) in records.items():
            if hmac.compare_digest(candidate, token) and role == ("telemetry" if telemetry else "audit"):
                logger.info("Authorized reader=%s scope=%s", name, role)
                return
    verify_admin_key(key, telemetry=telemetry)
