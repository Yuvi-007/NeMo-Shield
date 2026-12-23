import json
import secrets

import pytest
from fastapi import HTTPException

from backend.principals import authorize, digest, principals


@pytest.mark.parametrize("role", ["audit", "telemetry"])
def test_permissions(monkeypatch, role):
    key = secrets.token_urlsafe(32)
    record = dict(id="reader", role=role, sha256=digest(key))
    monkeypatch.setenv("ADMIN_API_KEY", secrets.token_urlsafe(32))
    monkeypatch.setenv("NEMO_SHIELD_PRINCIPALS", json.dumps([record]))
    authorize(key, role == "telemetry")
    with pytest.raises(HTTPException) as exc:
        authorize(key, role != "telemetry")
    assert exc.value.status_code == 401
    monkeypatch.delenv("ADMIN_API_KEY")
    with pytest.raises(HTTPException) as exc:
        authorize(key, role == "telemetry")
    assert exc.value.status_code == 503
    monkeypatch.setenv("NEMO_SHIELD_PRINCIPALS", json.dumps([record, dict(record, id="other")]))
    with pytest.raises(ValueError):
        principals()


def test_key_collision(monkeypatch):
    key = secrets.token_urlsafe(32)
    monkeypatch.setenv("ADMIN_API_KEY", key)
    monkeypatch.setenv("NEMO_SHIELD_TELEMETRY_KEY", key)
    with pytest.raises(HTTPException) as exc:
        authorize(key, False)
    assert exc.value.status_code == 503
