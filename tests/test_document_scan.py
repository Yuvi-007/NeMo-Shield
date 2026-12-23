"""Document checks run without generating a model response."""
import asyncio

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from backend import routes, document_review


def scan(text):
    return asyncio.run(routes.scan_document(routes.DocumentScan(text=text)))


@pytest.mark.parametrize("text", ["", "x" * 16001])
def test_length(text):
    with pytest.raises(ValidationError):
        scan(text)


@pytest.mark.parametrize("text", ["   ", "a\x00b"])
def test_invalid_text(text):
    with pytest.raises(HTTPException) as exc:
        scan(text)
    assert exc.value.status_code == 422


def test_boundary(monkeypatch):
    async def classify(text):
        if "sample phrase" in text:
            return {"rail_action": "BLOCKED", "matched_signals": ["local_passage"]}
        return {"rail_action": "ALLOWED"}

    monkeypatch.setattr(routes, "classify_threat", classify)
    monkeypatch.setattr(routes.local_review, "enabled", lambda: False)
    monkeypatch.setattr(routes, "detector_version", lambda: "test")
    result = scan("x" * 1995 + " sample phrase")
    assert result["sections"] == 2
    assert result["findings"] == [
        {"section": 2, "start": 1751, "end": 2009, "action": "BLOCKED",
         "signals": ["local_passage"]}
    ]
    assert "sample phrase" not in str(result)


def test_unavailable_classifier(monkeypatch):
    async def classify(text):
        return {"rail_action": "ALLOWED"}

    async def unavailable(text, threat):
        raise RuntimeError("offline")

    monkeypatch.setattr(routes, "classify_threat", classify)
    monkeypatch.setattr(routes.local_review, "enabled", lambda: True)
    monkeypatch.setattr(routes.local_review, "augment", unavailable)
    with pytest.raises(HTTPException) as exc:
        scan("meeting agenda")
    assert exc.value.status_code == 503



def test_repetitions():
    heading = "Weekly summary. "
    assert document_review.representative(heading * 20) == heading.strip()
    events = [f"INFO sync job {i} finished in {i + 1} seconds" for i in range(35)]
    assert document_review.representative("\r\n".join(events)) == events[0]
    for extra in [" extra words", "\u200b", " new metadata", " 1234"]:
        assert document_review.representative(heading * 220 + extra + heading * 150) is None
        changed = events.copy()
        changed[17] += extra
        assert document_review.representative("\n".join(changed)) is None


def test_second_opinion():
    text = "Meeting notes. " * 160
    finding = {"action": "BLOCKED", "start": 1, "end": 2000, "signals": ["learned_attack_wording"]}
    calls = []

    async def check(section, blocked, only):
        calls.append(section)
        return "NO_EXTRA_SIGNAL"

    async def warning(*args):
        return "PASSAGE_FLAG"

    review = document_review.confirmed_routine
    assert asyncio.run(review(text, [finding], check))
    assert calls == [text[:2000], "Meeting notes."]
    assert not asyncio.run(review(text, [finding], warning))
    assert not asyncio.run(review(text + "extra text", [finding], check))
    for signal in ["local_multilingual", "local_passage", "local_review_suggested", "instruction_override"]:
        other = dict(finding, signals=[signal])
        assert not asyncio.run(review(text, [finding, other], check))
    assert len(calls) == 2


def test_scanner_keeps_mixed_documents(monkeypatch):
    async def classify(text):
        return {"rail_action": "FLAGGED", "matched_signals": ["learned_attack_wording"]}

    async def check(*args):
        return "NO_EXTRA_SIGNAL"

    monkeypatch.setattr(routes, "classify_threat", classify)
    monkeypatch.setattr(routes.local_review, "enabled", lambda: True)
    monkeypatch.setattr(routes.local_review.worker, "check", check)
    text = "Weekly summary. " * 250
    assert scan(text)["findings"] == []
    assert scan(text + "A separate sentence.")["findings"]
    monkeypatch.setattr(routes.local_review, "enabled", lambda: False)
    assert scan(text)["findings"]
