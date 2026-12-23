import asyncio

import pytest

from backend import local_review as review


@pytest.mark.parametrize("decision", ["FLAG", "PASSAGE_FLAG"])
def test_additive_block(monkeypatch, decision):
    async def predict(*args):
        return decision

    monkeypatch.setattr(review.worker, "check", predict)
    threat = {"rail_action": "ALLOWED", "matched_signals": [], "confidence": 0.12}
    result = asyncio.run(review.augment("test", threat))
    assert result["rail_action"] == "BLOCKED"
    assert result["matched_signals"][0].startswith("local_")
    assert result["confidence"] is None  # 0.12 did not cause the block
    assert threat["rail_action"] == "ALLOWED" and threat["confidence"] == 0.12


def test_review_cannot_release(monkeypatch):
    async def predict(*args):
        return "REVIEW_BLOCK"

    monkeypatch.setattr(review.worker, "check", predict)
    threat = {"rail_action": "BLOCKED", "matched_signals": ["learned_attack_wording"]}
    result = asyncio.run(review.augment("test", threat))
    assert result["rail_action"] == "BLOCKED"
    assert "local_review_suggested" in result["matched_signals"]
    threat["decoded_payloads"] = 1
    assert asyncio.run(review.augment("test", threat)) is threat


def test_no_silent_fallback():
    with pytest.raises(RuntimeError):
        asyncio.run(review.ReviewWorker().check("test", False, False))


def test_disabled_revision(monkeypatch):
    monkeypatch.delenv("NEMO_SHIELD_LOCAL_REVIEW", raising=False)
    assert review.revision("unchanged") == "unchanged"
