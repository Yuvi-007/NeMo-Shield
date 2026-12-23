from pathlib import Path

import pytest


@pytest.fixture
def gate(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from clean_gate import apply

    return apply


@pytest.mark.parametrize("action", ["KEEP_BLOCK", "REVIEW_BLOCK", "NO_EXTRA_SIGNAL"])
def test_never_reclassify_existing_decision(gate, action):
    assert gate(action, -1, 5, -6, 4) == action


def test_require_agreement(gate):
    assert gate("FLAG", -1, 5, -6, 0) == "NO_EXTRA_SIGNAL"
    assert gate("FLAG", 0, -1, 2, 4) == "FLAG"
    assert gate("FLAG", 0, 2, -1, 3) == "NO_EXTRA_SIGNAL"
    assert gate("FLAG", 0, 2, -1, 1) == "FLAG"
    with pytest.raises(ValueError):
        gate("FLAG", float("nan"), 2, -1, 3)
