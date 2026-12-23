from pathlib import Path

import pytest


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from upgrade_policy import recommend

    return recommend


@pytest.mark.parametrize("text", ["plain", "{}", "  []"])
def test_keep_explicit(policy, text):
    assert policy(text, True, False, [-9], -9) == "KEEP_BLOCK"


def test_disagreement_never_auto_allows(policy):
    assert policy("{}", True, True, [-9], -9) == "REVIEW_BLOCK"
    assert policy("{}", True, True, [-9, 7], -9) == "KEEP_BLOCK"
    assert policy("{}", False, False, [-9, 7], -9) == "FLAG"
    assert policy("plain", False, False, [3.2], 2) == "FLAG"


def test_bad_data(policy):
    with pytest.raises(ValueError):
        policy("{}", False, True, [0], 0)
    with pytest.raises(ValueError):
        policy("{}", False, False, [float("nan")], 0)
