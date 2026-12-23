from pathlib import Path

import numpy as np
import pytest


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from recheck_policy import decide

    return decide


@pytest.mark.parametrize("action", ["FLAG", "NO_EXTRA_SIGNAL"])
def test_only_blocks_are_eligible(policy, action):
    assert policy(action, np.array([-1, -1, 1])) == action


def test_confirmation_boundaries(policy):
    for action in ("KEEP_BLOCK", "REVIEW_BLOCK"):
        assert policy(action, np.array([-1, -1, 0.7])) == action
        assert policy(action, np.array([-1, -1, 0.8])) == "NO_EXTRA_SIGNAL"
        assert policy(action, np.array([0, -1, 0.8])) == action
        assert policy(action, np.array([-1, np.nan, 0.8])) == action
