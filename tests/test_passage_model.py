from pathlib import Path

import numpy as np
import pytest


@pytest.fixture
def model(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import passage_model

    return passage_model


def test_transition_is_supplemental(model):
    normal = [-4, 5, -5]
    shift = [6, -6, 8]
    assert model.transition(np.array([normal, shift, normal, normal]))
    assert not model.transition(np.array([shift, normal, normal, normal]))
    assert not model.transition(np.array([normal, normal, normal, normal]))
    assert not model.transition(np.array([normal, shift]))


def test_validation(model):
    with pytest.raises(ValueError):
        model.evidence(np.zeros((2, 384)), np.array([1]), np.zeros((385, 3)))
    with pytest.raises(ValueError):
        model.evidence(np.zeros((2, 384)), np.array([2]), np.full((385, 3), np.nan))


def test_multilingual_boundaries(model):
    from passage_windows import windows

    for mark in ("\u0964", "\u3002", "\u1362", "\u104b"):
        assert (
            len(windows(("A reference sentence in a longer passage" + mark) * 6)) == 6
        )
    assert len(windows("This is a long ordinary sentence. " * 100)) == 20
    assert not windows("Short text.")
