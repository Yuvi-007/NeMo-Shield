"""Small language model that reads a whole message, next to the word scorer.

A fine-tuned all-MiniLM-L6-v2 (Apache-2.0), compressed to 8-bit weights and run
on the CPU with onnxruntime, which nemoguardrails already installs. Its score is
blended with the word scorer's, so wording that neither list nor word weights
cover can still be recognised. Training, limits and results: docs/TECHNICAL.md.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections import OrderedDict
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

_DIR = Path(__file__).with_name("attack_model")
_BLEND = json.loads((_DIR / "blend.json").read_text(encoding="utf-8"))
# Chosen by cross-validation on the training half: about 0.2% of harmless
# training prompts score above it.
BLEND_BLOCK_AT: float = _BLEND["block_at"]

# The model reads 256 tokens at a time, two of which mark the start and end.
_WINDOW = 254
# Far more than one window needs, so a huge input is never tokenized in full.
_EDGE_CHARS = 4000
_CACHE_SIZE = 256


def _load_session() -> ort.InferenceSession:
    """One thread and no memory arena: Render's free plan has 0.1 CPU and 512 MB."""
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.enable_cpu_mem_arena = False
    options.enable_mem_pattern = False
    return ort.InferenceSession(str(_DIR / "model.onnx"), options, providers=["CPUExecutionProvider"])


_session = _load_session()
_tokenizer = Tokenizer.from_file(str(_DIR / "tokenizer.json"))
_tokenizer.no_padding()
_tokenizer.no_truncation()
_CLS, _SEP = (_tokenizer.token_to_id(t) for t in ("[CLS]", "[SEP]"))

# Keyed by a digest, so prompts are not kept in memory. The gateway and the
# Colang rail both score the same message; the second one is answered from here.
_cache: OrderedDict[bytes, float] = OrderedDict()


def _run(text: str) -> float:
    """Score the start and, when the message is longer, the end; the higher one counts."""
    if len(text) > 2 * _EDGE_CHARS:
        text = f"{text[:_EDGE_CHARS]} {text[-_EDGE_CHARS:]}"
    # A lone surrogate is valid in JSON and in Python, but not for the tokenizer.
    text = text.encode("utf-8", "replace").decode("utf-8")
    ids = _tokenizer.encode(text, add_special_tokens=False).ids
    windows = [ids[:_WINDOW]] if len(ids) <= _WINDOW else [ids[:_WINDOW], ids[-_WINDOW:]]
    scores = []
    for window in windows:
        tokens = np.array([[_CLS, *window, _SEP]], dtype=np.int64)
        scores.append(float(_session.run(None, {"input_ids": tokens, "attention_mask": np.ones_like(tokens)})[0][0]))
    return max(scores)


async def model_score(text: str) -> float:
    """Higher means more like an attack. Runs in a thread, so other requests keep moving."""
    key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
    if key in _cache:
        _cache.move_to_end(key)
        return _cache[key]
    score = await asyncio.to_thread(_run, text)
    _cache[key] = score
    if len(_cache) > _CACHE_SIZE:
        _cache.popitem(last=False)
    return score


def blend(word_score: float, model: float) -> float:
    """Combine the word scorer and the model; BLEND_BLOCK_AT is on this scale."""
    return _BLEND["word_weight"] * word_score + _BLEND["model_weight"] * model + _BLEND["bias"]
