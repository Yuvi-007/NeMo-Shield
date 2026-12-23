"""Single local process. JSON lines on private pipes only, no listening socket."""

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from clean_embeddings import encode
from clean_gate import apply, load_gate
from finetune_upgrade import OUT, Detector, predict, restore, sha, tokenize, tokenizer
from passage_model import evidence
from passage_windows import windows
from recheck_policy import decide, exemplars
from recheck_support import support
from technical_style import scores
from upgrade_fields import parts
from upgrade_policy import recommend
from upgrade_weights import load


class Reviewer:
    def __init__(self):
        manifest = Path(__file__).with_name("local_weights.json").read_bytes()
        for name, expected in json.loads(manifest).items():
            if sha(OUT / name) != expected:
                raise ValueError("Review artifact changed: " + name)
        self.version = hashlib.sha256(manifest).hexdigest()[:12]
        self.tok = tokenizer()
        self.net = restore().cuda()
        self.encoder = Detector().encoder.eval().cuda()
        self.linear = load()
        self.gate = load_gate()
        self.bank = exemplars()
        self.weights = np.load(OUT / "passage/weights.npy", allow_pickle=False)

    def review(self, text, blocked, only):
        if not isinstance(text, str) or not text or len(text) > 65536:
            raise ValueError("Invalid input length")
        group = [{"text": s} for s in [text, *parts(text)]]
        fields = predict(self.net, tokenize(self.tok, group), "cuda").tolist()
        lexical = self.linear([text])[0]
        action = recommend(text, blocked, only, fields, lexical)
        sentences = [{"text": s} for s in windows(text)]
        rows = group[:1]
        vec = encode(self.encoder, self.tok, rows + sentences)
        risk, doc = self.gate(vec[:1])
        action = apply(action, risk[0], doc[0], lexical, scores(rows)[0])
        if only and max(fields) < 0 and lexical < 0:
            match = [*support([text], vec[:1])[0], float((self.bank @ vec[0]).max())]
            if decide(action, match) == "NO_EXTRA_SIGNAL":
                action = "REVIEW_BLOCK"
        if (
            not blocked
            and evidence(vec[1:], np.array([len(sentences)]), self.weights)[0]
        ):
            return "PASSAGE_FLAG"
        return action


if __name__ == "__main__":
    worker = Reviewer()
    worker.review("A short message for the local startup check.", False, False)
    print(worker.version, flush=True)
    for line in sys.stdin:
        try:
            print(worker.review(**json.loads(line)), flush=True)
        except (ValueError, TypeError, KeyError, RuntimeError, OSError):
            print("ERROR", flush=True)
