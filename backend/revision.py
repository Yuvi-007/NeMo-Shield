"""Identify the local input detector without including any request or secret."""
import hashlib
from functools import lru_cache
from pathlib import Path

FILES = (
    "backend/attack_model/model.onnx", "backend/attack_model/tokenizer.json",
    "backend/attack_model/blend.json", "backend/attack_scorer.json",
    "backend/attack_model.py", "backend/attack_scorer.py",
    "backend/security.py", "config/actions.py",
)


@lru_cache(maxsize=4)
def document_version(base):
    policy = Path(__file__).with_name("document_review.py").read_bytes().replace(b"\r\n", b"\n")
    mail = Path(__file__).with_name("mail_review.py").read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(base.encode() + policy + mail).hexdigest()[:16]


@lru_cache(maxsize=1)
def detector_version():
    root = Path(__file__).resolve().parents[1]
    revision = hashlib.sha256()
    for name in FILES:
        data = (root / name).read_bytes()
        if not name.endswith(".onnx"):
            data = data.replace(b"\r\n", b"\n")
        revision.update(hashlib.sha256(data).digest())
    return revision.hexdigest()[:16]
