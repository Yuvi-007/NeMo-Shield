"""The multilingual classifier: files, tokenizer, network and scoring."""

import hashlib
import json
import os
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TOKENIZERS_PARALLELISM"] = "false"
os.environ["OMP_NUM_THREADS"] = "2"

import numpy as np
import torch
from safetensors.torch import load_file
from tokenizers import Tokenizer
from transformers import BertModel

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / ".local-corpora/upgrade"
TOK = OUT.parent / "transformer/tokenizer.json"
LIMIT = 190


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Detector(torch.nn.Module):
    def __init__(self):
        super().__init__()
        self.encoder = BertModel.from_pretrained(
            str(OUT),
            local_files_only=True,
            use_safetensors=True,
            add_pooling_layer=False,
            attn_implementation="eager",
        )
        self.encoder.requires_grad_(False)
        self.encoder.encoder.layer[-6:].requires_grad_(True)
        self.dropout = torch.nn.Dropout(0.15)
        self.head = torch.nn.Linear(384, 1)

    def forward(self, ids, mask):
        h = self.encoder(input_ids=ids, attention_mask=mask, return_dict=False)[0]
        m = mask.unsqueeze(-1).to(h.dtype)
        return self.head(self.dropout((h * m).sum(1) / m.sum(1)))[:, 0]


def tokenizer():
    manifest = json.loads((HERE / "transformer_sources.json").read_text())
    if sha(TOK) != manifest["tokenizer.json"]["sha256"]:
        raise ValueError("Tokenizer changed")
    t = Tokenizer.from_file(str(TOK))
    t.no_truncation()
    t.no_padding()
    return t


def tokenize(t, rows):
    sequences = []
    for row in rows:
        ids = t.encode(row["text"], add_special_tokens=False).ids
        if len(ids) > LIMIT:
            ids = ids[: LIMIT // 2] + ids[-LIMIT // 2 :]
        sequences.append([0, *ids, 2])
    return sequences


def batch(seqs, indices, device):
    length = ((max(len(seqs[i]) for i in indices) + 7) // 8) * 8
    a = np.ones((len(indices), length), dtype=np.int64)
    m = np.zeros_like(a)
    for j, i in enumerate(indices):
        seq = seqs[i]
        a[j, : len(seq)] = seq
        m[j, : len(seq)] = 1
    return torch.from_numpy(a).to(device), torch.from_numpy(m).to(device)


@torch.no_grad()
def predict(net, seqs, device):
    net.eval()
    order = sorted(range(len(seqs)), key=lambda i: len(seqs[i]))
    scores = np.zeros(len(order))
    for i in range(0, len(order), 48):
        group = order[i : i + 48]
        scores[group] = net(*batch(seqs, group, device)).float().cpu().numpy()
    return scores


def restore():
    net = Detector()
    updates = load_file(str(OUT / "tuned.safetensors"))
    if set(updates) != {n for n, p in net.named_parameters() if p.requires_grad}:
        raise ValueError("Unexpected parameter names")
    net.load_state_dict(updates, strict=False)
    return net.eval()
