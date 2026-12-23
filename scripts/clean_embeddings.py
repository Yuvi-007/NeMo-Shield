"""Turn text into vectors with the base encoder."""

import numpy as np
import torch
from finetune_upgrade import batch, tokenize


@torch.no_grad()
def encode(net, tok, rows):
    x = tokenize(tok, rows)
    order = sorted(range(len(x)), key=lambda i: len(x[i]))
    vectors = np.zeros((len(rows), 384), dtype=np.float32)
    for start in range(0, len(order), 48):
        group = order[start : start + 48]
        ids, mask = batch(x, group, "cuda")
        with torch.autocast("cuda", dtype=torch.float16):
            h = net(input_ids=ids, attention_mask=mask, return_dict=False)[0]
        v = (h.float() * mask.unsqueeze(-1)).sum(1)
        vectors[group] = torch.nn.functional.normalize(v).cpu().numpy()
    return vectors
