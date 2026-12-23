# Local multilingual classifier

An optional second check for the local CUDA laptop. It is off by default, and the deployed
gateway does not use it. Set `NEMO_SHIELD_LOCAL_REVIEW=1` before starting the API to turn it on.
The API then runs `scripts/local_review_worker.py` as a private process with no listening port.

## What it returns

- `FLAG` or `PASSAGE_FLAG`: the classifier found a risk the gateway missed, so the API blocks the request.
- `NO_EXTRA_SIGNAL`: nothing new was found. This is not a guarantee of safety.
- `KEEP_BLOCK` or `REVIEW_BLOCK`: the gateway had already blocked the request. Both keep the block.

## Model

The multilingual MiniLM encoder has its top six layers and a linear head tuned on 30,948 rows.
The head reads the first and last 95 content tokens, plus up to 16 JSON fields or sentences.
It can still miss material in the middle. A word and character model gives a second signal.

## Files

The model files stay in `.local-corpora`, which Git ignores, so a fresh copy of the repository
cannot run this mode. `scripts/local_weights.json` lists every required file with its SHA-256
fingerprint. The process refuses to start if one is missing or changed. It also needs
`.local-corpora/transformer/tokenizer.json` and the Python environment in `.local-corpora/training`.
