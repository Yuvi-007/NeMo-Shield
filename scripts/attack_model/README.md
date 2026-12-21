# Rebuilding the language model

Writes `backend/attack_model/`. First follow `../attack_scorer/README.md` up to step 4; then, from the same data folder:

```
python <repo>/scripts/attack_model/1_data.py     # about 3 minutes
python <repo>/scripts/attack_model/2_train.py    # about 25 minutes on an RTX 3050 laptop GPU
python <repo>/scripts/attack_model/3_export.py
python <repo>/scripts/attack_scorer/score.py     # final rates, with the model included
```

Step 1 needs the word scorer's packages. Steps 2 and 3 need `torch` with CUDA, `transformers`, `onnx`, `onnxruntime` and `scikit-learn`. Training varies a little between runs and machines, so re-measure before shipping a rebuilt model.

The base model is [sentence-transformers/all-MiniLM-L6-v2](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2) (Apache-2.0). `model.onnx` is a modified copy: fine-tuned on the practice prompts, with a one-number output added, and compressed to 8 bits. Training uses the same prompts as the word scorer, listed with their licences in its README.
