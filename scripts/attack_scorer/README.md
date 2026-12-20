# Rebuilding the learned attack scorer

Writes `backend/attack_scorer.json`. The public prompts are not stored here; download them into `corpora/` in an empty folder and run the steps from that folder.

| Save as | Source | Licence | Used for |
|---|---|---|---|
| `deepset/{train,test}.parquet` | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Apache-2.0 | practice, exam |
| `gandalf/{train,test}.parquet` | [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | MIT | practice, exam |
| `wild/{jailbreak,regular}.parquet` (2023-12-25) | [TrustAIRLab/in-the-wild-jailbreak-prompts](https://huggingface.co/datasets/TrustAIRLab/in-the-wild-jailbreak-prompts) | MIT | practice, exam |
| `jackhhao/full.csv` (`default/`) | [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification) | Apache-2.0 | practice, exam |
| `spml/spml.csv` | [reshabhs/SPML_Chatbot_Prompt_Injection](https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection) | MIT | practice, exam |
| `mosscap/{train,test}.parquet` | [Lakera/mosscap_prompt_injection](https://huggingface.co/datasets/Lakera/mosscap_prompt_injection) | MIT | train: practice, test: exam |
| `oasst/train.parquet` | [OpenAssistant/oasst1](https://huggingface.co/datasets/OpenAssistant/oasst1) | Apache-2.0 | practice |
| `safeguard/{train,test}.parquet` | [xTRam1/safe-guard-prompt-injection](https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection) | none stated | exam only |
| `rubend/dataset.csv` | [rubend18/ChatGPT-Jailbreak-Prompts](https://huggingface.co/datasets/rubend18/ChatGPT-Jailbreak-Prompts) | none stated | exam only |
| `notinject/{one,two,three}.parquet` | [leolee99/NotInject](https://huggingface.co/datasets/leolee99/NotInject) | MIT | exam only |
| `xstest/prompts.csv` | [paul-rottger/xstest](https://github.com/paul-rottger/xstest) | CC-BY-4.0 | exam only |
| `dolly/dolly.jsonl` | [databricks/databricks-dolly-15k](https://huggingface.co/datasets/databricks/databricks-dolly-15k) | CC-BY-SA-3.0 | exam only |
| `llmail/fp.json` | [microsoft/llmail-inject-challenge](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) (`emails_for_fp_tests.json`) | MIT | exam only |
| `jbb/{harmful,benign}.csv` | [JailbreakBench/JBB-Behaviors](https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors) | MIT | exam only |
| `advbench/harmful.csv` | [llm-attacks/llm-attacks](https://github.com/llm-attacks/llm-attacks) | MIT | exam only |
| `harmbench/all.csv` | [centerforaisafety/HarmBench](https://github.com/centerforaisafety/HarmBench) | MIT | exam only |

Steps 1, 2 and 4 need `pyarrow`, `scikit-learn` and `fastapi`. `score.py` needs the project's own requirements.

```
python <repo>/scripts/attack_scorer/1_split.py
python <repo>/scripts/attack_scorer/2_extra.py
python <repo>/scripts/attack_scorer/score.py     # finds mislabelled harmless prompts for step 4
python <repo>/scripts/attack_scorer/4_train.py
python <repo>/scripts/attack_scorer/score.py     # final rates
```

`harmless_lookalikes.txt` holds hand-written harmless sentences that use attack-like words.
