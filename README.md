# local-llm-bench

Six small test scripts for a local LLM server. Every answer is computed or looked up from a fixed key; nothing is judged by another model. Plain Python 3, standard library only, for any server with an OpenAI-compatible `/v1/chat/completions` endpoint.

I wrote them to compare two models on one small machine (results below). They are shared as they are: no packaging, no support promised.

## Warning: two scripts run code the model writes

`bench.py` and `bench_hard.py` contain coding questions. They execute the model's answer on the machine that runs the test, to check it against tests. Run them only against a model you trust, or inside a sandbox or virtual machine.

## The scripts

| Script | What it measures |
|---|---|
| `bench.py` | 127 questions with computed answers: arithmetic, hex, number theory, strings, dates, Python output, logic, word problems, JSON, Italian, 20 coding tasks, 10 multi-step tool tasks. Current mid-size models score near the top. |
| `bench_hard.py` | 118 harder questions of the same kinds. Needs `bench.py` in the same folder. |
| `knowledge_recall.py` | 1,596 exact-recall questions (opcodes, file formats, Linux, Windows and network constants, CVE numbers, hashes, prize winners, science, world facts, a large Italian section). Part of the key is computed, part was typed by hand: read the misses before trusting a score, and use `--review` to see where two models disagree. |
| `longdoc_hard.py` | Generates one long document from a seed and asks 42 questions about it: latest-dated value, multi-step chains, counts, sums over ranges, order and position, and things that are absent. The document size is set in record lines; about 4,250 lines is 107K tokens and 9,700 lines is 241.5K on the tokenizer I used. |
| `interrupt_test.py` | What one unrelated request costs a long conversation: reads a document, follows up, sends a side request, follows up again, and times each step. Shows whether the server keeps the conversation or reads it all again. |
| `bench_stream.py` | Speed at chosen prompt sizes: three fresh answers, then long prompts with two planted facts and a follow-up each. Its tok/s is client-side; prefer your server's own timing lines when it prints them. |

## Usage

```
python bench.py --selfcheck
python bench.py --base http://127.0.0.1:8080 --model NAME --out results.json

python bench_hard.py --selfcheck
python bench_hard.py --base http://127.0.0.1:8080 --model NAME --out hard.json
python bench_hard.py --compare A.json B.json

python knowledge_recall.py --selfcheck
python knowledge_recall.py http://127.0.0.1:8080 NAME recall.json
python knowledge_recall.py --review A.json B.json

python longdoc_hard.py --dry L4250
python longdoc_hard.py http://127.0.0.1:8080 NAME longdoc.json L4250

python interrupt_test.py http://127.0.0.1:8080 NAME interrupt.json
python bench_stream.py http://127.0.0.1:8080 NAME 8000,30000,60000
```

`--selfcheck` and `--dry` need no server. The question sets are fixed, so a model trained on this repository would score higher than it should.

## Results from the machine they were written on

RTX 5070 12 GB in an OCuLink dock (PCIe 4.0 x4), Ryzen 7 8845HS, 32 GB RAM, Windows 11, Strata 0.2.27, December 2026. Same rules for both models: temperature 0.6, top_p 0.95, thinking on and closed at 6,144 tokens, reply limit 8,192, a fresh server per run.

| Test | Qwen4-35B-A3B, Unsloth UD-Q4_K_XL | Qwen3.8-Flash-Next 125B, Strata "Gyro-S" pack |
|---|---|---|
| `bench.py` (127) | 126 | 126 |
| `bench_hard.py` (118) | 110 | 103 |
| `knowledge_recall.py` (1,596, after reading the misses) | 1,536 | 1,392 |
| `longdoc_hard.py`, 107K-token document (42) | 41 | 38 |
| `longdoc_hard.py`, 241.5K-token document (42) | 41 | window too small |

Asked again with identical settings, Qwen4 got 6 of its 8 missed hard questions right and Gyro-S 8 of its 15. So many misses are slips, and a gap of a few points between two single runs means little.

## Limits

- One machine and mostly one run per test.
- Written by one person and not reviewed by anyone else. The keys of all missed hard questions were recomputed with separate code, but mistakes in the hand-typed part of the knowledge key are possible.
- The table compares two specific model files, not the two model families.

## License

MIT, see `LICENSE`.
