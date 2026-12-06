# SecureGuard: Offline Agentic Vulnerability Scanner with Ollama RAG

SecureGuard finds security vulnerabilities in source code **without any internet connection**.
An AST/taint **analyzer agent** and a local **LLM agent** (Qwen2.5-Coder 3B in Ollama) review
the code independently. A **RAG agent** supplies knowledge to both from a locally embedded CWE
knowledge base (`nomic-embed-text`), and two **gates** check every model claim against the
real code before it reaches the report.

| | |
|---|---|
| **Courses** | Secure Coding (CENG472) and Scripting Languages, joint project |
| **Group** | **Group 18** |
| **License** | [MIT](LICENSE) |
| **RAG deliverable** | [`rag.zip`](rag.zip), with the tutorial [`RAG_TUTORIAL.md`](RAG_TUTORIAL.md) inside |
| **Models** | `qwen2.5-coder:3b` (LLM), `nomic-embed-text` (embeddings), both open-weight and served by local Ollama |

## Group Members

| # | Member | Course | Main contribution |
|---|---|---|---|
| 1 | Berat Orkun Elibol | Scripting Languages | Windows setup and end-to-end check with real Ollama models (embedding search with `all-minilm`, `qwen2.5-coder:7b` on CPU), Turkish installation and demo guide ([docs/KURULUM_WINDOWS_TR.md](docs/KURULUM_WINDOWS_TR.md)) |
| 2 | Dastan Talantbekov | Secure Coding | Analyzer rules for Python and C/C++, saved Ollama embedding index, per-function checklist LLM agent with evidence and safe-pattern gates, benchmarks, `rag.zip`, tutorial and documentation |
| 3 | Bengi Kayra Özdemir | Scripting Languages | Semantic RAG (knowledge-base chunking and embedding search), credential masking in Markdown/JSON/SARIF reports, retrieval and redaction tests, Windows verification of the integration build and co-author of the Turkish guide |

---

## Pipeline

```
source folder ──▶ 1. Analyzer agent   Python AST taint · C/C++ bounds, lifetimes, allocations · pattern scan (Java/JS/PHP/Go)
                        │
                        ▼
                  2. RAG agent        exact CWE references · Ollama-embedded semantic search · per-function checklist
                        │
                        ▼
                  3. LLM agent        qwen2.5-coder:3b reviews one function at a time, answers the checklist
                        │
                        ▼
                  4. Gates            evidence must exist on the cited line · known safe forms rejected
                        │
                        ▼
                  5. Reports          report.md · findings.json · findings.sarif (SARIF 2.1.0) · run.json
```

Full design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). RAG internals and the Ollama /
Ubuntu / WSL setup: [RAG_TUTORIAL.md](RAG_TUTORIAL.md). Windows setup and demo in Turkish:
[docs/KURULUM_WINDOWS_TR.md](docs/KURULUM_WINDOWS_TR.md).

**Detected by the analyzer:**
* **Python:** SQL injection, OS command injection, eval/exec, pickle/YAML deserialization,
  path traversal, Zip Slip, SSRF, XSS in Flask views, open redirect, XXE (lxml), unverified
  JWT, weak random for secrets, disabled TLS verification, insecure `mktemp`, hard-coded
  credentials, Flask debug mode.
* **C/C++:** unbounded `strcpy`/`sprintf`/`gets`/`scanf("%s")`, uncontrolled format strings,
  command injection (including through `snprintf`), tainted `memcpy` lengths, Heartbleed-style
  over-reads, use-after-free, double free (with `goto` cleanup paths), integer overflow in
  `malloc`, unchecked array indexes, off-by-one loops.

**Any other language** is covered by the pattern scan and the LLM agent.

## Results

Measured on `benchmark/`: **17 vulnerable and 7 safe files** (Python and C), separate from
`samples/` and without hint comments. A hit needs the right line **and** an accepted CWE id.
Model: `qwen2.5-coder:3b`.

**Test environment** (Dastan Talantbekov, 5–6 December 2026):

| | |
|---|---|
| Machine | MacBook Air, **Apple M3** (8-core CPU: 4 performance + 4 efficiency), **16 GB** unified memory |
| OS | macOS 15.6 |
| Ollama | 0.40.14, inference on the M3 GPU (Metal) |
| Ollama models | `qwen2.5-coder:3b` (3.1B parameters, Q4_K_M) and `nomic-embed-text` (embeddings, 768 dimensions) |
| Python | 3.14 for the measurements; the unit tests and `rag.zip` were also run with Python 3.9 |

**Windows check** (Berat Orkun Elibol and Bengi Kayra Özdemir, 2 December 2026, integration build
`77b6ae6`, CPU only): the 10 retrieval and redaction tests passed; `all-minilm` embedded the knowledge base
(5,031 chunks, 384 dimensions); the demo reported 14 static findings in 507 s. `qwen2.5-coder:7b` timed out
on the CPU and the scan continued with static analysis. Both observations were fixed later: the default
timeout is now 600 s, a timeout is not retried, and the bounded-`snprintf` false alarm is filtered. Details
are in [docs/KURULUM_WINDOWS_TR.md](docs/KURULUM_WINDOWS_TR.md).

**Benchmark 1:** `benchmark/cases`, 17 vulnerable + 7 safe files.

| Mode | Detected (line + CWE) | False alarms in safe files | Other findings in vulnerable files | Time |
|---|---|---|---|---|
| Analyzer only (`--no-llm`) | **17 / 17** | 0 | 0 | 0.3 s |
| LLM agent only (`--no-static`) | 11 / 17 | 0 | 3 | 273 s |
| **Combined (default)** | **17 / 17** | **0** | 6 | 250 s |

**Benchmark 2:** `benchmark/extra`, 10 vulnerable + 2 safe files. It was written **after** the
rules were final and was **not** used to tune anything.

| Mode | Detected | False alarms in safe files | Time |
|---|---|---|---|
| Analyzer only | 9 / 10 (missed: overflow computed on a separate line) | 0 | 0.2 s |
| LLM agent only | 8 / 10 | 1 | 102 s |
| **Combined (default)** | **10 / 10** | 1 (`snprintf(dst, cap, ...)` flagged by the model) | 75 s |

On benchmark 2, the two agents complete each other: the model finds the `malloc` overflow that
the analyzer misses, and the analyzer finds the injection and use-after-free that the model
misses.

* **Honest note:** the analyzer rules and the curated knowledge-base records were written for
  these weakness classes, so the "analyzer" rows are optimistic for unseen code. The
  **LLM-only** row (`--no-static`) uses no hand-written rule for these files and is the better
  indicator of zero-day behaviour.
* **RAG retrieval** (`benchmark/rag_eval.py`, correct CWE in the top 3 for whole-file
  queries): MITRE catalogue alone 4/17 (BM25) and 4/17 (embeddings); curated records + MITRE 17/17 (BM25) and 15/17 (embeddings). This is why RAG supplies knowledge and questions but does not decide what is vulnerable.

Reproduce:

```bash
python3 secure_audit.py benchmark/cases --out bench_out              # combined (default)
python3 secure_audit.py benchmark/cases --no-static --out bench_llm  # LLM agent only
python3 secure_audit.py benchmark/cases --no-llm --out bench_static  # analyzer only
python3 benchmark/score.py bench_out/findings.json
python3 secure_audit.py benchmark/extra --out extra_out && python3 benchmark/score.py extra_out/findings.json --truth benchmark/truth_extra.json
python3 benchmark/rag_eval.py
```

## Quick start

Requirements: Python 3.9+ (standard library only) and [Ollama](https://ollama.com).

```bash
ollama pull qwen2.5-coder:3b            # one time, needs internet
ollama pull nomic-embed-text

python3 secure_audit.py --doctor --embedding-model nomic-embed-text
python3 secure_audit.py path/to/code --out out      # scan a file or folder
open out/report.md                                  # or any Markdown viewer
```

| Option | Meaning |
|---|---|
| `--demo` | scan the bundled `samples/` (Python, C, JavaScript, PHP) |
| `--model NAME` | Ollama model for the LLM agent (default `qwen2.5-coder:3b`) |
| `--no-llm` | analyzer + RAG only (seconds, works without Ollama) |
| `--no-static` | LLM agent only (to measure it) |
| `--embedding-model NAME` | embedding model; default `auto` uses the saved index in `secureguard/rag_index/` |
| `--bm25` | keyword retrieval, no embeddings |
| `--build-index` | embed the knowledge base with Ollama and save the index |
| `--kb FILE ...` | use other / additional knowledge-base files (JSONL or JSON) |
| `--timeout SEC` | seconds per model request (default 600; CPU-only with a 7B model may need 900) |

Presentation: `./demo.sh` (guided, Enter between steps) and `python3 examples/rag_demo.py`.

## Tests

```bash
python3 -m unittest discover -s tests
```

There are 23 tests, and none of them needs Ollama:
* rule pairs (vulnerable vs. safe twin) for Python and C;
* the evidence and safe-pattern gates;
* knowledge-base loading, exact CWE references and the saved embedding index (with a fake embedder);
* the Ollama embedding client against a fake local HTTP server, including the fallback to BM25;
* credential masking in Markdown, JSON and SARIF reports;
* a regression check that the analyzer keeps 17/17 with no false alarms on the benchmark.

## Repository layout

```
secure_audit.py            entry point
secureguard/
  analyzer.py              Python AST taint analysis
  c_family.py              C/C++ analysis: masking, scopes, taint, bounds, lifetimes
  generic.py               pattern scan for Java, JS/TS, PHP, Go, ...
  rag.py, embeddings.py    knowledge base, Ollama embeddings, saved index, BM25
  checklist.py             RAG-driven checklist for the model
  units.py                 split files into functions for the model
  llm.py                   Ollama client, checklist prompt, evidence gate
  sanitizers.py            safe-pattern gate
  pipeline.py, report.py   orchestration and reports
  kb_secureguard.jsonl     curated knowledge (20 records, Python + C, unsafe/safe code)
  kb_mitre_cwe.jsonl       MITRE CWE catalogue (1,769 records)
  rag_index/               saved nomic-embed-text vectors (5,131 chunks x 768)
benchmark/                 held-out cases, truth.json, score.py, rag_eval.py
examples/rag_demo.py       RAG step by step
samples/                   demo files
tests/                     unit tests
tools/make_rag_zip.py      builds rag.zip
docs/                      architecture, team split, demo script (EN/TR), overview (RU)
```

## Limits

Findings are candidates for human review. Python taint tracking stays inside one function,
and C/C++ analysis is lexical (no compiler, macros or aliasing). For other languages the tool
depends on the local model. A clean report does not prove that code is secure.

## License

This project is released under the [MIT License](LICENSE).
Copyright (c) 2026 Group 18: Berat Orkun Elibol, Dastan Talantbekov, Bengi Kayra Özdemir.

Third-party data: `secureguard/kb_mitre_cwe.jsonl` is derived from the public MITRE **CWE** catalogue
(© The MITRE Corporation, CWE Terms of Use). The Ollama models are not part of this repository and are
downloaded by Ollama under their own licenses.
