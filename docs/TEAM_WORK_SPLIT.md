# Work split

Group 18: Berat Orkun Elibol, Dastan Talantbekov, Bengi Kayra Özdemir. The actual contributions are
listed in the README. The table below is the module ownership used to work in parallel.

| Person | Owns | Files |
| --- | --- | --- |
| 1 | Analyzer agent: Python AST taint rules, C/C++ lifetime and bounds checks, pattern scan for other languages | `secureguard/analyzer.py`, `secureguard/c_family.py`, `secureguard/generic.py`, `tests/test_rules.py` |
| 2 | RAG agent: knowledge base, Ollama embedding index, checklist, retrieval evaluation, RAG tutorial | `secureguard/rag.py`, `secureguard/embeddings.py`, `secureguard/checklist.py`, `secureguard/kb_*.jsonl`, `RAG_TUTORIAL.md`, `benchmark/rag_eval.py` |
| 3 | LLM agent, gates and evaluation: prompts, function units, evidence and safe-pattern gates, benchmark, reports, demo | `secureguard/llm.py`, `secureguard/units.py`, `secureguard/sanitizers.py`, `secureguard/pipeline.py`, `secureguard/report.py`, `benchmark/`, `demo.sh` |

## Integration contract

* **Finding** (every agent): `file`, `line`, `cwe`, `title`, `evidence`, `reason`,
  `recommendation`, `confidence`, `source`, plus `severity` when known.
* **Knowledge record:** `cwe`, `title`, `description`, `unsafe`, `safe`, `mitigation`,
  `keywords`, `lang`, `cves` (MITRE aliases accepted).
* **Model answer:** `{"checklist": [{"cwe", "line", "evidence", "why", "present"}], "other": [...]}`.
* **Runtime:** the standard library only. The only external program is Ollama on localhost.

## Quality gate before a commit

```bash
python3 -m unittest discover -s tests          # includes the static benchmark regression (17/17, 0 false alarms)
python3 secure_audit.py benchmark/cases --out bench_out && python3 benchmark/score.py bench_out/findings.json
```
