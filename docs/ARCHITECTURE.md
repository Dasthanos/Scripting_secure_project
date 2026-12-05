# Architecture

## Goal

SecureGuard finds vulnerabilities in source code **offline**. Two independent agents, a
static analyzer and a local LLM, look at the same code. A RAG agent supplies knowledge to
both, and two gates check the model's claims before anything reaches the report.

```
 source folder
      │
      ▼
 ┌──────────────────────────── 1. ANALYZER AGENT ────────────────────────────┐
 │ Python  : ast parse, intraprocedural taint (params, request.*, input, env) │
 │ C / C++ : comment/literal masking, function scopes, taint through copies,  │
 │           guards that bound a length, allocation sizes, free() lifetimes   │
 │ others  : light pattern scan (Java, JS/TS, PHP, Go, ...)                   │
 └─────────────────────────────────┬──────────────────────────────────────────┘
                                   │ static findings (file, line, CWE, evidence)
                                   ▼
 ┌──────────────────────────── 2. RAG AGENT ─────────────────────────────────┐
 │ knowledge: kb_secureguard.jsonl (curated, with safe code) + MITRE CWE      │
 │ (a) exact CWE lookup       -> description, mitigation, safe example        │
 │ (b) semantic search        -> Ollama nomic-embed-text, saved chunk index   │
 │     (BM25 fallback)                                                         │
 │ (c) checklist per function -> trigger words + retrieved code-level CWEs    │
 └─────────────────────────────────┬──────────────────────────────────────────┘
                                   ▼
 ┌──────────────────────────── 3. LLM AUDITOR AGENT ─────────────────────────┐
 │ qwen2.5-coder:3b via Ollama (localhost only), one function per request,    │
 │ answers each checklist question: line -> evidence -> reasoning -> verdict  │
 └─────────────────────────────────┬──────────────────────────────────────────┘
                                   ▼
 ┌──────────────────────────── 4. GATES ─────────────────────────────────────┐
 │ evidence gate    : quoted code must exist on the cited line, CWE well formed│
 │ safe-pattern gate: AST / C checks reject known safe forms (parameterized   │
 │                    SQL, argv lists, literal formats, checked lengths, ...) │
 │ merge            : one model finding per line, static findings win         │
 └─────────────────────────────────┬──────────────────────────────────────────┘
                                   ▼
 5. REPORT AGENT: report.md, findings.json, findings.sarif (SARIF 2.1.0), run.json
```

## Why two agents

| | Static analyzer | Local LLM |
|---|---|---|
| Strength | Precise and fast, never invents a line, explains the data flow | Generalises to patterns no rule was written for, any language |
| Weakness | Finds only what a rule describes | A 3B model guesses wrong CWE ids and invents issues |
| How SecureGuard compensates | RAG references explain each finding and give the fix | Checklist questions focus it; two gates reject unsupported claims |

On the held-out benchmark (`benchmark/`), each agent alone and the combination are measured
separately. The results are in the README.

## RAG details

* **Records.** Two JSONL files are normalised into one schema: `cwe`, `title`, `description`,
  `unsafe`, `safe`, `mitigation`, `keywords`, `lang`, `cves`. MITRE-style aliases
  (`name/desc/bad/good`) are accepted.
* **Chunks.** Every record field is split into chunks of at most 360 UTF-8 bytes with a
  60-byte overlap, and each chunk is prefixed with `CWE-id title` (5,131 chunks).
* **Embedding.** Chunks are sent to Ollama `/api/embed` with the `search_document:` prefix,
  and queries with `search_query:` (the `nomic-embed-text` convention). The vectors are
  L2-normalised.
* **Index.** `secureguard/rag_index/<model>.f32` stores the float32 vectors, and `.json`
  stores the metadata and a SHA-256 fingerprint of the model plus every chunk text. If the
  knowledge base changes, the fingerprint no longer matches and the index is rebuilt
  automatically.
* **Search.** The query code is cut into up to 4 chunks. Each knowledge chunk scores
  `max(cosine(query chunk, kb chunk))`. Results are filtered by language and the best chunk
  per CWE is kept. The returned passage is shown in the report as "Retrieved passage".
* **Fallback.** Without Ollama or without an index, BM25 keyword search is used. Nothing
  else changes.

## Limits

* Python taint tracking is intraprocedural, and every function parameter counts as tainted.
* C/C++ analysis is lexical (no compiler, no macros, no pointer aliasing).
* Other languages rely on the pattern scan plus the model.
* Findings are candidates for review. A clean report does not prove that the code is safe.
