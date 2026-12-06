# SecureGuard RAG: How to Implement and Embed It with Ollama (Ubuntu / WSL)

This guide comes inside `rag.zip`. It shows how SecureGuard builds a Retrieval-Augmented
Generation (RAG) layer on a **local** Ollama installation: how the knowledge base is embedded,
stored and searched, and how the retrieved knowledge reaches the language model. It uses no
cloud service and no commercial model. Every command was run before submission, and the
outputs shown are real (`...` marks shortened parts).

---

## 1. What RAG does in SecureGuard

A 3B model does not know CWE details well, and it guesses. RAG gives it local knowledge at
the moment it reviews a function. In SecureGuard the RAG layer has three jobs:

| Job | How | Used by |
|---|---|---|
| Explain a finding | exact CWE lookup: description, mitigation, **safe code example**, related CVEs | report (every finding) |
| Ask the right questions | per-function **checklist**: trigger words in the code + code-level CWEs retrieved for that function | LLM auditor prompt |
| Find related knowledge | **semantic search** over embedded chunks (Ollama `nomic-embed-text`); BM25 keyword search as fallback | checklist, report, `rag_demo.py` |

```
 knowledge base (.jsonl)  ──chunk──▶  5,131 chunks  ──Ollama /api/embed──▶  vectors (768-d)
                                                                             │ saved once
                                                                             ▼
                                              secureguard/rag_index/nomic-embed-text.f32 + .json
 function being reviewed ──chunk──▶ query vectors ──cosine──▶ best chunk per CWE ──▶ top-k
                                                                                     │
                     checklist questions + references  ◀────────────────────────────┘
                                   │
                                   ▼
                  qwen2.5-coder:3b (Ollama /api/chat) ──▶ evidence gate ──▶ report
```

---

## 2. Contents of `rag.zip`

```
secureguard_rag/
├── RAG_TUTORIAL.md                 this guide
├── README.md, LICENSE (MIT)
├── secure_audit.py                 command-line entry point
├── secureguard/
│   ├── kb_secureguard.jsonl        20 curated records (Python + C) with unsafe/safe code
│   ├── kb_mitre_cwe.jsonl          1,769 records from the MITRE CWE catalogue
│   ├── rag_index/
│   │   ├── nomic-embed-text.f32    5,131 x 768 float32 vectors (15 MB)
│   │   └── nomic-embed-text.json   model, dimensions, chunking, SHA-256 fingerprint
│   ├── rag.py                      loading, chunk plan, index save/load, cosine + BM25 search
│   ├── embeddings.py               Ollama /api/embed client (localhost only), chunker
│   ├── checklist.py                RAG-driven checklist for the model
│   └── ...                         analyzers, LLM agent, gates, report
├── examples/rag_demo.py            RAG step by step on one function
├── benchmark/                      17 vulnerable + 7 safe files, scorer, rag_eval.py
├── samples/                        demo files (Python, C, JavaScript, PHP)
└── tests/                          unit tests (run without Ollama)
```

Requirements: Python 3.9 or newer (standard library only, no `pip install`) and Ollama.

---

## 3. Installation on Ubuntu or WSL

### 3.1 Windows: get Ubuntu through WSL

PowerShell **as Administrator**:

```powershell
wsl --install -d Ubuntu
```

Reboot, start "Ubuntu" from the Start menu and create your Linux user. For an NVIDIA GPU,
install or update the normal Windows driver and nothing inside WSL. Then `nvidia-smi` must work
in the Ubuntu terminal. Without a GPU everything still works, only more slowly.

### 3.2 Ubuntu packages and Ollama

```bash
sudo apt update && sudo apt install -y python3 unzip curl
curl -fsSL https://ollama.com/install.sh | sh
ollama --version
```

On WSL without systemd, start the server yourself and keep the terminal open:

```bash
ollama serve > ~/ollama.log 2>&1 &
```

### 3.3 Download the two models (the only step that needs internet)

```bash
ollama pull qwen2.5-coder:3b       # 1.9 GB, code-review LLM; small enough for 8 GB RAM / a 4 GB GPU
ollama pull nomic-embed-text       # 274 MB, embedding model for RAG
```

From now on you can disconnect the network.

### 3.4 Unpack and check

```bash
unzip rag.zip && cd secureguard_rag
python3 secure_audit.py --doctor --embedding-model nomic-embed-text
```

```
Ollama is available at http://localhost:11434.
Installed models: nomic-embed-text:latest, qwen2.5-coder:3b
Selected model is installed: qwen2.5-coder:3b
Selected model is installed: nomic-embed-text
```

---

## 4. Step by step

### Step 1: The knowledge base

Each line of a `.jsonl` file is one record. A curated record looks like this:

```json
{"cwe": "CWE-416", "lang": "c", "title": "Use after free",
 "keywords": ["free", "dangling pointer", "use after free", "->"],
 "description": "After free(p) the memory can be reused for another object; reading p->field leaks it ...",
 "unsafe": "free(s);\nif (verbose) printf(\"closed %s\\n\", s->user);\nreturn s->level;",
 "safe": "int level = s->level;\n...\nfree(s);\ns = NULL;\nreturn level;",
 "mitigation": "Free last, copy out the values you still need first, and set the pointer to NULL after free.",
 "cves": ["CVE-2021-3156"], "source": "secureguard-curated"}
```

The MITRE file uses `name/desc/bad/good`. The loader maps both formats to one schema and
removes exact duplicates.

### Step 2: Embed the knowledge base with Ollama (`--build-index`)

```bash
python3 secure_audit.py --build-index
```

```
[RAG] embedding 5131 knowledge-base chunks with nomic-embed-text (one-time)
[RAG]   640/5131 chunks
...
[RAG]   4480/5131 chunks
[RAG] index ready: 5131 chunks x 768 dimensions, built now and saved to nomic-embed-text.json
```

What happens inside (`LocalRAG.index_embeddings` in `secureguard/rag.py`):

1. **Chunking.** `description`, `mitigation`, `safe`, `unsafe` and `keywords` of every record
   are cut into chunks of at most 360 bytes with a 60-byte overlap. Every chunk gets the
   heading `CWE-id title`.
2. **Embedding.** Batches of 32 chunks are POSTed to `http://localhost:11434/api/embed` with
   the prefix `search_document: `, which `nomic-embed-text` expects. Vectors are
   L2-normalised, so cosine similarity becomes a dot product.
3. **Saving.** All vectors are written as one float32 file (`.f32`). A JSON file stores the
   model, the dimensions, the chunking settings and a SHA-256 **fingerprint** of the model
   plus every chunk text.
4. **Reuse.** The next run recomputes the fingerprint, which is cheap, and loads the vectors
   in under a second. If you edit the knowledge base, the fingerprint changes and the index is
   rebuilt automatically.

The scanner then uses the index on its own (`--embedding-model auto`):

```
[RAG] semantic search: 5131 chunks x 768 dims (nomic-embed-text, loaded from nomic-embed-text.json)
```

### Step 3: RAG on one function (`examples/rag_demo.py`)

```bash
python3 examples/rag_demo.py          # built-in use-after-free example
```

```
== 1) EMBED: load the saved knowledge-base vectors (built once by --build-index)
   5131 chunks x 768 dimensions (loaded from nomic-embed-text.json)

== 2) RETRIEVE: knowledge for function 'close_session' (lines 4-10)
     0.751  CWE-416  Use after free  [safe] int level = s->level; if (verbose) printf("closed %s\n", s->user); free(s); s = NULL; retu
     0.698  CWE-835  Loop with Unreachable Exit Condition  [unsafe] int processMessagesFromServer(char *hostaddr, int port) { ... int servsock; int connected;
     0.694  CWE-1341 Multiple Releases of Same Resource or Handle  [unsafe] char b[2000]; FILE *f = fopen("dbl_cls.c", "r"); if (f) { b[0] = 0; fread(b, 1, sizeof(b) 

== 3) AUGMENT: checklist for the model (trigger words + retrieved records)
   CWE-416  Use after free                                     | After free(p), is p (or p->field) read, written, returned or passed on
   CWE-835  Loop with Unreachable Exit Condition               | In the following code the method processMessagesFromServer attempts to
   CWE-125  Out-of-bounds Read                                 | Can a read or copy use a length/index taken from the data itself beyon


== 4) GENERATE: qwen2.5-coder:3b answers the checklist, the evidence gate checks it
[
  {
    "cwe": "CWE-416",
    "line": 5,
    "evidence": "5 |     free(s);",
    "why": "The function `free(s)` is called after the pointer `s` is used to access the `user` field, which is a potential use after free vulnerability.",
    "present": true
  }
]
   ACCEPTED  CWE-416 line 7: printf("closed session for %s\n", s->user);
```

Read it bottom-up:

* **Retrieve.** The curated `CWE-416` record wins with cosine 0.751, and the matching passage is its *safe* example.
* **Augment.** `free(` in the code triggers the CWE-416 question. RAG adds two more code-level records.
* **Generate.** The model answers "present" but cites `free(s)` (line 5). Gate 1 confirms the quoted line exists. Then
  SecureGuard moves the claim to the first line that actually *uses* `s` after the free (line 7).
  Gate 2 finds no known safe form, so the finding is accepted.

### Step 4: RAG inside the full scan

```bash
python3 secure_audit.py benchmark/cases --out bench_out
python3 benchmark/score.py bench_out/findings.json
```

```
[RAG] semantic search: 5131 chunks x 768 dims (nomic-embed-text, loaded from nomic-embed-text.json)
[Source analysis 1/24] benchmark/cases/c/config_path.c (.c)
  static candidates: 1
  local LLM auditor: 1 unit(s), RAG checklist per unit
...
Summary: 24 file(s), 25 finding(s); local model proposed 48, evidence-checked 47, rejected 1; ...

detected: 17/17 (correct line + CWE)   right line, other CWE: 0   false alarms in 7 safe files: 0
```

In `bench_out/report.md` every finding carries its RAG reference, for example:

```
- **Location:** `benchmark/cases/c/session_cache.c:10`
- **Severity:** critical
- **Detected by:** c-family-taint-analysis
- **Evidence:** `printf("closed session for %s\n", s->user);`
- **Local CWE reference:** CWE-416 Use after free
- **Retrieval method:** Exact CWE match
- **Knowledge-base file:** `kb_secureguard.jsonl`
- **Knowledge-base mitigation:** Free last, copy out the values you still need first, and set the pointer to NULL after free.

**Safer example from the local knowledge base:**

    int level = s->level;
    if (verbose) printf("closed %s\n", s->user);
    free(s);
    s = NULL;
    return level;
```

### Step 5: Measure retrieval quality

```bash
python3 benchmark/rag_eval.py
```

```
== MITRE CWE catalogue only
BM25       hit@3 = 4/17   (1 ms/query)
embedding  hit@3 = 4/17   (101 ms/query)
== SecureGuard curated KB + MITRE (default)
BM25       hit@3 = 17/17   (1 ms/query)
embedding  hit@3 = 15/17   (64 ms/query)
```

How to read it: with **only** the raw MITRE catalogue, a whole source file is a poor query.
The catalogue describes weaknesses abstractly, while the code is concrete, so both methods
get the right CWE into the top 3 in only 4 of 17 cases. Curated records that contain real
vulnerable and safe code solve this. Those records were written for these weakness classes,
so the second result is optimistic. This is also why SecureGuard does **not** let RAG decide
what is vulnerable. The analyzer and the model decide, and RAG supplies the knowledge they
work with.

---

## 5. Using the RAG layer in your own code

```python
from pathlib import Path
from secureguard.rag import LocalRAG
from secureguard.embeddings import OllamaEmbedder

kb = [Path("secureguard/kb_secureguard.jsonl"), Path("secureguard/kb_mitre_cwe.jsonl")]
rag = LocalRAG.from_files(kb)

# embed once (or load the saved index); falls back to BM25 if you skip this line
rag.index_embeddings(OllamaEmbedder("nomic-embed-text", "http://localhost:11434", 180),
                     Path("secureguard/rag_index"))

code = 'requests.get(request.args["url"])'
for hit in rag.search(code, limit=3, lang="python"):                    # RETRIEVE
    print(hit["cwe"], hit["title"], hit["score"], hit["matched_chunk"]["field"])

context = rag.context(code, limit=3, lang="python")                     # AUGMENT: text for a prompt
reference = rag.lookup_cwe("CWE-918", lang="python")                    # exact CWE + safe example
```

The raw Ollama call behind `OllamaEmbedder` can also be made with `curl`:

```bash
curl -s http://localhost:11434/api/embed \
  -d '{"model": "nomic-embed-text", "input": ["search_query: free(p); printf(\"%s\", p->name);"]}' | head -c 100
```

```
{"model":"nomic-embed-text","embeddings":[[...768 numbers...]]}
```

---

## 6. Extending the knowledge base

1. Add a line to `secureguard/kb_secureguard.jsonl` with the fields from Step 1, or pass
   extra files with `--kb a.jsonl b.json`. JSON arrays and `{"records": [...]}` also work.
2. Run `python3 secure_audit.py --build-index`. A stale index is also rebuilt automatically
   on the next scan.
3. Check with `python3 -m unittest discover -s tests` and `python3 benchmark/rag_eval.py`.

To try another local embedding model:

```bash
ollama pull mxbai-embed-large
python3 secure_audit.py --build-index --embedding-model mxbai-embed-large
python3 secure_audit.py path/to/code --embedding-model mxbai-embed-large
```

---

## 7. Troubleshooting

| Message / problem | Fix |
|---|---|
| `no saved embedding index -> BM25` | `python3 secure_audit.py --build-index` |
| `embedding model unavailable ... -> BM25` | `ollama pull nomic-embed-text` and check that `ollama serve` is running |
| `Cannot reach local Ollama at http://localhost:11434` | start `ollama serve &`. In WSL keep that terminal open |
| `Ollama host must be localhost` | by design: SecureGuard only talks to a loopback Ollama |
| Slow scan | about 10 s per function with the model on an Apple M3 GPU (24 benchmark files: about 4 min); slower on a CPU only. `--no-llm` gives analyzer + RAG only in under a second |
| WSL does not see the GPU | update the Windows NVIDIA driver, run `wsl --update` in PowerShell, check `nvidia-smi` |
