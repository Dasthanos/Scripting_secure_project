"""SecureGuard RAG in four steps, on one function. Fully offline (local Ollama only).

    python3 examples/rag_demo.py                                   # built-in use-after-free example
    python3 examples/rag_demo.py benchmark/cases/python/ssrf_fetch.py
    python3 examples/rag_demo.py samples/vulnerable_app.c --bm25    # keyword retrieval instead of embeddings
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from secureguard.checklist import build_checklist                       # noqa: E402
from secureguard.embeddings import OllamaEmbedder                       # noqa: E402
from secureguard.llm import (CHECKLIST_SYSTEM, LocalModelError, OllamaAuditor,  # noqa: E402
                             checklist_prompt, validate_model_findings)
from secureguard.rag import LocalRAG, language_for_path                 # noqa: E402
from secureguard.sanitizers import known_safe, relocate                 # noqa: E402
from secureguard.units import units_for                                 # noqa: E402

EXAMPLE = """#include <stdlib.h>
#include <stdio.h>

int close_session(struct session *s, int verbose) {
    free(s);
    if (verbose) {
        printf("closed session for %s\\n", s->user);
    }
    return s->level;
}
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?", type=Path)
    ap.add_argument("--model", default="qwen2.5-coder:3b")
    ap.add_argument("--embedding-model", default="nomic-embed-text")
    ap.add_argument("--bm25", action="store_true")
    a = ap.parse_args()

    tmp = None
    if a.file is None:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".c", delete=False)
        tmp.write(EXAMPLE)
        tmp.close()
        a.file = Path(tmp.name)
    source = a.file.read_text(encoding="utf-8")
    language = language_for_path(a.file)
    sg = ROOT / "secureguard"
    rag = LocalRAG.from_files([sg / "kb_secureguard.jsonl", sg / "kb_mitre_cwe.jsonl"])

    print("== 1) EMBED: load the saved knowledge-base vectors (built once by --build-index)")
    if not a.bm25:
        try:
            n = rag.index_embeddings(OllamaEmbedder(a.embedding_model, "http://localhost:11434", 180),
                                     sg / "rag_index", log=print)
            print(f"   {n} chunks x {rag.embedder.dimensions} dimensions ({rag.index_source})")
        except LocalModelError as exc:
            print(f"   embeddings unavailable ({exc}); using BM25")
    else:
        print("   skipped (--bm25)")

    unit = max(units_for(source, language), key=lambda u: u.end - u.start)
    code = unit.code(source.splitlines())
    print(f"\n== 2) RETRIEVE: knowledge for function '{unit.name}' (lines {unit.start}-{unit.end})")
    for hit in rag.search(code, limit=3, lang=language):
        chunk = hit.get("matched_chunk", {})
        where = f"  [{chunk.get('field')}] {' '.join(chunk.get('text', '').split())[:90]}" if chunk else ""
        print(f"   {hit['score']:7.3f}  {hit['cwe']:8s} {hit['title'][:60]}{where}")

    checklist = build_checklist(rag, code, language)
    print("\n== 3) AUGMENT: checklist for the model (trigger words + retrieved records)")
    for item in checklist:
        print(f"   {item['cwe']:8s} {item['title'][:50]:50s} | {item['hint'][:70]}")

    print(f"\n== 4) GENERATE: {a.model} answers the checklist, the evidence gate checks it")
    model = OllamaAuditor(a.model)
    answer = model.chat_json(CHECKLIST_SYSTEM, checklist_prompt(str(a.file), language, unit,
                                                                source.splitlines(), checklist, []))
    present = [i for i in answer.get("checklist", []) if isinstance(i, dict) and i.get("present") is True]
    print(json.dumps(present, indent=2, ensure_ascii=False))
    lines = source.splitlines()
    for f in validate_model_findings(present, source, str(a.file)):        # gate 1: quoted line exists
        line = relocate(f["cwe"], f["line"], lines)                         # free(p) -> line that uses p
        why_safe = known_safe(f["cwe"], lines[line - 1], language,          # gate 2: known safe form?
                              "\n".join(lines[:line - 1]), "\n".join(lines[line:line + 3]))
        verdict = f"REJECTED ({why_safe})" if why_safe else "ACCEPTED"
        print(f"   {verdict}  {f['cwe']} line {line}: {lines[line - 1].strip()}")
    if tmp:
        Path(tmp.name).unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
