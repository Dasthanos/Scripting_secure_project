"""RAG retrieval quality: BM25 vs Ollama embeddings (top-3 contains the planted CWE?).

Queries are the 17 vulnerable benchmark files (whole file as the query). Two knowledge bases:
the raw MITRE CWE catalogue alone, and the default (our curated records + MITRE). The curated
records were written for the weakness classes in the benchmark, so the second number is optimistic.

    python3 benchmark/rag_eval.py                 # needs Ollama + nomic-embed-text for the embedding row
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from secureguard.embeddings import OllamaEmbedder          # noqa: E402
from secureguard.llm import LocalModelError                 # noqa: E402
from secureguard.rag import LocalRAG, language_for_path     # noqa: E402


def evaluate(rag: LocalRAG, label: str) -> None:
    truth = json.loads((ROOT / "benchmark" / "truth.json").read_text())
    hits, start = 0, time.time()
    for case in truth["vulnerable"]:
        path = ROOT / "benchmark" / "cases" / case["file"]
        got = [h["cwe"] for h in rag.search(path.read_text(), limit=3, lang=language_for_path(path))]
        ok = bool(set(case["cwe"]) & set(got))
        hits += ok
        if not ok:
            print(f"   miss {case['file']:28s} want {case['cwe'][0]:8s} got {got}")
    n = len(truth["vulnerable"])
    print(f"{label:10s} hit@3 = {hits}/{n}   ({(time.time() - start) / n * 1000:.0f} ms/query)\n")


def main() -> int:
    sg = ROOT / "secureguard"
    configs = [("MITRE CWE catalogue only", [sg / "kb_mitre_cwe.jsonl"], None),
               ("SecureGuard curated KB + MITRE (default)", [sg / "kb_secureguard.jsonl", sg / "kb_mitre_cwe.jsonl"],
                sg / "rag_index")]
    for title, kb, index_dir in configs:
        print(f"== {title}")
        evaluate(LocalRAG.from_files(kb), "BM25")
        rag = LocalRAG.from_files(kb)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rag.index_embeddings(OllamaEmbedder("nomic-embed-text", "http://localhost:11434", 180),
                                     index_dir or Path(tmp), log=lambda m: None)
                evaluate(rag, "embedding")
        except LocalModelError as exc:
            print(f"embedding: skipped ({exc})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
