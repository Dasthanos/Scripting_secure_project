"""Command line interface."""
from __future__ import annotations

import argparse
from pathlib import Path

from .llm import LocalModelError, OllamaAuditor
from .pipeline import run


DEFAULT_KB = [Path(__file__).with_name("kb_secureguard.jsonl"), Path(__file__).with_name("kb_mitre_cwe.jsonl")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secureguard",
        description="Offline Python and C/C++ secure-coding auditor with local RAG and Ollama",
        epilog=("Examples:\n"
                "  python3 secure_audit.py --demo --model qwen2.5-coder:3b\n"
                "  python3 secure_audit.py /path/to/app.py --model qwen2.5-coder:3b\n"
                "  python3 secure_audit.py /path/to/project --no-llm"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", nargs="?", type=Path, help="Python/C/C++ source file or directory to scan")
    parser.add_argument("--demo", action="store_true", help="scan the bundled safe and vulnerable sample files")
    parser.add_argument("--out", type=Path, default=Path("audit_output"), help="report output directory")
    parser.add_argument("--kb", type=Path, nargs="+", default=DEFAULT_KB,
                        help="one or more offline JSONL/JSON CWE knowledge bases to merge")
    parser.add_argument("--rag-limit", type=int, default=4,
                        help="maximum distinct CWE references retrieved per source file (1-10)")
    parser.add_argument("--model", default="qwen2.5-coder:3b", help="installed local Ollama model")
    parser.add_argument("--embedding-model", default="auto",
                        help="local Ollama embedding model for semantic RAG; 'auto' (default) uses a saved "
                             "index from --index-dir when one exists, otherwise BM25")
    parser.add_argument("--bm25", action="store_true", help="force keyword (BM25) retrieval, no embeddings")
    parser.add_argument("--index-dir", type=Path, default=Path(__file__).with_name("rag_index"),
                        help="folder for the saved embedding index (default: secureguard/rag_index)")
    parser.add_argument("--build-index", action="store_true",
                        help="embed the knowledge base with --embedding-model (default nomic-embed-text), "
                             "save the index and exit")
    parser.add_argument("--host", default="http://localhost:11434", help="local Ollama endpoint")
    parser.add_argument("--timeout", type=int, default=600,
                        help="local model request timeout in seconds (default 600; CPU-only + 7B may need 900)")
    parser.add_argument("--no-llm", action="store_true", help="disable Ollama code review; an explicitly selected embedding model can still run")
    parser.add_argument("--no-static", action="store_true",
                        help="skip the static analyzers (measure the local model agent on its own)")
    parser.add_argument("--doctor", action="store_true", help="check local Ollama and whether the selected model is installed")
    args = parser.parse_args(argv)
    if args.doctor:
        try:
            models = OllamaAuditor(args.model, host=args.host, timeout=args.timeout).available_models()
        except LocalModelError as exc:
            parser.error(str(exc))
        print(f"Ollama is available at {args.host}.")
        print("Installed models: " + (", ".join(models) if models else "none"))
        selected_models = []
        if not args.no_llm or args.embedding_model in (None, "auto"):
            selected_models.append(args.model)
        if args.embedding_model and args.embedding_model != "auto":
            selected_models.append(args.embedding_model)
        for selected in selected_models:
            if selected not in models and f"{selected}:latest" not in models:
                print(f"Selected model is missing: {selected}")
                return 1
            print(f"Selected model is installed: {selected}")
        return 0
    if args.build_index:
        from .embeddings import OllamaEmbedder
        from .rag import LocalRAG
        model = "nomic-embed-text" if args.embedding_model == "auto" else args.embedding_model
        custom_kb = [p.resolve() for p in args.kb] != [p.resolve() for p in DEFAULT_KB]
        if custom_kb and args.index_dir.resolve() == DEFAULT_KB[0].with_name("rag_index").resolve():
            parser.error("a custom --kb needs its own --index-dir (the default index belongs to the bundled knowledge base)")
        rag = LocalRAG.from_files(args.kb)
        try:
            count = rag.index_embeddings(OllamaEmbedder(model, args.host, args.timeout), args.index_dir, log=print)
        except LocalModelError as exc:
            parser.error(f"{exc}  (is Ollama running? did you run 'ollama pull {model}'?)")
        print(f"[RAG] index ready: {count} chunks x {rag.embedder.dimensions} dimensions, {rag.index_source}")
        return 0
    if args.demo and args.path is not None:
        parser.error("use either --demo or a source path, not both")
    scan_path = args.path
    if args.demo:
        scan_path = Path(__file__).resolve().parent.parent / "samples"
        print("Demo mode: scanning the project's bundled safe and vulnerable examples.")
    if scan_path is None:
        parser.error("provide a source path, use --demo, or use --doctor")
    if not scan_path.exists():
        parser.error(f"path does not exist: {scan_path}")
    missing_kbs = [str(kb) for kb in args.kb if not kb.exists()]
    if missing_kbs:
        parser.error("knowledge base file(s) do not exist: " + ", ".join(missing_kbs))
    if not 1 <= args.rag_limit <= 10:
        parser.error("--rag-limit must be between 1 and 10")
    try:
        run(scan_path, args.out, args.kb, None if args.no_llm else args.model,
            args.host, args.timeout, rag_limit=args.rag_limit,
            embedding_model=None if args.bm25 else args.embedding_model,
            # the saved index belongs to the default knowledge base: a custom --kb never overwrites it
            index_dir=args.index_dir if [p.resolve() for p in args.kb] == [p.resolve() for p in DEFAULT_KB] else None,
            static=not args.no_static)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    return 0
