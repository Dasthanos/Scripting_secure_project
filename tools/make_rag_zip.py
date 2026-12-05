"""Build the course deliverable rag.zip: knowledge base, embedding index, RAG code, tutorial, examples.

    python3 tools/make_rag_zip.py          # -> rag.zip in the project root
"""
from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCLUDE = ["RAG_TUTORIAL.md", "README.md", "LICENSE", "secure_audit.py", "demo.sh", "pyproject.toml",
           "requirements.txt", "secureguard", "examples", "benchmark", "samples", "tests", "docs"]
SKIP = {"__pycache__", ".DS_Store"}
REQUIRED = ["secureguard/kb_secureguard.jsonl", "secureguard/kb_mitre_cwe.jsonl",
            "secureguard/rag_index/nomic-embed-text.json", "secureguard/rag_index/nomic-embed-text.f32"]
PREFIX = "secureguard_rag/"


def files():
    for item in INCLUDE:
        path = ROOT / item
        if path.is_file():
            yield path
        elif path.is_dir():
            for sub in sorted(path.rglob("*")):
                if sub.is_file() and not (SKIP & set(sub.parts)) and sub.suffix != ".pyc":
                    yield sub


def main() -> int:
    missing = [r for r in REQUIRED if not (ROOT / r).exists()]
    if missing:
        raise SystemExit(f"missing {missing}: run  python3 secure_audit.py --build-index  first")
    out = ROOT / "rag.zip"
    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files():
            info = zipfile.ZipInfo.from_file(path, PREFIX + path.relative_to(ROOT).as_posix())
            info.compress_type = zipfile.ZIP_DEFLATED
            if path.suffix == ".sh":
                info.external_attr = 0o100755 << 16
            archive.writestr(info, path.read_bytes())
            count += 1
    print(f"rag.zip: {count} files, {out.stat().st_size / 1e6:.1f} MB (unpacks into {PREFIX})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
