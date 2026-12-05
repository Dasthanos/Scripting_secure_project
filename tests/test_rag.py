"""Knowledge-base loading, retrieval, checklist and the saved embedding index (no Ollama needed)."""
import math
import sys
import tempfile
import unittest
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from secureguard.checklist import build_checklist  # noqa: E402
from secureguard.rag import LocalRAG  # noqa: E402

KB = [ROOT / "secureguard" / "kb_secureguard.jsonl", ROOT / "secureguard" / "kb_mitre_cwe.jsonl"]


class FakeEmbedder:
    """Deterministic bag-of-letters vectors: lets the index code run without Ollama."""
    model, dimensions = "fake-embed", 0

    def prefix(self, kind):
        return ""

    def embed(self, inputs, kind="document", progress=None):
        out = []
        for text in inputs:
            v = [0.0] * 26
            for ch in text.lower():
                if "a" <= ch <= "z":
                    v[ord(ch) - 97] += 1
            n = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append(array("f", (x / n for x in v)))
        self.dimensions = 26
        return out


class RagTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rag = LocalRAG.from_files(KB)

    def test_loads_both_files(self):
        self.assertGreater(self.rag.load_stats["loaded_records"], 1700)
        self.assertIn("kb_secureguard.jsonl", self.rag.load_stats["sources"])

    def test_exact_lookup_prefers_language(self):
        ref = self.rag.lookup_cwe("CWE-416", lang="c")
        self.assertEqual(ref["cwe"], "CWE-416")
        self.assertEqual(ref["source"], "secureguard-curated")

    def test_bm25_search(self):
        hits = self.rag.search("requests.get(request.args['url']) ssrf", limit=3, lang="python")
        self.assertIn("CWE-918", [h["cwe"] for h in hits])

    def test_checklist_skips_harmless_code(self):
        self.assertEqual(build_checklist(self.rag, "def add(a, b):\n    return a + b\n", "python"), [])
        items = [c["cwe"] for c in build_checklist(self.rag, "free(p);\nprintf(\"%s\", p->n);", "c")]
        self.assertIn("CWE-416", items)

    def test_index_saved_and_reused(self):
        small = LocalRAG.from_files([KB[0]])
        with tempfile.TemporaryDirectory() as tmp:
            n = small.index_embeddings(FakeEmbedder(), Path(tmp))
            self.assertIn("saved", small.index_source)
            again = LocalRAG.from_files([KB[0]])
            self.assertEqual(again.index_embeddings(FakeEmbedder(), Path(tmp)), n)
            self.assertIn("loaded", again.index_source)
            self.assertEqual(len(again.embedding_vectors), n)


if __name__ == "__main__":
    unittest.main()
