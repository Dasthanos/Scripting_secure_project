"""Regression guard: static analysis alone must keep 17/17 and no false alarms on the benchmark."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmark"))
from secureguard.pipeline import run  # noqa: E402
import score  # noqa: E402


class BenchmarkTest(unittest.TestCase):
    def test_static_benchmark(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = run(ROOT / "benchmark" / "cases", Path(tmp), [ROOT / "secureguard" / "kb_secureguard.jsonl",
                           ROOT / "secureguard" / "kb_mitre_cwe.jsonl"], None, "http://localhost:11434", 30,
                           log=lambda *_: None, embedding_model=None)
        result = score.score(findings, json.loads((ROOT / "benchmark" / "truth.json").read_text()))
        self.assertEqual(len(result["hits"]), result["vulnerable"], result["misses"])
        self.assertEqual(result["false_alarms"], [])
        self.assertEqual(result["extras"], [])


if __name__ == "__main__":
    unittest.main()
