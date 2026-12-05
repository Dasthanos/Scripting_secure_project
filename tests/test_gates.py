"""Evidence gate + safe-pattern gate for local-model findings."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from secureguard.llm import validate_model_findings  # noqa: E402
from secureguard.sanitizers import known_safe, relocate  # noqa: E402

SOURCE = "def f(cur, v):\n    cur.execute('SELECT 1 WHERE a = ?', (v,))\n    return v\n"


class GateTest(unittest.TestCase):
    def test_invented_line_rejected(self):
        rows = [{"line": 2, "evidence": "cur.execute(v)", "cwe": "CWE-89"}]
        diag = {}
        self.assertEqual(validate_model_findings(rows, SOURCE, "x.py", diag), [])
        self.assertEqual(diag["rejected"], 1)

    def test_exact_line_accepted(self):
        rows = [{"line": 3, "evidence": "return v", "cwe": "CWE-79"}]
        self.assertEqual(len(validate_model_findings(rows, SOURCE, "x.py")), 1)

    def test_python_safe_forms(self):
        self.assertTrue(known_safe("CWE-89", "cur.execute('SELECT 1 WHERE a = ?', (v,))", "python"))
        self.assertTrue(known_safe("CWE-78", "subprocess.run(['ls', p], check=True)", "python"))
        self.assertTrue(known_safe("CWE-502", "yaml.safe_load(fh)", "python"))
        self.assertTrue(known_safe("CWE-22", "open('config/defaults.yaml')", "python"))
        self.assertTrue(known_safe("CWE-79", "@app.route('/x')", "python"))
        self.assertIsNone(known_safe("CWE-89", "cur.execute('SELECT ' + v)", "python"))

    def test_c_safe_forms(self):
        self.assertTrue(known_safe("CWE-134", 'fprintf(out, "%s\\n", m);', "c"))
        self.assertTrue(known_safe("CWE-120", 'snprintf(b, sizeof b, "%s", s);', "c"))
        self.assertTrue(known_safe("CWE-787", "memcpy(d, s, n);", "c", "    if (n >= cap) return -1;\n"))
        self.assertTrue(known_safe("CWE-787", "memcpy(c, r, n);", "c", "char *c = malloc(n + 1);\n"))
        self.assertIsNone(known_safe("CWE-125", "memcpy(o, p + 2, len);", "c", "o = malloc(len);\n"))
        self.assertIsNone(known_safe("CWE-129", "slots[idx] = 1;", "c", "int idx = atoi(argv[1]);\n"))

    def test_relocate_use_after_free(self):
        lines = ["free(s);", "if (v) {", "  printf(\"%s\", s->user);", "}"]
        self.assertEqual(relocate("CWE-416", 1, lines), 3)


if __name__ == "__main__":
    unittest.main()
