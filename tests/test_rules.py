"""Static analyzer rules: each vulnerable snippet must be found, each safe twin must stay clean."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from secureguard.analyzer import analyze_file  # noqa: E402

PYTHON = [
    ("CWE-918", "import requests\nfrom flask import request\ndef f():\n    requests.get(request.args['u'])\n",
                "import requests\ndef f():\n    requests.get('https://api.example.com/health')\n"),
    ("CWE-22", "import tarfile\ndef f(p, d):\n    tarfile.open(p).extractall(d)\n",
               "import tarfile\ndef f(p, d):\n    tarfile.open(p).extractall(d, filter='data')\n"),
    ("CWE-338", "import random\ndef make_token():\n    return random.randint(0, 10**9)\n",
                "import random\ndef shuffle_deck(cards):\n    return random.sample(cards, len(cards))\n"),
    ("CWE-611", "from lxml import etree\ndef f(b):\n    p = etree.XMLParser(resolve_entities=True)\n",
                "from lxml import etree\ndef f(b):\n    p = etree.XMLParser(resolve_entities=False)\n"),
    ("CWE-347", "import jwt\ndef f(t):\n    return jwt.decode(t, options={'verify_signature': False})\n",
                "import jwt\ndef f(t, k):\n    return jwt.decode(t, k, algorithms=['HS256'])\n"),
    ("CWE-601", "from flask import redirect, request\ndef f():\n    return redirect(request.args.get('next'))\n",
                "from flask import redirect\ndef f():\n    return redirect('/home')\n"),
    ("CWE-79", "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/h')\ndef h():\n"
               "    return '<b>' + request.args.get('n') + '</b>'\n",
               "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/h')\ndef h():\n"
               "    return {'name': request.args.get('n')}\n"),
    ("CWE-89", "def f(cur, v):\n    cur.execute(\"SELECT * FROM t WHERE a = '\" + v + \"'\")\n",
               "def f(cur, v):\n    cur.execute('SELECT * FROM t WHERE a = ?', (v,))\n"),
    ("CWE-78", "import os\ndef f(d):\n    os.system('tar czf x %s' % d)\n",
               "import subprocess\ndef f(d):\n    subprocess.run(['tar', 'czf', 'x', d], check=True)\n"),
]

C = [
    ("CWE-416", "void f(struct s *p){\n    free(p);\n    printf(\"%d\", p->x);\n}\n",
                "void f(struct s *p){\n    int x = p->x;\n    free(p);\n    printf(\"%d\", x);\n}\n"),
    ("CWE-415", "int f(char *c, int bad){\n    if (bad) {\n        free(c);\n        goto fail;\n    }\n"
                "    free(c);\n    return 0;\nfail:\n    free(c);\n    return -1;\n}\n",
                "int f(char *c, int bad){\n    if (bad) goto fail;\n    free(c);\n    return 0;\nfail:\n"
                "    free(c);\n    return -1;\n}\n"),
    ("CWE-190", "void *f(unsigned n){\n    return malloc(n * sizeof(struct e));\n}\n",
                "void *f(unsigned n){\n    if (n > SIZE_MAX / sizeof(struct e)) return 0;\n"
                "    return malloc(n * sizeof(struct e));\n}\n"),
    ("CWE-129", "int t[8];\nint main(int argc, char **argv){\n    int i = atoi(argv[1]);\n    t[i] = 1;\n}\n",
                "int t[8];\nint main(int argc, char **argv){\n    int i = atoi(argv[1]);\n"
                "    if (i < 0 || i >= 8) return 1;\n    t[i] = 1;\n}\n"),
    ("CWE-78", "int f(const char *h){\n    char c[64];\n    snprintf(c, sizeof c, \"ping %s\", h);\n"
               "    return system(c);\n}\n",
               "int f(void){\n    return system(\"uptime\");\n}\n"),
    ("CWE-134", "void f(char *m){\n    printf(m);\n}\n", "void f(FILE *o, char *m){\n    fprintf(o, \"%s\", m);\n}\n"),
    ("CWE-787", "void f(char *s, size_t n){\n    char d[8];\n    memcpy(d, s, n);\n}\n",
                "void f(char *s, size_t n){\n    char d[8];\n    if (n > sizeof d) return;\n    memcpy(d, s, n);\n}\n"),
    ("CWE-193", "void f(const char *s, size_t len){\n    char t[16];\n    if (len > sizeof(t)) return;\n"
                "    for (size_t i = 0; i <= len; i++) {\n        t[i] = s[i];\n    }\n}\n",
                "void f(const char *s, size_t len){\n    char t[16];\n    if (len >= sizeof(t)) return;\n"
                "    for (size_t i = 0; i < len; i++) {\n        t[i] = s[i];\n    }\n}\n"),
]


def cwes(code: str, suffix: str) -> set[str]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"case{suffix}"
        path.write_text(code)
        return {f["cwe"] for f in analyze_file(path)[1]}


class RuleTest(unittest.TestCase):
    def check(self, cases, suffix):
        for cwe, bad, good in cases:
            with self.subTest(cwe=cwe, kind="vulnerable"):
                self.assertIn(cwe, cwes(bad, suffix))
            with self.subTest(cwe=cwe, kind="safe"):
                self.assertNotIn(cwe, cwes(good, suffix))

    def test_python(self):
        self.check(PYTHON, ".py")

    def test_c(self):
        self.check(C, ".c")


if __name__ == "__main__":
    unittest.main()
