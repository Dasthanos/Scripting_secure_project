"""Light pattern scan for languages without a full SecureGuard analyzer (Java, JS/TS, PHP, Go, ...).

Each rule needs a dangerous API *and* a sign that the argument is built from data
(string concatenation, interpolation or a request variable) on the same line.
Findings are marked `pattern-scan` with modest confidence; the local model then
reviews every function of the file with the RAG checklist.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .c_family import mask_comments_and_literals

DYNAMIC = r"(\+\s*\w|\w\s*\+|\$\{|\.\s*\$|\$_(GET|POST|REQUEST|COOKIE)|req\.(query|body|params)|getParameter\(|fmt\.Sprintf|%s|\.format\()"
# SQL: the query text itself must be assembled (a request value passed as a bound parameter is fine)
BUILT_STRING = r"(['\"`]\s*(\+|\.)\s*[\w$]|[\w$\])]\s*(\+|\.)\s*['\"`]|\$\{|fmt\.Sprintf|%s|\.format\()"
EXTRA_CONDITION = {"CWE-89": BUILT_STRING, "CWE-79": r"<\s*/?\s*[a-zA-Z]"}

RULES: list[tuple[str, str, str, str]] = [
    # (languages, regex on the raw line, CWE, title)
    ("java", r"Runtime\.getRuntime\(\)\.exec\(|new\s+ProcessBuilder\(", "CWE-78", "Possible OS command injection"),
    ("java", r"\.(executeQuery|executeUpdate|execute|prepareStatement)\(\s*\"?[^)]*", "CWE-89", "Possible SQL injection"),
    ("java", r"new\s+ObjectInputStream\(", "CWE-502", "Java deserialization of untrusted data"),
    ("javascript", r"\b(exec|execSync|spawn)\(", "CWE-78", "Possible OS command injection"),
    ("javascript", r"\beval\(|new\s+Function\(", "CWE-95", "Dynamic code evaluation"),
    ("javascript", r"\.innerHTML\s*=|document\.write\(|res\.send\(", "CWE-79", "Possible cross-site scripting"),
    ("javascript", r"\.(query|execute|raw)\(", "CWE-89", "Possible SQL injection"),
    ("php", r"\b(mysqli_query|mysql_query|->query|->exec)\s*\(", "CWE-89", "Possible SQL injection"),
    ("php", r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(", "CWE-78", "Possible OS command injection"),
    ("php", r"\bunserialize\s*\(", "CWE-502", "PHP object injection"),
    ("php", r"\b(include|require)(_once)?\s*\(?", "CWE-98", "Possible file inclusion"),
    ("php", r"\becho\b|\bprint\b", "CWE-79", "Possible cross-site scripting"),
    ("go", r"exec\.Command\(", "CWE-78", "Possible OS command injection"),
    ("go", r"\.(Query|QueryRow|Exec)\(", "CWE-89", "Possible SQL injection"),
]
ALWAYS = [  # dangerous regardless of data flow
    (r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|createHash\(\s*['\"](md5|sha1)['\"]|\bmd5\s*\(", "CWE-327",
     "Weak hash algorithm"),
    (r"rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)", "CWE-295",
     "TLS certificate verification disabled"),
]
EXT_LANGUAGE = {".java": "java", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
                ".ts": "javascript", ".php": "php", ".go": "go", ".cs": "csharp", ".rb": "ruby",
                ".kt": "kotlin", ".rs": "rust", ".swift": "swift", ".scala": "scala"}


def analyze_generic(path: Path) -> tuple[str, list[dict[str, Any]]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    language = EXT_LANGUAGE.get(path.suffix.lower(), "")
    masked = mask_comments_and_literals(source).splitlines()
    findings, seen = [], set()
    for number, raw in enumerate(source.splitlines(), 1):
        code = masked[number - 1] if number - 1 < len(masked) else raw
        if not code.strip():
            continue
        hits = [(cwe, title, 0.6) for langs, rx, cwe, title in RULES
                if langs == language and re.search(rx, code) and re.search(DYNAMIC, raw)
                and re.search(EXTRA_CONDITION.get(cwe, "."), raw)]
        hits += [(cwe, title, 0.7) for rx, cwe, title in ALWAYS if re.search(rx, raw)]
        for cwe, title, confidence in hits:
            if (number, cwe) in seen:
                continue
            seen.add((number, cwe))
            findings.append({"file": str(path), "line": number, "cwe": cwe, "title": title,
                             "evidence": raw.strip(), "reason": "Dangerous API called with data-dependent input.",
                             "recommendation": "Use a parameterized / argument-list API and validate the input.",
                             "confidence": confidence, "source": "pattern-scan", "severity": "high"})
    return source, findings
