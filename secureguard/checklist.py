"""RAG-driven weakness checklist for the local model.

A small model asked "is anything wrong here?" tends to answer "no". Asked to decide
item by item ("CWE-416 use after free: present or not?") it considers each weakness.
The checklist for one function is built from two sources:

1. trigger words in the code (free( -> CWE-416/415, requests. -> CWE-918, ...), and
2. the top records the local RAG retrieves for that function's code.

CWE titles and short descriptions come from the local knowledge base, so extending
the knowledge base also extends what the model is asked to check.
"""
from __future__ import annotations

import re
from typing import Any

# (CWE, trigger regex, languages or None for any). Order = priority when the list is capped.
TRIGGERS: list[tuple[str, str, set[str] | None]] = [
    ("CWE-78", r"\b(system|popen|exec[lv]?p?e?|shell_exec|passthru|proc_open)\s*\(|subprocess|Runtime\.getRuntime|ProcessBuilder|child_process|os/exec", None),
    ("CWE-89", r"(?i)\b(execute|executemany|query|rawQuery|prepareStatement|createStatement|mysqli_query)\s*\(|\b(SELECT|INSERT|UPDATE|DELETE)\b.+\b(FROM|INTO|SET|WHERE)\b", None),
    ("CWE-416", r"\bfree\s*\(|\bdelete\s+\w|\bdelete\[\]", {"c", "cpp"}),
    ("CWE-415", r"\bfree\s*\(.*\n(?:.*\n)*?.*\bfree\s*\(", {"c", "cpp"}),
    ("CWE-787", r"\b(memcpy|memmove|strncpy|read|recv|fread)\s*\(|\w+\s*\[[^\]]+\]\s*=(?!=)", {"c", "cpp"}),
    ("CWE-120", r"\b(strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf)\s*\(", {"c", "cpp"}),
    ("CWE-125", r"\b(memcpy|memmove)\s*\([^;]*,\s*[^;,]*\+|\b(memcpy|memmove)\s*\(", {"c", "cpp"}),
    ("CWE-190", r"\b(malloc|realloc|alloca|new)\b[^;]*[*+]", {"c", "cpp"}),
    ("CWE-134", r"\b(printf|fprintf|syslog|snprintf|sprintf)\s*\(\s*\w", {"c", "cpp"}),
    ("CWE-129", r"\b(atoi|atol|strtol|strtoul|stoi)\s*\(", {"c", "cpp"}),
    ("CWE-22", r"\b(open|fopen|readFile|sendFile|File|FileInputStream|include|require|extractall|unpack_archive)\s*\(|os\.path\.join|Paths\.get", None),
    ("CWE-502", r"pickle|yaml\.(load|unsafe_load)|unserialize|ObjectInputStream|readObject|marshal\.loads|jsonpickle", None),
    ("CWE-918", r"requests\.|urlopen|httpx\.|HttpClient|fetch\s*\(|axios|curl_exec|new\s+URL\s*\(", None),
    ("CWE-79", r"<\s*/?\s*[a-zA-Z][^>]*>|innerHTML|document\.write|res\.send|echo\s|Markup\(|HttpResponse\(|render_template_string", None),
    ("CWE-611", r"XMLParser|DocumentBuilder|SAXParser|XMLReader|etree|simplexml_load|libxml", None),
    ("CWE-338", r"\brandom\.|Math\.random|\brand\s*\(|new\s+Random\s*\(", None),
    ("CWE-347", r"\bjwt\b|JWT|verify_signature|algorithms", None),
    ("CWE-601", r"redirect|Location:|sendRedirect", None),
    ("CWE-95", r"\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(", None),
    ("CWE-327", r"(?i)\bmd5\b|\bsha1\b|\bDES\b|ECB", None),
    ("CWE-798", r"(?i)(password|passwd|secret|api_?key|token)\s*[:=]\s*['\"][^'\"]{6,}", None),
    ("CWE-367", r"\baccess\s*\(|\bstat\s*\(|os\.path\.exists|mktemp", None),
    ("CWE-476", r"\b(malloc|calloc|realloc)\s*\(", {"c", "cpp"}),
]

# Weaknesses that can be pointed at on a single line of code. Design-level CWEs
# (process, session policy, documentation, ...) retrieved by RAG are not useful to a
# line-level reviewer and are filtered out of the checklist and of model findings.
CODE_LEVEL_CWES = {f"CWE-{n}" for n in (
    20, 22, 23, 36, 73, 77, 78, 79, 80, 89, 90, 91, 94, 95, 98, 113, 117, 119, 120, 121, 122, 125, 129,
    131, 134, 170, 190, 191, 193, 195, 197, 200, 209, 252, 259, 284, 285, 287, 295, 306, 311, 312, 319,
    321, 326, 327, 328, 330, 338, 345, 347, 352, 362, 367, 369, 377, 400, 401, 415, 416, 434, 457, 476,
    489, 502, 522, 532, 601, 611, 643, 676, 680, 690, 732, 759, 770, 776, 787, 789, 798, 805, 822, 823,
    824, 835, 862, 863, 915, 916, 917, 918, 943, 1004, 1236, 1321, 1333, 1336)}

FALLBACK_TITLES = {
    "CWE-78": "OS Command Injection", "CWE-89": "SQL Injection", "CWE-416": "Use After Free",
    "CWE-415": "Double Free", "CWE-787": "Out-of-bounds Write", "CWE-120": "Classic Buffer Overflow",
    "CWE-125": "Out-of-bounds Read", "CWE-190": "Integer Overflow or Wraparound",
    "CWE-134": "Use of Externally-Controlled Format String", "CWE-129": "Improper Validation of Array Index",
    "CWE-22": "Path Traversal", "CWE-502": "Deserialization of Untrusted Data",
    "CWE-918": "Server-Side Request Forgery (SSRF)", "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-611": "XML External Entity Reference (XXE)", "CWE-338": "Weak PRNG used for security",
    "CWE-347": "Improper Verification of Cryptographic Signature", "CWE-601": "Open Redirect",
    "CWE-95": "Eval Injection", "CWE-327": "Broken or Risky Cryptographic Algorithm",
    "CWE-798": "Hard-coded Credentials", "CWE-367": "Time-of-check Time-of-use Race Condition",
    "CWE-476": "NULL Pointer Dereference",
}


# A concrete yes/no question per weakness works far better for a 3B model than the
# abstract MITRE description. Records without a question fall back to the KB text.
QUESTIONS = {
    "CWE-78": "Is a shell command built from a parameter or input (concatenation, format, interpolation) and then executed?",
    "CWE-89": "Is an SQL statement built by joining/formatting a parameter or input instead of using placeholders?",
    "CWE-416": "After free(p), is p (or p->field) read, written, returned or passed on any later line?",
    "CWE-415": "Can the same pointer reach free() twice on one path (look at goto/error labels and early exits)?",
    "CWE-787": "Can a write (memcpy/loop/index) go past the end of the destination buffer for some input length?",
    "CWE-120": "Is strcpy/strcat/sprintf/gets/scanf(\"%s\") copying input whose length is not limited to the buffer size?",
    "CWE-125": "Can a read or copy use a length/index taken from the data itself beyond the real size of the source?",
    "CWE-190": "Can a size calculation such as count * size overflow before malloc, giving a too-small buffer?",
    "CWE-134": "Is a non-constant string (parameter/input) passed as the FORMAT argument of a printf-style function?",
    "CWE-129": "Is an index from input (atoi, parameter, packet) used on an array without a 0 <= idx < size check?",
    "CWE-22": "Can input put '../' or an absolute path into a file path that is opened, extracted or served?",
    "CWE-502": "Is untrusted data deserialized with pickle, yaml.load (non-safe), unserialize or ObjectInputStream?",
    "CWE-918": "Does the server fetch a URL that comes from a parameter or request without an allow-list?",
    "CWE-79": "Is request data inserted into HTML that is returned to the browser without escaping?",
    "CWE-611": "Is an XML parser configured to resolve external entities / load DTDs while parsing untrusted XML?",
    "CWE-338": "Is the non-cryptographic random module used to create a token, password, key or session id?",
    "CWE-347": "Is a JWT or signed value decoded without verifying its signature (verify_signature False, alg none)?",
    "CWE-601": "Does the code redirect to a URL taken from the request without checking it is a local path?",
    "CWE-95": "Is input passed to eval/exec/new Function?",
    "CWE-327": "Is MD5, SHA-1, DES or ECB used for passwords, signatures or encryption?",
    "CWE-798": "Is a password, key or token written as a string literal in the code?",
    "CWE-367": "Is a file checked (access/stat/exists) and then opened later by name, leaving a race window?",
    "CWE-476": "Is the result of malloc/calloc/realloc used without checking it for NULL?",
}


def _short(text: Any, limit: int = 150) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " ..."


def build_checklist(rag, code: str, language: str, exclude: set[str] | None = None,
                    max_items: int = 6, rag_items: int = 2) -> list[dict[str, str]]:
    """-> [{"cwe", "title", "hint"}] for one review unit."""
    exclude = exclude or set()
    chosen: list[str] = []
    triggered = False
    for cwe, pattern, langs in TRIGGERS:
        if langs is not None and language not in langs:
            continue
        if re.search(pattern, code):
            triggered = True
            if cwe not in exclude and cwe not in chosen:
                chosen.append(cwe)
    if not triggered:
        return []          # no dangerous operation in this unit: nothing for the model to review
    chosen = chosen[:max_items - rag_items] if len(chosen) > max_items - rag_items else chosen
    if rag is not None:
        for hit in rag.search(code, limit=rag_items + 3, lang=language):
            if len(chosen) >= max_items:
                break
            if hit["cwe"] not in chosen and hit["cwe"] not in exclude and hit["cwe"] in CODE_LEVEL_CWES:
                chosen.append(hit["cwe"])
    items = []
    for cwe in chosen[:max_items]:
        ref = rag.lookup_cwe(cwe, lang=language) if rag is not None else None
        title = _short((ref or {}).get("title") or FALLBACK_TITLES.get(cwe, cwe), 70)
        hint = QUESTIONS.get(cwe) or _short((ref or {}).get("description", ""), 150)
        items.append({"cwe": cwe, "title": title, "hint": hint})
    return items
