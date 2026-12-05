"""Safe-pattern gate for model findings.

The evidence gate (llm.validate_model_findings) proves that the quoted line exists.
This gate checks whether that line is a *known safe form* of the claimed weakness,
using the same parsers as the static analyzers (Python AST, C literal masking).
Only clear cases are rejected; anything uncertain is kept for human review.
"""
from __future__ import annotations

import ast
import re

from .analyzer import dotted_name
from .c_family import FORMAT_ARG, call_arguments, mask_comments_and_literals

MEMORY_CWES = {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-126", "CWE-127", "CWE-131",
               "CWE-787", "CWE-788", "CWE-805", "CWE-193"}
MEMORY_OPERATION = re.compile(r"\b(mem\w+|str\w+|sprintf|snprintf|gets|scanf|sscanf|read|recv|fread|fgets)\s*\(|\[|\bfor\s*\(")
LABEL = re.compile(r"^\s*[A-Za-z_]\w*\s*:\s*$")
NON_CODE = re.compile(r"^\s*(#|//|/\*|\*|import\s|from\s+\S+\s+import\s|#include|package\s|using\s|@\w"
                      r"|(async\s+)?def\s|class\s|[{}]\s*$)")
# a C/C++/Java/JS function header: "type name(params) {" -- the weakness is never the signature itself
SIGNATURE = re.compile(r"^\s*[\w:<>*&\s]+\b[A-Za-z_]\w*\s*\([^;]*\)\s*(const\s*)?\{?\s*$")
GUARD = re.compile(r"^\s*(?:\}\s*else\s+)?(if|while)\s*\(.*(<|>|==|!=).*\b(return|goto|exit|break)\b")
DECLARATION = re.compile(r"^\s*(?:static\s+|const\s+)*(?:unsigned\s+)?(?:char|int|short|long|size_t|uint\d+_t|struct\s+\w+)\s+\**\w+\s*(\[[^\]]*\])?\s*;\s*$")


def _python_calls(line: str) -> list[ast.Call]:
    text = line.strip()
    for candidate in (text, text + "\n    pass", text.rstrip(":") ):
        try:
            tree = ast.parse(candidate)
        except SyntaxError:
            continue
        return [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    return []


INJECTION_CWES = {"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-78", "CWE-77", "CWE-89", "CWE-918", "CWE-79",
                  "CWE-80", "CWE-601", "CWE-94", "CWE-95", "CWE-134", "CWE-502", "CWE-611", "CWE-1336"}


def relocate(cwe: str, line_no: int, lines: list[str]) -> int:
    """Move a use-after-free / double-free claim from the free() call to the line that misuses it."""
    match = re.search(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)", lines[line_no - 1]) if 0 < line_no <= len(lines) else None
    if not match or cwe not in {"CWE-416", "CWE-415"}:
        return line_no
    name = match.group(1)
    for n in range(line_no + 1, min(len(lines), line_no + 40) + 1):
        text = lines[n - 1]
        if re.search(rf"\b{name}\s*=(?!=)", text):
            break
        if cwe == "CWE-415" and re.search(rf"\bfree\s*\(\s*{name}\s*\)", text):
            return n
        if cwe == "CWE-416" and re.search(rf"\b{name}\b", text) and "free" not in text:
            return n
    return line_no


def _python_reason(cwe: str, line: str) -> str | None:
    calls = _python_calls(line)
    names = [dotted_name(c.func) for c in calls]
    if cwe in INJECTION_CWES and calls and all(
            isinstance(a, ast.Constant) for c in calls for a in list(c.args) + [k.value for k in c.keywords]):
        return "every argument on the line is a constant"
    if cwe == "CWE-89":
        for call, name in zip(calls, names):
            if name.rsplit(".", 1)[-1].lower() in {"execute", "executemany"} and call.args:
                query = call.args[0]
                if isinstance(query, ast.Constant) and isinstance(query.value, str):
                    return "parameterized SQL (constant query text)"
    if cwe in {"CWE-78", "CWE-77"}:
        for call, name in zip(calls, names):
            if name.startswith("subprocess.") and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
                if not any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                           for k in call.keywords):
                    return "argument list without a shell"
        if "shlex.quote" in line:
            return "shell argument is quoted with shlex.quote"
    if cwe == "CWE-502":
        if any(n.endswith(("safe_load", "safe_load_all")) or n in {"json.load", "json.loads"} for n in names):
            return "safe loader"
        if re.search(r"Loader\s*=\s*(yaml\.)?C?SafeLoader", line):
            return "SafeLoader"
    if cwe in {"CWE-338", "CWE-330"} and re.search(r"\bsecrets\.|os\.urandom|SystemRandom", line):
        return "cryptographically secure random source"
    if cwe in {"CWE-22", "CWE-23"} and re.search(r"secure_filename|os\.path\.basename", line):
        return "file name is reduced to a basename"
    if cwe in {"CWE-79", "CWE-80"} and re.search(r"\bescape\(|html\.escape|render_template\(", line):
        return "output is escaped / rendered by an auto-escaping template"
    return None


def _c_reason(cwe: str, line: str, source_before: str) -> str | None:
    masked = mask_comments_and_literals(line)
    if cwe in INJECTION_CWES:
        call = re.search(r"\b\w+\s*\((.*)\)", masked)
        if call and not (set(re.findall(r"\b[A-Za-z_]\w*\b", call.group(1))) - {"sizeof", "NULL"}):
            return "every argument on the line is a constant"
    if GUARD.search(masked):
        return "the cited line is a bounds/validity check"
    if LABEL.match(masked):
        return "the cited line is a goto label"
    if cwe in MEMORY_CWES and not MEMORY_OPERATION.search(masked):
        return "no memory copy, index or loop on the cited line"
    if DECLARATION.match(masked) and cwe != "CWE-798":
        return "the cited line is only a declaration"
    if cwe in {"CWE-134"}:
        for match in re.finditer(r"\b(\w+)\s*\(", masked):
            idx = FORMAT_ARG.get(match.group(1))
            if idx is None:
                continue
            args = call_arguments(masked, match.end() - 1)
            if idx < len(args) and re.match(r'\s*(?:L|u8|u|U)?"', line[args[idx][0]:args[idx][1]]):
                return "format string is a literal"
    if cwe in MEMORY_CWES and re.search(r"\b(snprintf|strlcpy|strlcat|strncpy|fgets)\s*\(.*\bsizeof\b", masked):
        return "bounded API sized with sizeof"
    copy = re.search(r"\b(memcpy|memmove|strncpy|strncat)\s*\(", masked)
    if cwe in MEMORY_CWES and copy:
        args = call_arguments(masked, copy.end() - 1)
        if len(args) >= 3:
            length = set(re.findall(r"\b[A-Za-z_]\w*\b", masked[args[2][0]:args[2][1]])) - {"sizeof"}
            before = mask_comments_and_literals(source_before)
            for raw in before.splitlines():
                if GUARD.search(raw) and length and length <= set(re.findall(r"\b[A-Za-z_]\w*\b", raw)):
                    return "the copy length is checked before the copy"
    if cwe in {"CWE-416", "CWE-415"} and not re.search(r"\bfree\s*\(|\bdelete\b", source_before):
        return "no free()/delete before this line"
    if cwe in MEMORY_CWES | {"CWE-129"}:
        before = mask_comments_and_literals(source_before)
        allocs = {m.group(1): set(re.findall(r"\b[A-Za-z_]\w*\b", m.group(3)))
                  for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*[^;]*?\b(malloc|calloc|realloc)\s*\(([^;]*)\)", before)}
        if copy:
            args = call_arguments(masked, copy.end() - 1)
            if len(args) >= 3:
                dest = (re.findall(r"\b[A-Za-z_]\w*\b", masked[args[0][0]:args[0][1]]) or [""])[-1]
                length = set(re.findall(r"\b[A-Za-z_]\w*\b", masked[args[2][0]:args[2][1]])) - {"sizeof"}
                if dest in allocs and length and length <= allocs[dest] and cwe != "CWE-125":
                    return "the destination was allocated from the same length"
        index = re.search(r"\b([A-Za-z_]\w*)\s*\[\s*([^\]]*)\]", masked)
        if index and not copy:
            idents = set(re.findall(r"\b[A-Za-z_]\w*\b", index.group(2)))
            if not idents:
                return "constant index"
            loop = re.findall(r"for\s*\([^;]*;\s*([A-Za-z_]\w*)\s*<\s*([A-Za-z_]\w*)", before)
            if any(var in idents and index.group(1) in allocs and bound in allocs[index.group(1)]
                   for var, bound in loop):
                return "loop index is bounded by the allocation count"
    if cwe == "CWE-191" and "-" not in masked:
        return "no subtraction on the cited line"
    if cwe == "CWE-190" and not re.search(r"[*+]|<<", masked):
        return "no arithmetic on the cited line"
    if cwe == "CWE-476":
        owner = re.search(r"\b([A-Za-z_]\w*)\s*=\s*[^;]*\b(malloc|calloc|realloc)\s*\(", masked)
        if owner and re.search(rf"if\s*\(\s*(!\s*{owner.group(1)}\b|{owner.group(1)}\s*==\s*NULL)", source_after_hint(source_before, line)):
            return "the allocation is checked for NULL"
    return None


_AFTER = {"text": ""}


def source_after_hint(_before: str, _line: str) -> str:
    return _AFTER["text"]


def known_safe(cwe: str, line: str, language: str, source_before: str = "", source_after: str = "") -> str | None:
    """Return why the cited line is a known safe form of `cwe`, or None when it may be real."""
    _AFTER["text"] = source_after
    if NON_CODE.match(line):
        return "the cited line is not executable code"
    if language != "python" and SIGNATURE.match(line) and not re.match(r"\s*(if|while|for|switch|return)\b", line):
        return "the cited line is a function signature"
    if language == "python":
        return _python_reason(cwe, line)
    if language in {"c", "cpp"}:
        return _c_reason(cwe, line, source_before)
    return None
