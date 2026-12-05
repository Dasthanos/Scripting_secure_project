"""Split a source file into review units (functions) for the local model.

A 3B model reads one function far more reliably than a whole file, so the LLM
agent reviews unit by unit. Python uses the AST, C/C++ reuses the C analyzer's
function scopes, and other languages use a brace/indent heuristic.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from .c_family import function_scopes, mask_comments_and_literals

MAX_UNIT_LINES = 120


@dataclass
class Unit:
    name: str
    start: int   # 1-based, inclusive
    end: int     # 1-based, inclusive

    def code(self, lines: list[str]) -> str:
        return "\n".join(lines[self.start - 1:self.end])

    def numbered(self, lines: list[str]) -> str:
        return "\n".join(f"{n:5d} | {lines[n - 1]}" for n in range(self.start, self.end + 1))


def _split_long(units: list[Unit]) -> list[Unit]:
    out: list[Unit] = []
    for u in units:
        if u.end - u.start + 1 <= MAX_UNIT_LINES:
            out.append(u)
            continue
        for a in range(u.start, u.end + 1, MAX_UNIT_LINES - 10):
            out.append(Unit(f"{u.name} (part)", a, min(u.end, a + MAX_UNIT_LINES - 1)))
    return out


def _module_rest(units: list[Unit], total: int, lines: list[str], need_call: bool = True) -> list[Unit]:
    """Top-level statements outside any function (globals, app.run(...), constants).
    Only reviewed when they actually call something; plain declarations are skipped."""
    covered = set()
    for u in units:
        covered.update(range(u.start, u.end + 1))
    rest = [n for n in range(1, total + 1) if n not in covered and lines[n - 1].strip()
            and not lines[n - 1].strip().startswith(("#", "//", "/*", "*", "import ", "from ", "#include"))]
    if not rest or (need_call and not any(re.search(r"[A-Za-z_][\w.]*\s*\(", lines[n - 1]) for n in rest)):
        return []
    return [Unit("<module level>", rest[0], rest[-1])] if rest[-1] - rest[0] < MAX_UNIT_LINES else \
        [Unit("<module level>", rest[0], rest[0] + MAX_UNIT_LINES - 1)]


def python_units(source: str) -> list[Unit]:
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _split_long([Unit("<file>", 1, max(1, len(lines)))])
    units = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([d.lineno for d in node.decorator_list] + [node.lineno])
            units.append(Unit(node.name, start, getattr(node, "end_lineno", node.lineno)))
    # nested functions are reviewed inside their parent
    units = [u for u in units if not any(o is not u and o.start <= u.start and u.end <= o.end and
                                         (o.start, o.end) != (u.start, u.end) for o in units)]
    units.sort(key=lambda u: u.start)
    return _split_long(units + _module_rest(units, len(lines), lines))


def c_units(source: str) -> list[Unit]:
    code = mask_comments_and_literals(source)
    lines = source.splitlines()
    units = []
    for opening, closing, _ in function_scopes(code):
        head_start = code.rfind("\n", 0, code.rfind("(", 0, opening)) + 1
        start = code.count("\n", 0, head_start) + 1
        end = code.count("\n", 0, closing) + 1
        name = re.findall(r"([A-Za-z_]\w*)\s*\(", code[head_start:opening])
        units.append(Unit(name[0] if name else "<function>", start, end))
    if not units:
        return _split_long([Unit("<file>", 1, max(1, len(lines)))])
    return _split_long(units)          # C/C++ top level is declarations only


def generic_units(source: str) -> list[Unit]:
    """Java, JavaScript, PHP, Go, C#, ... : brace-matched blocks that look like functions/methods."""
    code = mask_comments_and_literals(source)
    lines = source.splitlines()
    head = re.compile(r"(?m)^[ \t]*(?:[\w$@<>\[\],.:*&?]+[ \t]+)*(?:function[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*"
                      r"\([^;{}]*\)[^;{}\n]*\{")
    units, depth_end = [], -1
    for m in head.finditer(code):
        if m.start() < depth_end or m.group(1) in {"if", "for", "while", "switch", "catch", "else"}:
            continue
        depth, close = 0, len(code) - 1
        for pos in range(m.end() - 1, len(code)):
            depth += (code[pos] == "{") - (code[pos] == "}")
            if depth == 0:
                close = pos
                break
        units.append(Unit(m.group(1), code.count("\n", 0, m.start()) + 1, code.count("\n", 0, close) + 1))
        depth_end = close
    if not units:
        return _split_long([Unit("<file>", 1, max(1, len(lines)))])
    return _split_long(units + _module_rest(units, len(lines), lines))


def units_for(source: str, language: str) -> list[Unit]:
    if language == "python":
        return python_units(source)
    if language in {"c", "cpp"}:
        return c_units(source)
    return generic_units(source)
