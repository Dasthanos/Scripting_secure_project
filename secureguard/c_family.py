"""Dependency-free C/C++ source-to-sink checks for common unsafe input flows.

This is a lightweight lexical adapter, not a replacement for a compiler parser.
It masks comments and literals before matching so examples in comments do not
normally become findings, and it preserves offsets for line/evidence reporting.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any


FUNCTION = re.compile(
    r"(?m)^[ \t]*(?:[A-Za-z_]\w*(?:::\w+)?\s+|[A-Za-z_]\w*(?:::\w+)?\s*[*&]\s*)+"
    r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:const\s*)?(?:noexcept\s*)?\{"
)
CALL = re.compile(r"\b([A-Za-z_]\w*(?:::\w+)*|\w+)\s*\(")
SOURCE_CALLS = re.compile(r"\b(argv\s*\[|getenv\s*\(|recv\s*\(|recvfrom\s*\(|read\s*\(|fgets\s*\(|gets\s*\(|scanf\s*\(|fscanf\s*\(|fread\s*\()")
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
ASSIGN = re.compile(r"^\s*(?:const\s+)?[\w:*&<>\[\]\s]+?\b([A-Za-z_]\w*)\s*=(?!=)")
# printf-family: index of the format argument
FORMAT_ARG = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "dprintf": 1, "sprintf": 1,
              "vsprintf": 1, "snprintf": 2, "vsnprintf": 2, "syslog": 1, "err": 1, "warn": 0}
# copy/format functions: (destination index, first index whose taint flows into the destination)
TAINT_FLOW = {"strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1),
              "memcpy": (0, 1), "memmove": (0, 1), "sprintf": (0, 2), "snprintf": (0, 3),
              "vsprintf": (0, 2), "vsnprintf": (0, 3)}
TERMINATES = re.compile(r"\b(return|goto|exit|abort|break|continue)\b")
CONTROL = {"if", "while", "for", "switch", "sizeof", "return", "NULL", "nullptr", "size_t", "int",
           "unsigned", "char", "long", "short", "const", "struct", "void"}


def mask_comments_and_literals(source: str) -> str:
    """Replace comments and string/char literals with spaces, preserving newlines."""
    chars = list(source)
    i, n = 0, len(source)

    def blank(start: int, end: int) -> None:
        for pos in range(start, end):
            if chars[pos] != "\n":
                chars[pos] = " "

    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            blank(i, end)
            i = end
            continue
        if source[i] in ('"', "'"):
            quote = source[i]
            start, i = i, i + 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == quote:
                    i += 1
                    break
                i += 1
            blank(start, min(i, n))
            continue
        i += 1
    return "".join(chars)


def matching_brace(code: str, open_pos: int) -> int:
    depth = 0
    for pos in range(open_pos, len(code)):
        if code[pos] == "{":
            depth += 1
        elif code[pos] == "}":
            depth -= 1
            if depth == 0:
                return pos
    return len(code) - 1


def function_scopes(code: str) -> list[tuple[int, int, set[str]]]:
    scopes = []
    for match in FUNCTION.finditer(code):
        opening = match.end() - 1
        closing = matching_brace(code, opening)
        params = set()
        for param in match.group(2).split(","):
            words = IDENT.findall(param)
            if words and words != ["void"]:
                params.add(words[-1])
        scopes.append((opening, closing, params))
    # Ignore any accidental overlapping match inside an already recognized function.
    scopes.sort(key=lambda s: s[0])
    return [scope for i, scope in enumerate(scopes)
            if not any(parent[0] < scope[0] < parent[1] for parent in scopes[:i])]


def call_arguments(code: str, open_pos: int) -> list[tuple[int, int]]:
    depth, start, args = 0, open_pos + 1, []
    for pos in range(open_pos + 1, len(code)):
        char = code[pos]
        if char in "([{":
            depth += 1
        elif char in ")]}" :
            if char == ")" and depth == 0:
                if code[start:pos].strip():
                    args.append((start, pos))
                return args
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            args.append((start, pos))
            start = pos + 1
    return args


class CFamilyAnalyzer:
    def __init__(self, source: str, filename: str):
        self.source = source
        self.filename = filename
        self.code = mask_comments_and_literals(source)
        self.lines = source.splitlines()
        self.findings: list[dict[str, Any]] = []
        self.seen: set[tuple[int, str]] = set()
        self.bounded: set[str] = set()      # names compared in a guard that returns/exits (per function)
        self.alloc: dict[str, set[str]] = {} # buffer -> identifiers in its malloc size expression
        self.params: set[str] = set()
        self.from_input: set[str] = set()   # names assigned directly from argv/getenv/read/...

    def add(self, pos: int, cwe: str, title: str, reason: str, confidence: float = 0.7) -> None:
        line = self.code.count("\n", 0, pos) + 1
        key = (line, cwe)
        if key in self.seen:
            return
        self.seen.add(key)
        evidence = self.lines[line - 1].strip() if 1 <= line <= len(self.lines) else ""
        self.findings.append({
            "file": self.filename, "line": line, "cwe": cwe, "title": title,
            "evidence": evidence, "reason": reason,
            "recommendation": "Validate input and use a bounded or parameterized API; see the retrieved local CWE reference.",
            "confidence": confidence, "source": "c-family-taint-analysis",
        })

    @staticmethod
    def directly_untrusted(text: str) -> bool:
        return bool(SOURCE_CALLS.search(text) or re.search(r"\bstd\s*::\s*cin\s*>>", text))

    @staticmethod
    def has_tainted_identifier(text: str, names: set[str]) -> bool:
        return bool(names.intersection(IDENT.findall(text)))

    def analyze_scope(self, start: int, end: int, names: set[str]) -> None:
        scope = self.code[start:end]
        scope_offset = start
        original_scope = self.source[start:end]
        lines = scope.splitlines(keepends=True)
        original_lines = original_scope.splitlines(keepends=True)
        pos = scope_offset
        for index, masked_line in enumerate(lines):
            raw_line = original_lines[index] if index < len(original_lines) else masked_line
            # C/C++ input APIs write into output buffers rather than returning a value.
            for call in CALL.finditer(masked_line):
                call_name = call.group(1).split("::")[-1]
                call_open = pos + call.end() - 1
                ranges = call_arguments(self.code, call_open)
                args = [self.code[a:b] for a, b in ranges]
                output_index = 1 if call_name in {"recv", "recvfrom", "read"} else 0
                if call_name in {"fgets", "gets", "recv", "recvfrom", "read", "fread"} and output_index < len(args):
                    output_names = IDENT.findall(args[output_index])
                    if output_names:
                        names.add(output_names[-1])
                if call_name in {"malloc", "calloc", "realloc"}:
                    owner = re.search(r"\b([A-Za-z_]\w*)\s*=[^=]*\b" + call_name + r"\s*\(", masked_line)
                    if owner:
                        self.alloc[owner.group(1)] = set(IDENT.findall(" ".join(args)))
                if call_name in TAINT_FLOW and len(args) > TAINT_FLOW[call_name][1]:
                    dest_index, first_source = TAINT_FLOW[call_name]
                    if any(self.directly_untrusted(a) or self.has_tainted_identifier(a, names)
                           for a in args[first_source:]):
                        destination_names = IDENT.findall(args[dest_index])
                        if destination_names:
                            names.add(destination_names[-1])
            if re.search(r"\bstd\s*::\s*cin\s*>>\s*([A-Za-z_]\w*)", masked_line):
                names.update(re.findall(r"\bstd\s*::\s*cin\s*>>\s*([A-Za-z_]\w*)", masked_line))
            if re.search(r"\b(?:scanf|fscanf)\s*\(", masked_line):
                # scanf-family destinations are pointers; assume values read are untrusted.
                names.update(IDENT.findall(masked_line.split(")", 1)[0])[-2:])

            guard = re.match(r"\s*(?:\}\s*else\s+)?(?:if|while)\s*\((.*)", masked_line)
            if guard and re.search(r"[<>]=?|==|!=", guard.group(1)):
                following = lines[index + 1] if index + 1 < len(lines) else ""
                if TERMINATES.search(masked_line) or TERMINATES.match(following.strip() or "-"):
                    self.bounded.update(w for w in IDENT.findall(guard.group(1)) if w not in CONTROL)

            assignment = ASSIGN.search(masked_line)
            if assignment:
                lhs = assignment.group(1)
                rhs = masked_line[assignment.end():]
                if self.directly_untrusted(rhs) or self.has_tainted_identifier(rhs, names):
                    names.add(lhs)
                    if self.directly_untrusted(rhs):
                        self.from_input.add(lhs)
                else:
                    names.discard(lhs)

            for call in CALL.finditer(masked_line):
                name = call.group(1).split("::")[-1]
                open_pos = pos + call.end() - 1
                args = call_arguments(self.code, open_pos)
                arg_texts = [self.code[a:b] for a, b in args]
                first = arg_texts[0] if arg_texts else ""
                tainted_first = self.directly_untrusted(first) or self.has_tainted_identifier(first, names)
                call_pos = pos + call.start()

                if name in {"gets", "strcpy", "strcat", "sprintf", "vsprintf"}:
                    self.add(call_pos, "CWE-120", f"Use of potentially unsafe {name}()",
                             f"{name}() does not provide a reliable destination-size bound; check whether input can exceed the destination.", 0.68)
                if name in {"system", "popen"} and tainted_first:
                    self.add(call_pos, "CWE-78", "Possible OS command injection",
                             "A command passed to a shell API contains an untrusted value.", 0.9)
                if name in FORMAT_ARG and FORMAT_ARG[name] < len(args):
                    fmt_start, fmt_end = args[FORMAT_ARG[name]]
                    fmt_raw = self.source[fmt_start:fmt_end].strip()
                    literal = re.match(r'^(?:L|u8|u|U)?"', fmt_raw) is not None
                    fmt_text = arg_texts[FORMAT_ARG[name]]
                    if not literal and (self.directly_untrusted(fmt_text) or self.has_tainted_identifier(fmt_text, names)):
                        self.add(call_pos, "CWE-134", "Possible uncontrolled format string",
                                 "A potentially untrusted value is used as the format string rather than as data.", 0.84)
                if name in {"memcpy", "memmove", "strncpy", "strncat"} and len(arg_texts) >= 3:
                    length_names = set(IDENT.findall(arg_texts[2])) & names
                    dest = (IDENT.findall(arg_texts[0]) or [""])[-1]
                    sized_by_length = dest in self.alloc and length_names and length_names <= self.alloc[dest]
                    if sized_by_length:
                        # destination was allocated from the same length: no overflow on write,
                        # but a length taken from the data itself can over-read the source buffer
                        if name in {"memcpy", "memmove"} and not (length_names & self.params) \
                                and not length_names <= self.bounded:
                            self.add(call_pos, "CWE-125", "Out-of-bounds read with attacker-controlled length",
                                     "The copy length comes from the input data and is never compared with the "
                                     "real size of the source buffer (Heartbleed pattern).", 0.78)
                    elif self.directly_untrusted(arg_texts[2]) or (length_names and not length_names <= self.bounded):
                        self.add(call_pos, "CWE-787", f"Potentially unbounded {name}() write",
                                 "The copy length may depend on untrusted input; validate it against the destination capacity.", 0.78)

                if name in {"malloc", "realloc", "alloca", "kmalloc"} and arg_texts:
                    size_text = arg_texts[-1]
                    size_names = (set(IDENT.findall(size_text)) & names) - self.bounded
                    if "*" in size_text and size_names:
                        self.add(call_pos, "CWE-190", "Integer overflow in allocation size",
                                 "The allocation size multiplies an untrusted count without an overflow check; "
                                 "a wrapped small buffer is later overrun.", 0.8)

            for sub in re.finditer(r"\b([A-Za-z_]\w*)\s*\[\s*([^\[\]]+?)\s*\]\s*(=(?!=))?", masked_line):
                array_name, index_expr, is_write = sub.group(1), sub.group(2), sub.group(3)
                index_names = (set(IDENT.findall(index_expr)) & names) - self.bounded - {array_name}
                if array_name in self.alloc and index_names <= self.alloc[array_name]:
                    index_names = set()          # buffer was sized from the same value (e.g. malloc(n + 1))
                direct = self.directly_untrusted(index_expr)
                if (index_names or direct) and array_name not in {"argv", "envp"} and not re.fullmatch(r"\d+", index_expr):
                    if is_write:
                        self.add(pos + sub.start(), "CWE-129", "Untrusted array index without bounds check",
                                 "An index derived from input is used to write into an array without checking "
                                 "it against the array length.", 0.8)
                    elif index_names and any(n in self.from_input for n in index_names):
                        self.add(pos + sub.start(), "CWE-125", "Untrusted array index on read",
                                 "An index derived from input reads outside the array when not validated.", 0.66)

            # scanf("%s") without a field width can overrun the destination buffer.
            for call in CALL.finditer(masked_line):
                if call.group(1).split("::")[-1] not in {"scanf", "fscanf", "sscanf"}:
                    continue
                open_pos = pos + call.end() - 1
                ranges = call_arguments(self.code, open_pos)
                if not ranges:
                    continue
                format_index = 1 if call.group(1).split("::")[-1] in {"fscanf", "sscanf"} else 0
                if format_index >= len(ranges):
                    continue
                raw_fmt = self.source[ranges[format_index][0]:ranges[format_index][1]]
                for spec in re.finditer(r"%(\d*)(?:hh|h|ll|l|L|z|j|t)?s", raw_fmt):
                    if not spec.group(1):
                        self.add(pos + call.start(), "CWE-120", "Unbounded scanf string conversion",
                                 "A %s conversion has no field width, so the input may exceed the destination buffer.", 0.88)
                        break

            pos += len(masked_line)

    def lifetime_scope(self, start: int, end: int) -> None:
        """Use-after-free / double free: follow free(x) through blocks, early exits and goto labels."""
        freed: dict[str, int] = {}                 # name -> depth of the block that freed it
        pending_goto: dict[str, dict[str, int]] = {}
        depth, pos = 0, start
        for line in self.code[start:end].splitlines(keepends=True):
            text = line.strip()
            label = re.match(r"^([A-Za-z_]\w*)\s*:(?!:)", text)
            if label and label.group(1) not in {"default", "public", "private", "protected"}:
                freed.update(pending_goto.pop(label.group(1), {}))
            for name in list(freed):
                if re.search(rf"\b{name}\s*=(?!=)", text):
                    freed.pop(name)                      # reassigned: new object
                    continue
                if re.search(rf"\bfree\s*\(\s*{name}\s*\)", text):
                    self.add(pos + line.find("free"), "CWE-415", "Double free",
                             f"'{name}' is freed again on a path where it was already freed.", 0.86)
                    freed.pop(name)
                    continue
                use = re.search(rf"\b{name}\b\s*(->|\[|\.)|\*\s*{name}\b|[(,]\s*{name}\s*[,)]", text)
                if use and not re.search(rf"\b{name}\s*[!=]=\s*NULL|!\s*{name}\b|\bfree\s*\(", text):
                    self.add(pos + max(0, line.find(name)), "CWE-416", "Use after free",
                             f"'{name}' is used after free(); the memory may already belong to another object.", 0.86)
                    freed.pop(name)
            for match in re.finditer(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)", line):
                freed[match.group(1)] = depth
            jump = re.search(r"\bgoto\s+([A-Za-z_]\w*)", text)
            if jump:
                pending_goto.setdefault(jump.group(1), {}).update(
                    {n: d for n, d in freed.items() if d == depth})
            if re.match(r"(return|goto|break|continue|exit|abort)\b", text):
                # unconditional jump: nothing freed in this block flows to the next line
                for name in [n for n, d in freed.items() if d == depth]:
                    freed.pop(name)
            depth += line.count("{") - line.count("}")
            for name in list(freed):
                if freed[name] > depth:                  # left the block that freed it: still freed after it
                    freed[name] = depth
            pos += len(line)

    def off_by_one_scope(self, start: int, end: int) -> None:
        """for (...; i <= n; ...) { buf[i] = ...; } over a fixed-size local array."""
        scope = self.code[start:end]
        arrays = set(re.findall(r"\b(?:char|int|unsigned\s+char|uint8_t|short|long)\s+([A-Za-z_]\w*)\s*\[\s*\w+\s*\]", scope))
        for loop in re.finditer(r"\bfor\s*\([^;]*;\s*([A-Za-z_]\w*)\s*<=\s*[^;]+;[^)]*\)", scope):
            var = loop.group(1)
            body = scope[loop.end():loop.end() + 400]
            write = re.search(rf"\b({'|'.join(map(re.escape, arrays)) or '$^'})\s*\[\s*{var}\s*\]\s*=(?!=)", body)
            if write:
                self.add(start + loop.end() + write.start(), "CWE-193", "Off-by-one write past array end",
                         f"The loop runs while {var} <= bound, so the last iteration writes one element "
                         f"past the end of '{write.group(1)}'.", 0.74)

    def run(self) -> list[dict[str, Any]]:
        scopes = function_scopes(self.code)
        if not scopes:
            self.analyze_scope(0, len(self.code), set())
            self.lifetime_scope(0, len(self.code))
        else:
            for opening, closing, params in scopes:
                self.bounded, self.from_input, self.alloc, self.params = set(), set(), {}, set(params)
                self.analyze_scope(opening + 1, closing, set(params))
                self.lifetime_scope(opening + 1, closing)
                self.off_by_one_scope(opening + 1, closing)
        return sorted(self.findings, key=lambda f: (f["line"], f["cwe"]))


def analyze_c_family(path: Path) -> tuple[str, list[dict[str, Any]]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    return source, CFamilyAnalyzer(source, str(path)).run()
