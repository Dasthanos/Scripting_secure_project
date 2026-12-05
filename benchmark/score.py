"""Score a SecureGuard findings.json against benchmark/truth.json.

    python3 secure_audit.py benchmark/cases --out bench_out [--no-llm]
    python3 benchmark/score.py bench_out/findings.json
    python3 benchmark/score.py extra_out/findings.json --truth benchmark/truth_extra.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def relative(path: str) -> str:
    parts = Path(path).parts
    for root in ("cases", "extra"):
        if root in parts:
            return "/".join(parts[parts.index(root) + 1:])
    return Path(path).name


def score(findings: list[dict], truth: dict) -> dict:
    by_file: dict[str, list[dict]] = {}
    for item in findings:
        by_file.setdefault(relative(item.get("file", "")), []).append(item)
    hits, misses, wrong_cwe = [], [], []
    for case in truth["vulnerable"]:
        rows = by_file.get(case["file"], [])
        exact = [r for r in rows if int(r.get("line", 0)) in case["lines"] and r.get("cwe") in case["cwe"]]
        if exact:
            hits.append((case["file"], exact[0].get("source", "?")))
        elif any(int(r.get("line", 0)) in case["lines"] for r in rows):
            wrong_cwe.append(case["file"])
        else:
            misses.append(case["file"])
    false_alarms = [(f, r.get("line"), r.get("cwe")) for f in truth["safe"] for r in by_file.get(f, [])]
    extras = [(case["file"], r.get("line"), r.get("cwe")) for case in truth["vulnerable"]
              for r in by_file.get(case["file"], [])
              if not (int(r.get("line", 0)) in case["lines"] and r.get("cwe") in case["cwe"])]
    return {"hits": hits, "wrong_cwe": wrong_cwe, "misses": misses, "false_alarms": false_alarms,
            "extras": extras,
            "vulnerable": len(truth["vulnerable"]), "safe": len(truth["safe"])}


def main(argv: list[str]) -> int:
    truth_path = HERE / "truth.json"
    if "--truth" in argv:
        i = argv.index("--truth")
        truth_path = Path(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    if len(argv) != 2:
        print(__doc__)
        return 2
    result = score(json.loads(Path(argv[1]).read_text()), json.loads(truth_path.read_text()))
    n = result["vulnerable"]
    print(f"detected: {len(result['hits'])}/{n} (correct line + CWE)   "
          f"right line, other CWE: {len(result['wrong_cwe'])}   "
          f"false alarms in {result['safe']} safe files: {len(result['false_alarms'])}")
    detectors: dict[str, int] = {}
    for _, source in result["hits"]:
        detectors[source] = detectors.get(source, 0) + 1
    print("hits by detector:", detectors or "-")
    print("missed:", ", ".join(result["misses"]) or "-")
    if result["wrong_cwe"]:
        print("wrong CWE:", ", ".join(result["wrong_cwe"]))
    print(f"other findings in vulnerable files (not the planted bug): {len(result['extras'])}")
    if result["false_alarms"]:
        print("false alarms:", ", ".join(f"{f}:{l} {c}" for f, l, c in result["false_alarms"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
