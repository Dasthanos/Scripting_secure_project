#!/usr/bin/env sh
# Presentation demo. Each step waits for Enter. Run from anywhere: ./demo.sh
set -eu
cd "$(dirname "$0")"
step() { printf '\n\033[1;36m== %s ==\033[0m\n$ %s\n' "$1" "$2"; printf '[Enter] '; read -r _; sh -c "$2"; }

step "1) Ollama, models and speed" "python3 secure_audit.py --doctor --embedding-model nomic-embed-text"
step "2) Static analysis only (no model): bundled examples" "python3 secure_audit.py --demo --no-llm --out demo_output | tail -4"
step "3) RAG in four steps on one function" "python3 examples/rag_demo.py"
step "4) Full agent pipeline on unseen benchmark code" "python3 secure_audit.py benchmark/cases --out bench_out | tail -4"
step "5) Score against the ground truth" "python3 benchmark/score.py bench_out/findings.json"
step "6) Report" "head -40 bench_out/report.md"
