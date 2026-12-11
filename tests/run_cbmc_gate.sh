#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

echo "[1/3] Running Phase 4 deterministic counterexample regressions (tests/test_phase4_regressions.py)..."
"$PYTHON_BIN" -m unittest discover -s "$ROOT/tests" -p "test_phase4_regressions.py" -v

echo "[2/3] Running CBMC 6.6.0 bounded model-checking proofs (tests/formal/run_cbmc_proofs.py)..."
"$PYTHON_BIN" "$ROOT/tests/formal/run_cbmc_proofs.py"

echo "[3/3] Running offline Z3 4.13.3 SMT-LIB2 proofs (tests/formal/run_z3_proofs.py)..."
"$PYTHON_BIN" "$ROOT/tests/formal/run_z3_proofs.py"

echo "All Phase 4 CBMC & Z3 formal verification gates PASSED."
