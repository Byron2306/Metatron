#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null || (cd "$SCRIPT_DIR/.." && pwd))"
cd "$REPO_DIR"

# Python resolution: PYTHON_BIN override -> repo .venv -> EdgeK-BEAST .venv -> python3
if [ -n "${PYTHON_BIN:-}" ] && [ -x "${PYTHON_BIN}" ]; then
  PY="$PYTHON_BIN"
elif [ -x "$REPO_DIR/.venv/bin/python" ]; then
  PY="$REPO_DIR/.venv/bin/python"
elif [ -x "/data/byron/dio-wsl-restored-20261015/home/byron/GitHub/EdgeK-BEAST/.venv/bin/python" ]; then
  PY="/data/byron/dio-wsl-restored-20261015/home/byron/GitHub/EdgeK-BEAST/.venv/bin/python"
else
  PY="$(command -v python3)"
fi
export PYTHONDONTWRITEBYTECODE=1

echo "=================================================================="
echo "SERAPH HARDENING & REFERENCE PATTERNS — FULL VERIFICATION RECEIPT"
echo "=================================================================="
echo "Worktree : $REPO_DIR"
echo "Branch   : $(git branch --show-current)"
echo "Commit   : $(git rev-parse HEAD)"
echo "Base     : b38e4ab28"
echo ""
echo "=== DIFF STAT (b38e4ab28..HEAD) ==="
git diff --stat b38e4ab28..HEAD
echo ""
echo "=== PY_COMPILE CHECK ON ALL TOUCHED PYTHON FILES ==="
PY_FILES=$(git diff --name-only b38e4ab28..HEAD | grep '\.py$' || true)
if [ -n "$PY_FILES" ]; then
  "$PY" -m py_compile $PY_FILES
  echo "py_compile OK ($(echo "$PY_FILES" | wc -l | tr -d ' ') Python files)"
fi
echo ""
echo "=== PYTEST FULL RECEIPT (15 NEW + 83 EXISTING CONFORMANCE TESTS) ==="
"$PY" -m pytest -v   tests/test_seraph_hardening_and_patterns.py   tests/test_arda_attestation_verifier_hardening.py   tests/test_arda_kernel_projection_hardening.py   tests/test_arda_recovery_conformance.py   tests/test_capability_lease_store_hardening.py   tests/test_identity_failclosed.py   tests/test_legacy_attestation_failclosed.py   tests/test_notation_capability_binding.py   tests/test_outbound_policy_hardening.py   tests/test_valinor_v2i_containment.py
