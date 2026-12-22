#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_DIR"

PY="/data/byron/dio-wsl-restored-20261015/home/byron/GitHub/EdgeK-BEAST/.venv/bin/python"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi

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
