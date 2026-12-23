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

BASE_SHA="50df31ec518664705008beb3de0b43011c42d61d"

echo "=================================================================="
echo "SERAPH PHASE 2 (WORLD MODEL & GOVERNED AUTONOMY) — FULL RECEIPT"
echo "=================================================================="
echo "Worktree : $REPO_DIR"
echo "Branch   : $(git branch --show-current)"
echo "Commit   : $(git rev-parse HEAD)"
echo "Base     : $BASE_SHA"
echo ""
echo "=== DIFF STAT ($BASE_SHA..HEAD) ==="
git diff --stat "$BASE_SHA..HEAD"
echo ""
echo "=== PY_COMPILE & AST CHECK ON ALL TOUCHED PYTHON FILES ==="
PY_FILES=$(git diff --name-only "$BASE_SHA..HEAD" | grep '\.py$' || true)
if [ -n "$PY_FILES" ]; then
  "$PY" -m py_compile $PY_FILES
  "$PY" -c "
import ast, pathlib, sys
files = sys.argv[1:]
for f in files:
    ast.parse(pathlib.Path(f).read_text(encoding='utf-8'), filename=f)
print(f'py_compile + AST OK ({len(files)} Python files)')
" $PY_FILES
fi
if command -v pyflakes >/dev/null 2>&1; then
  pyflakes $PY_FILES
else
  echo "pyflakes: not installed on host (reported honestly)"
fi
echo ""
echo "=== SECRET SCAN ($BASE_SHA..HEAD) ==="
HITS=$("$PY" -c "
import re, subprocess
diff = subprocess.check_output(['git', 'diff', '$BASE_SHA..HEAD'], text=True, errors='replace')
patterns = [
    r'AKIA[0-9A-Z]{16}',
    r'ghp_[A-Za-z0-9]{36}',
    r'github_pat_[A-Za-z0-9_]{20,}',
    r'xai-[A-Za-z0-9]{20,}',
    r'sk-[A-Za-z0-9]{24,}',
    r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
    r'tskey-[A-Za-z0-9\-_]{20,}',
]
hits = 0
for line in diff.splitlines():
    if not line.startswith('+') or line.startswith('+++'):
        continue
    for pat in patterns:
        if re.search(pat, line):
            hits += 1
            print('SECRET_HIT:', pat, line[:80])
print(f'secret_scan_hits={hits}')
")
echo "$HITS"
echo "$HITS" | grep -q 'secret_scan_hits=0'
echo ""
echo "=== PYTEST FULL RECEIPT (PHASE 2 + PHASE 1 + 98 EXISTING CONFORMANCE TESTS) ==="
"$PY" -m pytest -v \
  tests/test_seraph_phase2_world_model_governance.py \
  tests/test_seraph_phase1_evidence_truth.py \
  tests/test_seraph_hardening_and_patterns.py \
  tests/test_arda_attestation_verifier_hardening.py \
  tests/test_arda_kernel_projection_hardening.py \
  tests/test_arda_recovery_conformance.py \
  tests/test_capability_lease_store_hardening.py \
  tests/test_identity_failclosed.py \
  tests/test_legacy_attestation_failclosed.py \
  tests/test_notation_capability_binding.py \
  tests/test_outbound_policy_hardening.py \
  tests/test_valinor_v2i_containment.py
echo ""
echo "=== UNTOUCHED CHECK ==="
echo "/home/byron/Metatron HEAD : $(git -C /home/byron/Metatron rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "Phase 1 worktree HEAD     : $(git -C /data/byron/metatron-seraph-phase1-wt rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "Hardening worktree HEAD   : $(git -C /data/byron/metatron-seraph-hardening-wt rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "ALL PHASE 2 RECEIPTS VERIFIED."
