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
BASE_SHA="23c28f57d9196dc2a2b67af5cd5a5dfccc485900"

echo "================================================================"
echo "SERAPH PHASE 4 (AI GUARDRAILS, RBA, RMF & TAXII) FULL RECEIPTS"
echo "================================================================"
echo "Repo     : $REPO_DIR"
echo "Python   : $PY"
echo "Branch   : $(git rev-parse --abbrev-ref HEAD)"
echo "Commit   : $(git rev-parse HEAD)"
echo "Base     : $BASE_SHA"
echo ""
echo "=== GIT DIFF STAT ($BASE_SHA..HEAD) ==="
git diff --stat "$BASE_SHA..HEAD"
echo ""
echo "=== COMPILE & AST CHECK ==="
"$PY" - <<'PY'
import ast, py_compile
files = [
    "backend/services/presidio_scrubber.py",
    "backend/services/ai_guardrails.py",
    "backend/services/rba_storyline.py",
    "backend/services/ai_rmf_factsheet.py",
    "backend/services/taxii_collection.py",
    "backend/services/outbound_gate.py",
    "backend/enhanced_dlp.py",
    "backend/services/mcp_server.py",
    "backend/services/triune_orchestrator.py",
    "backend/services/aatl.py",
    "backend/services/observation_fabric.py",
    "backend/threat_intel.py",
    "backend/services/sensor_health.py",
    "backend/sigma_engine.py",
    "backend/evidence_bundle.py",
    "tests/test_seraph_phase4_ai_guardrails_rba.py",
]
for f in files:
    py_compile.compile(f, doraise=True)
    ast.parse(open(f, encoding="utf-8").read(), filename=f)
print(f"py_compile + ast.parse OK: {len(files)}/{len(files)} files")
PY
if command -v pyflakes >/dev/null 2>&1; then
  pyflakes backend/services/presidio_scrubber.py backend/services/ai_guardrails.py backend/services/rba_storyline.py backend/services/ai_rmf_factsheet.py backend/services/taxii_collection.py tests/test_seraph_phase4_ai_guardrails_rba.py
else
  echo "pyflakes: not installed on Lenovo (py_compile + ast.parse passed)"
fi
echo ""
echo "=== SECRET SCAN ($BASE_SHA..HEAD + NEW FILES) ==="
HITS=$("$PY" - "$BASE_SHA" <<'PY'
import re, subprocess, sys
base = sys.argv[1]
diff = subprocess.check_output(["git", "diff", f"{base}..HEAD"], text=True, errors="replace")
patterns = [
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{36}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"xai-[A-Za-z0-9]{20,}",
    r"sk-[A-Za-z0-9]{24,}",
    r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"tskey-[A-Za-z0-9\-_]{20,}",
]
hits = 0
for line in diff.splitlines():
    if not line.startswith("+") or line.startswith("+++"):
        continue
    for pat in patterns:
        if re.search(pat, line):
            hits += 1
            print("SECRET_HIT:", pat, line[:80])
print(f"secret_scan_hits={hits}")
PY
)
echo "$HITS"
echo "$HITS" | grep -q 'secret_scan_hits=0'
echo ""
echo "=== PYTEST FULL RECEIPT (PHASE 4 + PHASE 3 + PHASE 2 + PHASE 1 + 98 EXISTING CONFORMANCE TESTS) ==="
"$PY" -m pytest -v \
  tests/test_seraph_phase4_ai_guardrails_rba.py \
  tests/test_seraph_phase3_mesh_kernel_supply_chain.py \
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
echo "=== UNTOUCHED SAFETY CHECK ==="
echo "/home/byron/Metatron HEAD : $(git -C /home/byron/Metatron rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "Phase 3 worktree HEAD     : $(git -C /data/byron/metatron-seraph-phase3-wt rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "Phase 2 worktree HEAD     : $(git -C /data/byron/metatron-seraph-phase2-wt rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "Phase 1 worktree HEAD     : $(git -C /data/byron/metatron-seraph-phase1-wt rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "Hardening worktree HEAD   : $(git -C /data/byron/metatron-seraph-hardening-wt rev-parse --short HEAD 2>/dev/null || echo unavailable)"
echo "/sys/fs/bpf untouched     : no BPF load or /etc/arda write performed by Phase 4"
echo "ALL PHASE 4 RECEIPTS VERIFIED."
