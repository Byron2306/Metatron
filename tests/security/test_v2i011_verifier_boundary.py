"""V2I-011: security invariants for the installed Phase 4 verifier."""

import ast
from pathlib import Path

SERVICE = Path(
    "/usr/lib/arda/src/arda_os/backend/services/"
    "arda_phase4_verifier_service.py"
)

GATE = Path(
    "/usr/lib/arda/src/arda_os/backend/services/"
    "phase4_attestation_gate.py"
)


def _function(path, name):
    tree = ast.parse(path.read_text())
    matches = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == name
    ]
    assert len(matches) == 1
    return matches[0]


def test_claimant_cannot_supply_quote_verdict():
    method = _function(GATE, "_verify_tpm_quote")

    forbidden_lookup = any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "local_evidence"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "quote_verification"
        for node in ast.walk(method)
    )

    assert not forbidden_lookup, (
        "REFUSE: verifier reads claimant-supplied quote verdict"
    )


def test_endpoint_enforces_mandatory_verification():
    method = _function(SERVICE, "verify_phase4")
    source = ast.unparse(method)

    assert "request.require_tpm_quote_verification" not in source
    assert "request.require_verifier_nonce" not in source
    assert "request.require_sigstore" not in source
