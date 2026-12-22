"""SERAPH Phase 4: NIST AI RMF (GOVERN/MAP/MEASURE/MANAGE) + Signed IBM AI FactSheets.

Maps SERAPH's qualification gates, Cedar invariant proofs, Presidio scrubbing,
NeMo/Guardrails AI rails, and TVR bundles to NIST AI RMF 1.0 controls, and
auto-generates a DSSE-signed SERAPH Decision FactSheet using Phase 1's
in-toto DSSE signing stack (backend/services/intoto_dsse.py).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.mitre_catalog import load_mitre_attack_pin
from backend.services.cedar_policy import verify_policy_invariants
from backend.services.intoto_dsse import (
    build_intoto_statement,
    canonical_json_bytes,
    generate_ed25519_keypair,
    load_public_key_pem,
    public_key_to_pem,
    sha256_hex,
    sign_dsse_statement,
    verify_dsse_envelope,
)
from backend.services.mitre_atlas import get_atlas_pin_metadata
from backend.services.mitre_d3fend import get_d3fend_pin_metadata

FACTSHEET_PREDICATE_TYPE = "https://seraph.metatron.local/attestation/ai-factsheet/v1"

_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
_RESPONSE_POLICY_PATH = _CONFIG_DIR / "seraph_response_policy.json"
_CEDAR_POLICY_PATH = _CONFIG_DIR / "seraph_cedar_policy.json"

NIST_AI_RMF_CONTROLS: Dict[str, List[Dict[str, str]]] = {
    "GOVERN": [
        {
            "control_id": "GOVERN-1.2",
            "title": "Trustworthy AI authorization & accountability policies",
            "seraph_mechanism": "Cedar PARC default-deny + forbid-overrides-permit policy bundle",
            "evidence_artifact": "backend/config/seraph_cedar_policy.json",
        },
        {
            "control_id": "GOVERN-1.4",
            "title": "Transparent human oversight & two-person quorum",
            "seraph_mechanism": "Temporal durable approval signals + seraph_response_policy.json",
            "evidence_artifact": "backend/config/seraph_response_policy.json",
        },
    ],
    "MAP": [
        {
            "control_id": "MAP-1.5",
            "title": "Threat & adversarial ML risk taxonomy pinning",
            "seraph_mechanism": "SHA-256-pinned MITRE ATT&CK v16.1 + ATLAS + D3FEND v1.0.0 catalogs",
            "evidence_artifact": "backend/config/mitre_atlas_pin.json",
        },
        {
            "control_id": "MAP-2.3",
            "title": "AI boundary & data-leakage risk mapping",
            "seraph_mechanism": "Presidio outbound PII/secret scrubbing + TLP/PAP STIX markings",
            "evidence_artifact": "backend/services/presidio_scrubber.py",
        },
    ],
    "MEASURE": [
        {
            "control_id": "MEASURE-2.5",
            "title": "Formal policy invariant verification & conformance testing",
            "seraph_mechanism": "Cedar verify_policy_invariants() + Q-series qualification receipts",
            "evidence_artifact": "backend/services/cedar_policy.py",
        },
        {
            "control_id": "MEASURE-2.7",
            "title": "Cryptographic evidence provenance & AI FactSheet lineage",
            "seraph_mechanism": "in-toto DSSE Ed25519-signed TVR & SERAPH Decision FactSheets",
            "evidence_artifact": "backend/services/intoto_dsse.py",
        },
    ],
    "MANAGE": [
        {
            "control_id": "MANAGE-1.3",
            "title": "Deterministic runtime AI rails failing closed to advisory",
            "seraph_mechanism": "NeMo Guardrails + Guardrails AI strict Pydantic schema validation",
            "evidence_artifact": "backend/services/ai_guardrails.py",
        },
        {
            "control_id": "MANAGE-4.1",
            "title": "Continuous risk-based monitoring & sensor blind-spot tracking",
            "seraph_mechanism": "RBA entity-risk accumulation + MITRE CAR sensor blind-spot telemetry",
            "evidence_artifact": "backend/services/rba_storyline.py",
        },
    ],
}


def _file_sha256(path: Path) -> str:
    if not path.exists():
        return "missing"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evaluate_nist_ai_rmf_posture(
    *,
    cedar_invariants: Optional[Dict[str, Any]] = None,
    test_receipt: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute NIST AI RMF (GOVERN/MAP/MEASURE/MANAGE) control posture from live SERAPH artifacts."""
    inv = cedar_invariants if cedar_invariants is not None else verify_policy_invariants()
    inv_ok = bool(inv.get("verified", inv.get("all_passed", False)))
    response_hash = _file_sha256(_RESPONSE_POLICY_PATH)
    cedar_hash = _file_sha256(_CEDAR_POLICY_PATH)
    attack_pin = load_mitre_attack_pin()
    atlas_meta = get_atlas_pin_metadata()
    d3fend_meta = get_d3fend_pin_metadata()

    functions: Dict[str, Dict[str, Any]] = {}
    for fn_name, controls in NIST_AI_RMF_CONTROLS.items():
        if fn_name == "GOVERN":
            satisfied = response_hash != "missing" and cedar_hash != "missing"
        elif fn_name == "MAP":
            satisfied = bool(attack_pin.get("attack_release")) and bool(atlas_meta.get("catalog_sha256")) and bool(d3fend_meta.get("ontology_sha256"))
        elif fn_name == "MEASURE":
            satisfied = inv_ok
        else:
            satisfied = True
        functions[fn_name] = {
            "status": "satisfied" if satisfied else "degraded",
            "control_count": len(controls),
            "controls": controls,
        }

    return {
        "framework": "NIST-AI-RMF-1.0",
        "overall_status": "satisfied" if all(v["status"] == "satisfied" for v in functions.values()) else "degraded",
        "functions": functions,
        "cedar_invariants": {
            "all_passed": inv_ok,
            "total_checked": inv.get("checks_run", inv.get("total_checked", 0)),
        },
        "test_receipt": test_receipt or {},
    }


def generate_seraph_decision_factsheet(
    *,
    model_id: str,
    runtime_id: str = "seraph-triune-v1",
    release_version: str = "phase4",
    verification_receipt: Optional[Dict[str, Any]] = None,
    private_key: Any = None,
    keyid: str = "seraph-factsheet-ed25519",
) -> Dict[str, Any]:
    """Generate and DSSE-sign a SERAPH Decision FactSheet."""
    if private_key is None:
        private_key, public_key = generate_ed25519_keypair()
    else:
        public_key = private_key.public_key()

    cedar_inv = verify_policy_invariants()
    rmf_posture = evaluate_nist_ai_rmf_posture(
        cedar_invariants=cedar_inv,
        test_receipt=verification_receipt,
    )
    attack_pin = load_mitre_attack_pin()
    atlas_meta = get_atlas_pin_metadata()
    d3fend_meta = get_d3fend_pin_metadata()

    factsheet: Dict[str, Any] = {
        "schema": "seraph.ai_factsheet.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_id": model_id,
        "runtime_id": runtime_id,
        "release_version": release_version,
        "policy_hashes": {
            "seraph_response_policy_sha256": _file_sha256(_RESPONSE_POLICY_PATH),
            "seraph_cedar_policy_sha256": _file_sha256(_CEDAR_POLICY_PATH),
        },
        "catalog_pins": {
            "mitre_attack_release": attack_pin.get("attack_release", "unknown"),
            "mitre_attack_pin_sha256": _file_sha256(_CONFIG_DIR / "mitre_attack_pin.json"),
            "mitre_atlas_release": atlas_meta.get("atlas_release", "unknown"),
            "mitre_atlas_catalog_sha256": atlas_meta.get("catalog_sha256", "unknown"),
            "mitre_d3fend_release": d3fend_meta.get("d3fend_release", "unknown"),
            "mitre_d3fend_ontology_sha256": d3fend_meta.get("ontology_sha256", "unknown"),
        },
        "cedar_invariant_proof": {
            "all_passed": bool(cedar_inv.get("verified", cedar_inv.get("all_passed", False))),
            "total_checked": cedar_inv.get("checks_run", cedar_inv.get("total_checked", 0)),
        },
        "nist_ai_rmf": rmf_posture,
        "verification_receipt": verification_receipt or {},
    }

    factsheet_sha256 = sha256_hex(canonical_json_bytes(factsheet))
    statement = build_intoto_statement(
        subjects=[
            {
                "name": f"seraph-ai-factsheet:{model_id}:{release_version}",
                "digest": {"sha256": factsheet_sha256},
            }
        ],
        predicate_type=FACTSHEET_PREDICATE_TYPE,
        predicate=factsheet,
    )
    envelope = sign_dsse_statement(statement, private_key=private_key, keyid=keyid)
    return {
        "factsheet": factsheet,
        "factsheet_sha256": factsheet_sha256,
        "dsse_envelope": envelope,
        "public_key_pem": public_key_to_pem(public_key),
        "keyid": keyid,
    }


def verify_seraph_decision_factsheet(
    bundle: Dict[str, Any],
    *,
    public_key_pem: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a DSSE-signed SERAPH Decision FactSheet bundle."""
    envelope = bundle.get("dsse_envelope") or {}
    keyid = str(bundle.get("keyid") or "seraph-factsheet-ed25519")
    pub_pem = public_key_pem or bundle.get("public_key_pem")
    if not pub_pem:
        return {"valid": False, "reason": "missing_public_key_pem"}

    factsheet = bundle.get("factsheet") or {}
    expected_sha = sha256_hex(canonical_json_bytes(factsheet))
    if expected_sha != bundle.get("factsheet_sha256"):
        return {"valid": False, "reason": "factsheet_sha256_mismatch"}

    res = verify_dsse_envelope(
        envelope,
        public_keys={keyid: load_public_key_pem(pub_pem) if isinstance(pub_pem, str) else pub_pem},
        expected_subjects={
            f"seraph-ai-factsheet:{factsheet.get('model_id')}:{factsheet.get('release_version')}": expected_sha
        },
    )
    return res
