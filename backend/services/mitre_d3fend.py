"""Pinned MITRE D3FEND defensive countermeasure ontology and Digital Artifact bridge.

Pre-compiles ATT&CK <-> Digital Artifact <-> D3FEND lookups from a SHA-256-verified
repo-tracked pin (backend/config/mitre_d3fend_pin.json), maps SOAR PlaybookActions and
ARDA BPF LSM rules to D3FEND tactics (Harden, Detect, Isolate, Deceive, Evict, Restore),
ranks candidate defensive responses deterministically, and never bypasses PolicyEngine.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

DEFAULT_D3FEND_PIN_PATH = Path(__file__).resolve().parent.parent / "config" / "mitre_d3fend_pin.json"
VALID_D3FEND_TACTICS = ("Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore")

_TACTIC_BASE_PRIORITY: Dict[str, int] = {
    "Harden": 80,
    "Detect": 70,
    "Deceive": 65,
    "Restore": 60,
    "Isolate": 55,
    "Evict": 50,
}


def compute_d3fend_ontology_sha256(doc: Dict[str, Any]) -> str:
    payload = {
        "mappings": doc.get("mappings") or [],
        "action_catalog": doc.get("action_catalog") or {},
        "arda_rules": doc.get("arda_rules") or {},
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_d3fend_pin(pin_path: Optional[Path] = None) -> Dict[str, Any]:
    path = Path(pin_path) if pin_path is not None else DEFAULT_D3FEND_PIN_PATH
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc.get("mappings"), list) or not doc["mappings"]:
        raise ValueError("MITRE D3FEND pin missing mappings list")
    expected = str(doc.get("ontology_sha256") or "").strip().lower()
    actual = compute_d3fend_ontology_sha256(doc)
    if not expected or actual != expected:
        raise ValueError(f"MITRE D3FEND pin SHA-256 mismatch: expected {expected}, got {actual}")
    return doc


def verify_d3fend_pin(pin_path: Optional[Path] = None) -> Dict[str, Any]:
    try:
        doc = load_d3fend_pin(pin_path)
        return {
            "verified": True,
            "d3fend_release": doc["d3fend_release"],
            "ontology_sha256": doc["ontology_sha256"],
            "mapping_count": len(doc["mappings"]),
            "action_catalog_count": len(doc.get("action_catalog") or {}),
            "arda_rule_count": len(doc.get("arda_rules") or {}),
            "tactics": list(doc.get("tactics") or VALID_D3FEND_TACTICS),
        }
    except Exception as exc:
        return {"verified": False, "reason": str(exc)}


def get_d3fend_pin_metadata(pin_path: Optional[Path] = None) -> Dict[str, Any]:
    doc = load_d3fend_pin(pin_path)
    return {
        "d3fend_release": doc["d3fend_release"],
        "ontology_sha256": doc["ontology_sha256"],
        "mapping_count": len(doc["mappings"]),
        "verified": True,
    }


def _normalize_attack_id(technique_id: str) -> str:
    return str(technique_id or "").strip().upper()


def get_d3fend_for_attack(technique_id: str, pin_path: Optional[Path] = None) -> Dict[str, Any]:
    """Resolve an ATT&CK technique (or sub-technique) via the Digital Artifact bridge."""
    doc = load_d3fend_pin(pin_path)
    tid = _normalize_attack_id(technique_id)
    parent_tid = tid.split(".")[0] if "." in tid else tid

    exact = None
    parent = None
    for entry in doc["mappings"]:
        entry_id = _normalize_attack_id(entry.get("attack_technique", ""))
        if entry_id == tid:
            exact = entry
            break
        if entry_id == parent_tid and parent is None:
            parent = entry

    matched = exact or parent
    if not matched:
        return {
            "attack_technique": tid,
            "matched": False,
            "digital_artifact": None,
            "countermeasures": [],
        }
    return {
        "attack_technique": tid,
        "matched_technique": matched["attack_technique"],
        "matched": True,
        "digital_artifact": matched["digital_artifact"],
        "countermeasures": [dict(c) for c in matched.get("countermeasures") or []],
    }


def get_d3fend_for_playbook_action(action: str, pin_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    doc = load_d3fend_pin(pin_path)
    key = str(action.value if hasattr(action, "value") else action).strip().lower()
    entry = (doc.get("action_catalog") or {}).get(key)
    return dict(entry) if isinstance(entry, dict) else None


def get_d3fend_for_arda_rule(rule_id: str, pin_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    doc = load_d3fend_pin(pin_path)
    entry = (doc.get("arda_rules") or {}).get(str(rule_id).strip())
    return dict(entry) if isinstance(entry, dict) else None


def rank_defensive_responses(
    attack_techniques: Iterable[str],
    *,
    allowed_tactics: Optional[Iterable[str]] = None,
    exclude_destructive: bool = False,
    corroborated: bool = False,
    policy_engine: Any = None,
    principal: str = "triune_orchestrator",
    targets: Optional[List[str]] = None,
    trust_state: str = "trusted",
    evidence_confidence: float = 0.8,
    deception_only: bool = False,
    human_approved: bool = False,
    pin_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Deterministically rank candidate D3FEND responses via the Digital Artifact bridge.

    When policy_engine is supplied, every actionable recommendation is evaluated through
    policy_engine.evaluate(...) so D3FEND rankings NEVER bypass blast-radius caps,
    Cedar forbid invariants, or two-person approvals.
    """
    allowed_set = {str(t).strip() for t in allowed_tactics} if allowed_tactics else set(VALID_D3FEND_TACTICS)
    candidates: Dict[tuple[str, str, str], Dict[str, Any]] = {}

    for raw_tid in attack_techniques:
        resolved = get_d3fend_for_attack(raw_tid, pin_path=pin_path)
        if not resolved["matched"]:
            continue
        artifact = resolved["digital_artifact"]
        exact_bonus = 15 if resolved.get("matched_technique") == resolved["attack_technique"] else 5
        for cm in resolved["countermeasures"]:
            tactic = str(cm.get("tactic") or "")
            if tactic not in allowed_set:
                continue
            destructive = bool(cm.get("destructive"))
            if exclude_destructive and destructive:
                continue
            key = (cm["d3fend_id"], str(cm.get("seraph_action") or ""), str(cm.get("seraph_capability") or ""))
            base = _TACTIC_BASE_PRIORITY.get(tactic, 50) + exact_bonus
            if corroborated and destructive:
                base += 20
            elif not corroborated and destructive:
                base -= 25
            existing = candidates.get(key)
            if existing is None:
                candidates[key] = {
                    "d3fend_id": cm["d3fend_id"],
                    "name": cm["name"],
                    "tactic": tactic,
                    "digital_artifacts": [artifact],
                    "attack_techniques": [resolved["attack_technique"]],
                    "seraph_capability": cm.get("seraph_capability"),
                    "seraph_action": cm.get("seraph_action"),
                    "destructive": destructive,
                    "score": base,
                    "policy_decision": None,
                }
            else:
                if artifact not in existing["digital_artifacts"]:
                    existing["digital_artifacts"].append(artifact)
                if resolved["attack_technique"] not in existing["attack_techniques"]:
                    existing["attack_techniques"].append(resolved["attack_technique"])
                existing["score"] += 10

    ranked = sorted(
        candidates.values(),
        key=lambda item: (-item["score"], item["d3fend_id"], str(item.get("seraph_action") or "")),
    )

    if policy_engine is not None and targets:
        for item in ranked:
            action = item.get("seraph_action")
            if not action:
                continue
            decision = policy_engine.evaluate(
                principal=principal,
                action=action,
                targets=list(targets),
                trust_state=trust_state,
                evidence_confidence=evidence_confidence,
                deception_only=deception_only,
                corroborated=corroborated,
                human_approved=human_approved,
            )
            item["policy_decision"] = {
                "decision_id": decision.decision_id,
                "permitted": decision.permitted,
                "approval_tier": decision.approval_tier.value if hasattr(decision.approval_tier, "value") else str(decision.approval_tier),
                "reason": decision.denial_reason or "permitted",
            }

    return ranked
