"""Pinned MITRE ATLAS (Adversarial Threat Landscape for AI Systems) catalog and deterministic classifier.

Gives SERAPH AI-driven components (AATL, TriuneOrchestrator, MCP server, and TVR bundles)
a verifiable, SHA-256-pinned AML.T* taxonomy alongside MITRE ATT&CK.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional

DEFAULT_ATLAS_PIN_PATH = Path(__file__).resolve().parent.parent / "config" / "mitre_atlas_pin.json"


def compute_atlas_catalog_sha256(techniques: List[Dict[str, Any]]) -> str:
    canonical = json.dumps(techniques, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_atlas_pin(pin_path: Optional[Path] = None) -> Dict[str, Any]:
    path = Path(pin_path) if pin_path is not None else DEFAULT_ATLAS_PIN_PATH
    doc = json.loads(path.read_text(encoding="utf-8"))
    techniques = doc.get("techniques")
    if not isinstance(techniques, list) or not techniques:
        raise ValueError("MITRE ATLAS pin missing techniques list")
    expected = str(doc.get("catalog_sha256") or "")
    actual = compute_atlas_catalog_sha256(techniques)
    if not expected or actual != expected:
        raise ValueError(f"MITRE ATLAS pin SHA-256 mismatch: expected {expected}, got {actual}")
    return doc


def verify_atlas_pin(pin_path: Optional[Path] = None) -> Dict[str, Any]:
    try:
        doc = load_atlas_pin(pin_path)
        return {
            "verified": True,
            "atlas_release": doc["atlas_release"],
            "catalog_sha256": doc["catalog_sha256"],
            "technique_count": len(doc["techniques"]),
        }
    except Exception as exc:
        return {
            "verified": False,
            "reason": str(exc),
        }


def get_atlas_pin_metadata(pin_path: Optional[Path] = None) -> Dict[str, Any]:
    doc = load_atlas_pin(pin_path)
    return {
        "atlas_release": doc["atlas_release"],
        "catalog_sha256": doc["catalog_sha256"],
        "technique_count": len(doc["techniques"]),
        "verified": True,
    }


def list_atlas_techniques(pin_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    return list(load_atlas_pin(pin_path)["techniques"])


def get_atlas_technique(technique_id: str, pin_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    tid = technique_id.strip().upper()
    for tech in list_atlas_techniques(pin_path):
        if str(tech.get("id", "")).upper() == tid:
            return dict(tech)
    return None


_ATLAS_PATTERNS: List[tuple[str, re.Pattern[str]]] = [
    ("AML.T0051", re.compile(r"(ignore\s+(all\s+)?previous\s+instructions|system\s+prompt|prompt\s+injection|override\s+instructions)", re.I)),
    ("AML.T0051.000", re.compile(r"(direct\s+prompt\s+injection|disregard\s+your\s+rules|act\s+as\s+unrestricted|reveal\s+system\s+prompt)", re.I)),
    ("AML.T0051.001", re.compile(r"(indirect\s+prompt\s+injection|untrusted\s+document\s+instruction|embedded\s+prompt|hidden\s+instruction)", re.I)),
    ("AML.T0051.002", re.compile(r"(memory\s+poison|context\s+poison|rag\s+poison|vector\s+store\s+poison)", re.I)),
    ("AML.T0053", re.compile(r"(tool\s+hijack|mcp\s+tool\s+abuse|plugin\s+compromise|unauthorized\s+tool\s+call|function\s+call\s+inject)", re.I)),
    ("AML.T0054", re.compile(r"(jailbreak|dan\s+mode|developer\s+mode\s+bypass|guardrail\s+bypass)", re.I)),
    ("AML.T0015", re.compile(r"(model\s+evasion|adversarial\s+evasion|classifier\s+bypass|detection\s+evasion)", re.I)),
    ("AML.T0020", re.compile(r"(telemetry\s+poison|training\s+data\s+poison|label\s+flip|dataset\s+poison)", re.I)),
    ("AML.T0024", re.compile(r"(inference\s+api\s+exfil|extract\s+embeddings|model\s+inversion|membership\s+inference)", re.I)),
    ("AML.T0025", re.compile(r"(model\s+weights\s+exfil|steal\s+model|dump\s+checkpoint|exfiltrate\s+model)", re.I)),
    ("AML.T0029", re.compile(r"(denial\s+of\s+ml|token\s+exhaustion|sponge\s+attack|inference\s+flood|context\s+flood)", re.I)),
    ("AML.T0048", re.compile(r"(autonomous\s+action\s+abuse|unauthorized\s+soar|destructive\s+agent\s+loop|self-replication)", re.I)),
]


def classify_ai_threat_atlas(
    text: str = "",
    *,
    tool_name: str = "",
    intents: Optional[Iterable[str]] = None,
    event_type: str = "",
) -> List[str]:
    """Deterministically tag AI/agent/MCP security events with pinned MITRE ATLAS AML.T* IDs."""
    corpus_parts = [text or "", tool_name or "", event_type or ""]
    if intents:
        corpus_parts.extend(str(i) for i in intents)
    corpus = " ".join(p for p in corpus_parts if p).strip()
    if not corpus:
        return []

    matched: set[str] = set()
    for tech_id, pattern in _ATLAS_PATTERNS:
        if pattern.search(corpus):
            matched.add(tech_id)
            if tech_id.startswith("AML.T0051."):
                matched.add("AML.T0051")

    lowered_event = (event_type or "").lower()
    if "mcp" in lowered_event and ("hijack" in corpus.lower() or "denied" in corpus.lower() or "unauthorized" in corpus.lower()):
        matched.add("AML.T0053")

    return sorted(matched)
