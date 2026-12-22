import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


DEFAULT_ENTERPRISE_TECHNIQUE_TOTAL = 691
DEFAULT_ENTERPRISE_PARENT_TOTAL = 216


def load_mitre_attack_pin() -> Dict[str, Any]:
    """Load repo-tracked ATT&CK release/digest pin manifest with optional env overrides."""
    pin_path = Path(
        os.environ.get(
            "MITRE_ATTACK_PIN_PATH",
            str(Path(__file__).resolve().parent / "config" / "mitre_attack_pin.json"),
        )
    )
    pin: Dict[str, Any] = {}
    if pin_path.exists():
        try:
            pin = json.loads(pin_path.read_text(encoding="utf-8"))
        except Exception:
            pin = {}
    env_release = os.environ.get("MITRE_ATTACK_RELEASE", "").strip()
    env_sha = os.environ.get("MITRE_ATTACK_BUNDLE_SHA256", "").strip().lower()
    if env_release:
        pin["attack_release"] = env_release
    if env_sha:
        pin["attack_bundle_sha256"] = env_sha
    return pin


def validate_stix_bundle_references(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Validate STIX 2.1 bundle objects: filter revoked/deprecated and reject dangling refs.

    Checks source_ref, target_ref, and object_refs against active (non-revoked,
    non-deprecated) object IDs present in the bundle.
    """
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        return {
            "valid": False,
            "active_objects": [],
            "skipped_revoked_or_deprecated": 0,
            "dangling_references": [{"error": "bundle.objects must be a list"}],
        }

    active_objects: List[Dict[str, Any]] = []
    skipped = 0
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            skipped += 1
            continue
        active_objects.append(obj)

    active_ids = {str(o.get("id")) for o in active_objects if o.get("id")}
    dangling: List[Dict[str, str]] = []
    for obj in active_objects:
        oid = str(obj.get("id") or "unknown")
        for field in ("source_ref", "target_ref"):
            ref = obj.get(field)
            if ref is not None and str(ref) not in active_ids:
                dangling.append({"object_id": oid, "field": field, "missing_ref": str(ref)})
        refs = obj.get("object_refs")
        if isinstance(refs, list):
            for ref in refs:
                if str(ref) not in active_ids:
                    dangling.append({"object_id": oid, "field": "object_refs", "missing_ref": str(ref)})

    return {
        "valid": len(dangling) == 0,
        "active_objects": active_objects,
        "active_count": len(active_objects),
        "skipped_revoked_or_deprecated": skipped,
        "dangling_references": dangling,
    }


def load_mitre_catalog_totals() -> Dict[str, Any]:
    catalog_path = Path(
        os.environ.get(
            "MITRE_TECHNIQUE_CATALOG_PATH",
            str(Path(__file__).resolve().parent / "data" / "generated_mitre_techniques.json"),
        )
    )

    env_enterprise_total = int(
        os.environ.get("MITRE_ENTERPRISE_TECHNIQUE_TOTAL", str(DEFAULT_ENTERPRISE_TECHNIQUE_TOTAL))
        or DEFAULT_ENTERPRISE_TECHNIQUE_TOTAL
    )
    env_parent_total = int(
        os.environ.get("MITRE_ENTERPRISE_PARENT_TECHNIQUE_TOTAL", str(DEFAULT_ENTERPRISE_PARENT_TOTAL))
        or DEFAULT_ENTERPRISE_PARENT_TOTAL
    )

    payload: Dict[str, Any] = {}
    metadata: Dict[str, Any] = {}
    source_sha256: Optional[str] = None
    if catalog_path.exists():
        try:
            raw_bytes = catalog_path.read_bytes()
            source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            payload = json.loads(raw_bytes.decode("utf-8"))
            metadata = payload.get("metadata") or {}
        except Exception:
            payload = {}
            metadata = {}

    pin = load_mitre_attack_pin()
    attack_release = str(pin.get("attack_release") or "").strip() or None
    expected_sha256 = str(pin.get("attack_bundle_sha256") or "").strip().lower() or None
    digest_valid = bool(source_sha256 and expected_sha256 and source_sha256.lower() == expected_sha256)
    release_pinned = bool(attack_release and digest_valid)

    catalog_techniques = payload.get("catalog_techniques") or payload.get("techniques") or []
    enterprise_total = int(
        metadata.get("expected_technique_count")
        or metadata.get("enterprise_attack_techniques")
        or len(catalog_techniques)
        or env_enterprise_total
    )
    parent_total = int(metadata.get("enterprise_attack_parents") or env_parent_total)
    roadmap_total = int(
        os.environ.get("MITRE_ROADMAP_TARGET_TECHNIQUE_TOTAL", str(enterprise_total)) or enterprise_total
    )

    return {
        "catalog_path": str(catalog_path),
        "enterprise_technique_total": enterprise_total,
        "enterprise_parent_total": parent_total,
        "roadmap_target_total": roadmap_total,
        "attack_release": attack_release,
        "attack_bundle_sha256": source_sha256,
        "source_sha256": source_sha256,
        "expected_source_sha256": expected_sha256,
        "source_digest_valid": digest_valid,
        "release_pinned": release_pinned,
    }


def load_mitre_d3fend_pin() -> Dict[str, Any]:
    """Load and verify the repo-tracked MITRE D3FEND defensive ontology pin."""
    from backend.services.mitre_d3fend import load_d3fend_pin
    return load_d3fend_pin()


def verify_mitre_d3fend_pin() -> Dict[str, Any]:
    """Return SHA-256 verification status for the pinned MITRE D3FEND ontology."""
    from backend.services.mitre_d3fend import verify_d3fend_pin
    return verify_d3fend_pin()
