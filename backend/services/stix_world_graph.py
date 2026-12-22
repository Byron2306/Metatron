"""
SERAPH Phase 3 -- OpenCTI-Inspired STIX 2.1 Bi-Temporal World Graph & Provenance.

Provides:
- Deterministic OASIS STIX 2.1 UUIDv5 standard_id generation
  (namespace 00abedb4-aa42-466c-9c01-fed23315a9b7) for cross-sensor deduplication
  (Suricata, Zeek, Wazuh, external CTI feeds).
- Mandatory TLP & PAP marking definitions with fail-closed outbound sharing
  and MCP tool exposure enforcement.
- Multi-source confidence scoring with confidence caps on unvetted public CTI feeds.
- Bi-temporal validity windows (valid_from/valid_until + created/modified).
- Explicit STIX 2.1 SRO relationship types with start_time/stop_time & provenance
  linking every WorldEntity back to CanonicalObservation IDs.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple
from pydantic import BaseModel, Field

# Official OASIS STIX 2.1 deterministic UUIDv5 namespace
STIX_21_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

MAX_UNVETTED_FEED_CONFIDENCE = 50


class StixObjectType(str, Enum):
    INDICATOR = "indicator"
    THREAT_ACTOR = "threat-actor"
    CAMPAIGN = "campaign"
    INTRUSION_SET = "intrusion-set"
    MALWARE = "malware"
    INFRASTRUCTURE = "infrastructure"
    VULNERABILITY = "vulnerability"
    IDENTITY = "identity"
    OBSERVED_DATA = "observed-data"
    RELATIONSHIP = "relationship"
    IPV4_ADDR = "ipv4-addr"
    DOMAIN_NAME = "domain-name"
    FILE = "file"
    SOFTWARE = "software"
    HOST = "x-seraph-host"
    ARTIFACT = "artifact"


class StixRelationType(str, Enum):
    INDICATES = "indicates"
    USES = "uses"
    ATTRIBUTED_TO = "attributed-to"
    MITIGATES = "mitigates"
    TARGETS = "targets"
    COMMUNICATES_WITH = "communicates-with"
    DERIVED_FROM = "derived-from"
    DEPLOYED_ON = "deployed-on"
    HAS_SBOM = "has-sbom"
    CERTIFY_VULN = "certify-vuln"
    CERTIFY_VEX = "certify-vex"
    HAS_SLSA = "has-slsa"
    IS_DEPENDENCY = "is-dependency"


# Canonical TLP 2.0 & PAP marking definition refs
TLP_MARKINGS: Dict[str, int] = {
    "marking-definition--tlp-clear": 0,
    "marking-definition--tlp-green": 1,
    "marking-definition--tlp-amber": 2,
    "marking-definition--tlp-amber-strict": 3,
    "marking-definition--tlp-red": 4,
}

PAP_MARKINGS: Dict[str, int] = {
    "marking-definition--pap-clear": 0,
    "marking-definition--pap-green": 1,
    "marking-definition--pap-amber": 2,
    "marking-definition--pap-red": 3,
}

# Maximum TLP restrictiveness level allowed per destination scope
DESTINATION_MAX_TLP: Dict[str, int] = {
    "public": 0,                     # TLP:CLEAR only
    "mcp_external": 1,               # TLP:CLEAR, TLP:GREEN
    "community": 1,                  # TLP:CLEAR, TLP:GREEN
    "trusted_partner": 2,            # up to TLP:AMBER
    "organization_internal": 3,      # up to TLP:AMBER+STRICT
    "mcp_internal": 3,               # up to TLP:AMBER+STRICT
    "internal_incident_owner": 4,    # up to TLP:RED
}

# Maximum PAP restrictiveness level allowed per action class
ACTION_MAX_PAP: Dict[str, int] = {
    "passive_read": 3,               # All PAP levels
    "internal_enrichment": 2,        # PAP:CLEAR, GREEN, AMBER
    "external_passive_lookup": 1,    # PAP:CLEAR, GREEN
    "active_external_probe": 0,      # PAP:CLEAR only
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def canonicalize_stix_key(stix_type: str, canonical_key: Any) -> str:
    """
    Produce a deterministic canonical JSON string for STIX 2.1 UUIDv5 generation.
    Normalizes string case/whitespace for indicators, IPs, domains, and hashes
    so Suricata, Zeek, Wazuh, and CTI feeds deduplicate into one entity.
    """
    if isinstance(canonical_key, str):
        norm = canonical_key.strip().lower()
        return json.dumps({"type": stix_type.strip().lower(), "key": norm}, sort_keys=True, separators=(",", ":"))
    if isinstance(canonical_key, dict):
        cleaned = {
            str(k).strip().lower(): (v.strip().lower() if isinstance(v, str) else v)
            for k, v in canonical_key.items()
        }
        cleaned["type"] = stix_type.strip().lower()
        return json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
    return json.dumps({"type": stix_type.strip().lower(), "key": str(canonical_key).strip().lower()}, sort_keys=True, separators=(",", ":"))


def stix_standard_id(stix_type: str, canonical_key: Any) -> str:
    """
    Generate a deterministic STIX 2.1 standard_id: '<stix_type>--<uuidv5>'.
    Uses the official OASIS STIX 2.1 namespace UUID.
    """
    norm_type = stix_type.strip().lower()
    canonical = canonicalize_stix_key(norm_type, canonical_key)
    uid = uuid.uuid5(STIX_21_NAMESPACE, canonical)
    return f"{norm_type}--{uid}"


def stix_relationship_id(
    source_stix_id: str,
    relationship_type: str,
    target_stix_id: str,
) -> str:
    """Generate a deterministic STIX 2.1 SRO relationship ID."""
    return stix_standard_id(
        "relationship",
        {
            "source_ref": source_stix_id,
            "relationship_type": relationship_type.strip().lower(),
            "target_ref": target_stix_id,
        },
    )


class EntityProvenance(BaseModel):
    source_ref: str = "identity--seraph-sensor-local"
    observation_ids: List[str] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=_utc_now)
    last_seen: datetime = Field(default_factory=_utc_now)
    decay_model: str = "default"
    feed_trust_tier: str = "internal_sensor"  # internal_sensor | vetted_partner | unvetted_public
    corroborating_sources: List[str] = Field(default_factory=list)


class MarkingDecision(BaseModel):
    allowed: bool
    reason: str
    effective_tlp: Optional[str] = None
    effective_pap: Optional[str] = None
    destination_scope: str


def extract_tlp_level(marking_refs: Sequence[str]) -> Tuple[Optional[str], Optional[int]]:
    """Return the strictest TLP marking in marking_refs, or (None, None) if missing."""
    best_ref: Optional[str] = None
    best_lvl: Optional[int] = None
    for ref in marking_refs or ():
        norm = str(ref).strip().lower()
        if norm in TLP_MARKINGS:
            lvl = TLP_MARKINGS[norm]
            if best_lvl is None or lvl > best_lvl:
                best_lvl = lvl
                best_ref = norm
    return best_ref, best_lvl


def extract_pap_level(marking_refs: Sequence[str]) -> Tuple[Optional[str], Optional[int]]:
    """Return the strictest PAP marking in marking_refs, or (None, None) if absent."""
    best_ref: Optional[str] = None
    best_lvl: Optional[int] = None
    for ref in marking_refs or ():
        norm = str(ref).strip().lower()
        if norm in PAP_MARKINGS:
            lvl = PAP_MARKINGS[norm]
            if best_lvl is None or lvl > best_lvl:
                best_lvl = lvl
                best_ref = norm
    return best_ref, best_lvl


def check_sharing_allowed(
    marking_refs: Sequence[str],
    destination_scope: str = "mcp_external",
    action_class: str = "passive_read",
) -> MarkingDecision:
    """
    Fail-closed TLP/PAP enforcement before outbound sharing, export, or MCP exposure.
    - Missing or unrecognized TLP marking -> DENY.
    - Unknown destination_scope -> DENY.
    - TLP stricter than destination allows -> DENY.
    - PAP stricter than action_class allows -> DENY.
    """
    tlp_ref, tlp_lvl = extract_tlp_level(marking_refs)
    pap_ref, pap_lvl = extract_pap_level(marking_refs)

    if tlp_ref is None or tlp_lvl is None:
        return MarkingDecision(
            allowed=False,
            reason="Fail-closed: missing mandatory TLP marking_ref",
            effective_tlp=None,
            effective_pap=pap_ref,
            destination_scope=destination_scope,
        )

    if destination_scope not in DESTINATION_MAX_TLP:
        return MarkingDecision(
            allowed=False,
            reason=f"Fail-closed: unknown destination_scope '{destination_scope}'",
            effective_tlp=tlp_ref,
            effective_pap=pap_ref,
            destination_scope=destination_scope,
        )

    max_tlp = DESTINATION_MAX_TLP[destination_scope]
    if tlp_lvl > max_tlp:
        return MarkingDecision(
            allowed=False,
            reason=f"Denied: {tlp_ref} exceeds allowed TLP level for '{destination_scope}'",
            effective_tlp=tlp_ref,
            effective_pap=pap_ref,
            destination_scope=destination_scope,
        )

    if action_class not in ACTION_MAX_PAP:
        return MarkingDecision(
            allowed=False,
            reason=f"Fail-closed: unknown PAP action_class '{action_class}'",
            effective_tlp=tlp_ref,
            effective_pap=pap_ref,
            destination_scope=destination_scope,
        )

    if pap_lvl is not None and pap_lvl > ACTION_MAX_PAP[action_class]:
        return MarkingDecision(
            allowed=False,
            reason=f"Denied: {pap_ref} forbids action_class '{action_class}'",
            effective_tlp=tlp_ref,
            effective_pap=pap_ref,
            destination_scope=destination_scope,
        )

    return MarkingDecision(
        allowed=True,
        reason="Allowed under TLP/PAP policy",
        effective_tlp=tlp_ref,
        effective_pap=pap_ref,
        destination_scope=destination_scope,
    )


def compute_multi_source_confidence(
    base_confidence: int,
    *,
    feed_trust_tier: str = "internal_sensor",
    corroborating_source_count: int = 1,
    existing_confidence: Optional[int] = None,
) -> int:
    """
    Compute bounded STIX 2.1 confidence (0..100) across multiple sensors/feeds.
    Unvetted public CTI feeds are strictly capped at MAX_UNVETTED_FEED_CONFIDENCE (50)
    unless corroborated by internal/vetted sources.
    """
    score = max(0, min(100, int(base_confidence)))
    if feed_trust_tier == "unvetted_public":
        score = min(score, MAX_UNVETTED_FEED_CONFIDENCE)
    elif corroborating_source_count > 1:
        bonus = min(20, (corroborating_source_count - 1) * 7)
        score = min(100, score + bonus)

    if existing_confidence is not None:
        if feed_trust_tier == "unvetted_public":
            score = max(existing_confidence, min(score, MAX_UNVETTED_FEED_CONFIDENCE))
        else:
            score = min(100, max(existing_confidence, score) + (5 if corroborating_source_count > 1 else 0))

    return max(0, min(100, int(score)))


def is_bitemporally_valid(
    valid_from: Optional[datetime],
    valid_until: Optional[datetime],
    *,
    as_of: Optional[datetime] = None,
    created: Optional[datetime] = None,
    recorded_as_of: Optional[datetime] = None,
) -> bool:
    """
    Bi-temporal check:
    - Valid time: valid_from <= as_of < valid_until (open-ended if valid_until is None).
    - Transaction time (optional): created <= recorded_as_of.
    """
    query_valid = _ensure_utc(as_of) or _utc_now()
    vf = _ensure_utc(valid_from)
    vu = _ensure_utc(valid_until)
    if vf is not None and query_valid < vf:
        return False
    if vu is not None and query_valid >= vu:
        return False
    if recorded_as_of is not None and created is not None:
        if _ensure_utc(created) > _ensure_utc(recorded_as_of):
            return False
    return True


def validate_cti_ingestion(
    *,
    marking_refs: Sequence[str],
    confidence: int,
    feed_trust_tier: str,
) -> Tuple[bool, str, int]:
    """
    Fail-closed CTI ingestion guard:
    - Requires a valid TLP marking_ref (rejects unvetted/unmarked feeds).
    - Enforces MAX_UNVETTED_FEED_CONFIDENCE cap on unvetted_public feeds.
    """
    tlp_ref, _ = extract_tlp_level(marking_refs)
    if tlp_ref is None:
        return False, "Rejected CTI ingestion: missing valid TLP marking_ref", 0
    capped = compute_multi_source_confidence(confidence, feed_trust_tier=feed_trust_tier)
    return True, "Accepted", capped
