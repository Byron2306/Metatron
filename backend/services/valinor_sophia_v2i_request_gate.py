"""V2I-015: fail-closed request admission boundary.

Offline prototype only. No enrollment or release authority.
"""

from typing import Any

from backend.services.valinor_sophia_v2i_policy import (
    PRODUCTION_POLICY,
    reject_policy_override,
)


FORBIDDEN_CLAIMANT_FIELDS = frozenset({
    "quote_verification",
    "quote_verification_path",
    "manifest_path",
    "attestation_envelope_path",
    "evidence_bundle_path",
    "pcr_baseline_path",
})



FORBIDDEN_NESTED_KEYS = frozenset({
    "quote_verification",
    "quote_verification_path",
    "manifest_path",
    "attestation_envelope_path",
    "evidence_bundle_path",
    "pcr_baseline_path",
    "signature_blob_path",
    "quote_blob_path",
    "ak_public_path",
    "pcr_blob_path",
    *PRODUCTION_POLICY.__dataclass_fields__,
})


def _find_forbidden(value, depth=0, seen=None):
    if depth > 16:
        return "excessive_nesting"

    if seen is None:
        seen = set()

    if isinstance(value, (dict, list)):
        if id(value) in seen:
            return "cyclic_structure"
        seen.add(id(value))

        try:
            if isinstance(value, dict):
                for key, child in value.items():
                    if not isinstance(key, str):
                        return "non_string_key"
                    if key in FORBIDDEN_NESTED_KEYS:
                        return key
                    result = _find_forbidden(child, depth + 1, seen)
                    if result is not None:
                        return result
            else:
                for child in value:
                    result = _find_forbidden(child, depth + 1, seen)
                    if result is not None:
                        return result
        finally:
            seen.remove(id(value))

    return None



ALLOWED_TOP_LEVEL_FIELDS = frozenset({
    "manifest",
    "attestation_envelope",
    "evidence_bundle",
    "pcr_baseline",
})


def _unknown_top_level_fields(request):
    return sorted(
        key for key in request
        if key not in ALLOWED_TOP_LEVEL_FIELDS
    )


def evaluate_request(request: Any) -> dict:
    if not isinstance(request, dict):
        return {"ok": False, "reason": "invalid_request"}

    unknown = _unknown_top_level_fields(request)
    if unknown:
        return {
            "ok": False,
            "reason": "unknown_request_fields",
            "fields": unknown,
        }

    forbidden_nested = _find_forbidden(request)
    if forbidden_nested is not None:
        return {
            "ok": False,
            "reason": "forbidden_nested_authority",
            "field": forbidden_nested,
        }

    policy_result = reject_policy_override(request)
    if not policy_result["ok"]:
        return {
            "ok": False,
            "reason": "claimant_policy_override",
        }

    forbidden = sorted(
        FORBIDDEN_CLAIMANT_FIELDS.intersection(request)
    )

    if forbidden:
        return {
            "ok": False,
            "reason": "forbidden_evidence_authority",
            "fields": forbidden,
        }

    required = (
        "manifest",
        "attestation_envelope",
        "evidence_bundle",
    )

    if any(not isinstance(request.get(k), dict) for k in required):
        return {
            "ok": False,
            "reason": "missing_structured_evidence",
        }

    evidence = request["evidence_bundle"]

    if "quote_verification" in evidence:
        return {
            "ok": False,
            "reason": "embedded_verification_forbidden",
        }

    return {
        "ok": True,
        "status": "STRUCTURAL_ADMISSION_ONLY",
        "policy": PRODUCTION_POLICY,
        "cryptographic_verification_completed": False,
        "enrollment_authorized": False,
        "constitutional_release_authorized": False,
    }
