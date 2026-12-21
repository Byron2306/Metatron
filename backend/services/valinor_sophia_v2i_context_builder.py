"""V2I-046: construct a challenge context from an enrollment identity.

Offline prototype. Enrollment provenance remains unverified.
"""

from backend.services.valinor_sophia_v2i_context import (
    SCHEMA,
    context_digest_v2i,
)


def build_context(*, enrollment, workload):
    refused = {
        "ok": False,
        "challenge_issued": False,
        "enrollment_authorized": False,
        "production_authorized": False,
    }

    if not isinstance(enrollment, dict) or not isinstance(workload, dict):
        return {**refused, "reason": "invalid_input"}

    enrollment_fields = {
        "machine_id", "ak_name_hex", "public_key_sha256", "enabled"
    }
    workload_fields = {
        "proof_domain", "artifact_commitment_sha256",
        "generation", "manifest_id", "policy_generation"
    }

    if set(enrollment) != enrollment_fields:
        return {**refused, "reason": "invalid_enrollment_fields"}

    if set(workload) != workload_fields:
        return {**refused, "reason": "invalid_workload_fields"}

    if enrollment["enabled"] is not True:
        return {**refused, "reason": "enrollment_disabled"}

    context = {
        "schema": SCHEMA,
        "machine_id": enrollment["machine_id"],
        "ak_name_hex": enrollment["ak_name_hex"],
        "public_key_sha256": enrollment["public_key_sha256"],
        **workload,
    }

    try:
        digest = context_digest_v2i(context)
    except (ValueError, TypeError, KeyError):
        return {**refused, "reason": "invalid_context"}

    return {
        **refused,
        "ok": True,
        "status": "LAB_CONTEXT_CONSTRUCTED",
        "context": context,
        "context_digest": digest,
    }
