"""V2I-022: exact request-to-binding artifact verification."""

import hashlib
import hmac
import json

REQUIRED = (
    "manifest",
    "attestation_envelope",
    "evidence_bundle",
)


def verify_request_artifacts(request, binding):
    refused = {
        "ok": False,
        "artifact_binding_verified": False,
    }

    if not isinstance(request, dict) or not isinstance(binding, dict):
        return {**refused, "reason": "invalid_input"}

    hashes = binding.get("artifact_sha256")
    if not isinstance(hashes, dict):
        return {**refused, "reason": "missing_artifact_hashes"}

    if not set(REQUIRED).issubset(hashes):
        return {**refused, "reason": "artifact_contract_mismatch"}

    for name in REQUIRED:
        artifact = request.get(name)
        expected = hashes.get(name)

        if not isinstance(artifact, dict):
            return {**refused, "reason": "invalid_request_artifact"}

        if not isinstance(expected, str) or len(expected) != 64:
            return {**refused, "reason": "invalid_expected_digest"}

        try:
            canonical = json.dumps(
                artifact,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
            actual = hashlib.sha256(canonical).hexdigest()
        except (TypeError, ValueError, UnicodeError):
            return {**refused, "reason": "invalid_artifact_encoding"}

        if not hmac.compare_digest(actual, expected):
            return {**refused, "reason": "artifact_digest_mismatch"}

    return {
        "ok": True,
        "artifact_binding_verified": True,
        "status": "ARTIFACT_HASHES_MATCH",
        "enrollment_authorized": False,
        "constitutional_release_authorized": False,
    }
