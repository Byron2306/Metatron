"""V2C: fail-closed Sophia attestation admission contract.

Does not verify TPM signatures, authenticate a signer, issue challenges,
or authorize constitutional release.
"""

from __future__ import annotations


def evaluate(
    *,
    verifier_result: dict,
    expected_challenge_id: str,
    expected_binding_sha256: str,
    verified_quote_nonce: str | None = None,
) -> dict:
    result = {
        "schema": "dio.valinor.sophia_admission.v2c",
        "status": "REFUSE",
        "reason": "invalid_evidence",
        "authority": "UNTRUSTED_PROTOCOL_DIAGNOSTIC_ONLY",
        "artifact_provenance_verified": False,
        "constitutional_release_authorized": False,
    }

    def refuse(reason):
        result["reason"] = reason
        return result

    if not isinstance(verifier_result, dict):
        return refuse("missing_verifier_result")

    gate = verifier_result.get("gate")
    if not isinstance(gate, dict) or gate.get("ok") is not True:
        return refuse("attestation_gate_not_green")

    if gate.get("failures") != []:
        return refuse("attestation_failures_present")

    if (
        (gate.get("attestation_envelope_trust") or {})
        .get("verified") is not True
    ):
        return refuse("attestation_envelope_not_verified")

    signed = verifier_result.get("signed_verdict")
    if not isinstance(signed, dict) or not signed.get("signature"):
        return refuse("signed_verdict_missing")

    if signed.get("failures") != []:
        return refuse("signed_verdict_contains_failures")

    binding = verifier_result.get("sophia_binding")
    if not isinstance(binding, dict):
        return refuse("sophia_binding_missing")

    if (
        not isinstance(expected_binding_sha256, str)
        or len(expected_binding_sha256) != 64
        or binding.get("binding_sha256") != expected_binding_sha256
    ):
        return refuse("artifact_binding_mismatch")

    if (
        not isinstance(expected_challenge_id, str)
        or not expected_challenge_id
        or binding.get("challenge_id") != expected_challenge_id
    ):
        return refuse("challenge_id_mismatch")

    if (
        not isinstance(verified_quote_nonce, str)
        or not verified_quote_nonce
        or binding.get("challenge_nonce") != verified_quote_nonce
    ):
        return refuse("quote_nonce_binding_unverified")

    result["status"] = "STRUCTURAL_CHECKS_PASS"
    result["reason"] = "requires_authenticated_verifier_and_atomic_challenge_admission"
    return result
