"""V2I-024: fail-closed proof-domain separation."""

SOPHIA_SCHEMA = "dio.valinor.sophia_artifact_binding.v1"
PHASE4_SCHEMA = "dio.arda.phase4_attestation.v1"

SOPHIA_ARTIFACTS = frozenset({
    "manuscript",
    "prompt",
    "response",
    "rubric",
    "zpd_guidance",
})


def evaluate_domain(binding, expected_domain):
    refused = {
        "ok": False,
        "cross_domain_authorized": False,
        "production_admission_authorized": False,
        "constitutional_release_authorized": False,
    }

    if not isinstance(binding, dict):
        return {**refused, "reason": "invalid_binding"}

    schema = binding.get("schema")

    if expected_domain == "SOPHIA":
        if schema != SOPHIA_SCHEMA:
            return {**refused, "reason": "wrong_proof_domain"}

        artifacts = binding.get("artifact_sha256")
        if not isinstance(artifacts, dict):
            return {**refused, "reason": "missing_artifacts"}

        if set(artifacts) != SOPHIA_ARTIFACTS:
            return {**refused, "reason": "unexpected_artifact_contract"}

        if (
            binding.get("artifact_provenance_verified") is not False
            or binding.get("constitutional_release_authorized") is not False
            or binding.get("authority") != "UNVERIFIED_BINDING_ONLY"
        ):
            return {**refused, "reason": "unexpected_authority_claim"}

        return {
            **refused,
            "ok": True,
            "status": "SOPHIA_DOMAIN_IDENTIFIED_ONLY",
        }

    if expected_domain == "ARDA_PHASE4":
        if schema != PHASE4_SCHEMA:
            return {**refused, "reason": "wrong_proof_domain"}

        return {
            **refused,
            "reason": "phase4_schema_not_yet_implemented",
        }

    return {**refused, "reason": "unknown_expected_domain"}
