"""V2I-020: fail-closed offline admission coordinator.

No production authorization, enrollment, or signing authority.
"""

from backend.services.valinor_sophia_v2i_request_gate import (
    evaluate_request,
)
from backend.services.valinor_sophia_v2i_policy import (
    resolve_policy,
)


def evaluate_admission(request):
    boundary = evaluate_request(request)

    if not boundary["ok"]:
        return {
            "status": "REFUSE",
            "reason": boundary["reason"],
            "structural_validation_passed": False,
            "cryptographic_verification_passed": False,
            "enrollment_authorized": False,
            "constitutional_release_authorized": False,
        }

    policy = resolve_policy()

    if not (
        policy.require_tpm_quote_verification
        and policy.require_verifier_nonce
        and not policy.allow_attested_only_boot
        and not policy.allow_missing_boot_measurement_for_live_proof
    ):
        return {
            "status": "REFUSE",
            "reason": "unsafe_verifier_policy",
            "structural_validation_passed": True,
            "cryptographic_verification_passed": False,
            "enrollment_authorized": False,
            "constitutional_release_authorized": False,
        }

    return {
        "status": "NEEDS_AUTHORIZED_ENROLLMENT",
        "reason": "independent_enrollment_and_freshness_unverified",
        "structural_validation_passed": True,
        "cryptographic_verification_passed": False,
        "enrollment_authorized": False,
        "constitutional_release_authorized": False,
    }
