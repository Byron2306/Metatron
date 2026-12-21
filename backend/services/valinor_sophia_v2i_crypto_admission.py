"""V2I-021: offline structural and cryptographic admission.

A supplied AK path is test evidence, not enrollment authority.
Never grants production or constitutional release.
"""

from backend.services.valinor_sophia_v2i_admission import evaluate_admission
from backend.services.valinor_sophia_v2i_crypto import verify_quote
from backend.services.valinor_sophia_v2i_artifact_contract import verify_request_artifacts
from backend.services.valinor_sophia_v2i_domains import evaluate_domain


def evaluate_crypto_admission(
    request,
    *,
    binding,
    quote,
    signature,
    pcrs,
    lab_ak_public,
):
    admission = evaluate_admission(request)

    if admission["status"] != "NEEDS_AUTHORIZED_ENROLLMENT":
        return admission

    domain = evaluate_domain(binding, "ARDA_PHASE4")

    if not domain["ok"]:
        return {
            **admission,
            "status": "REFUSE",
            "reason": domain["reason"],
            "artifact_binding_verified": False,
            "cryptographic_verification_passed": False,
            "enrollment_authorized": False,
            "constitutional_release_authorized": False,
        }

    artifact_result = verify_request_artifacts(request, binding)

    if not artifact_result["ok"]:
        return {
            **admission,
            "status": "REFUSE",
            "reason": artifact_result["reason"],
            "artifact_binding_verified": False,
            "cryptographic_verification_passed": False,
            "enrollment_authorized": False,
            "constitutional_release_authorized": False,
        }

    try:
        crypto = verify_quote(
            binding=binding,
            quote=quote,
            signature=signature,
            pcrs=pcrs,
            trusted_ak_public=lab_ak_public,
        )
    except Exception:
        return {
            **admission,
            "status": "REFUSE",
            "reason": "cryptographic_verifier_error",
            "cryptographic_verification_passed": False,
        }

    if not crypto.get("ok"):
        return {
            **admission,
            "status": "REFUSE",
            "reason": crypto.get("reason", "cryptographic_verification_failed"),
            "cryptographic_verification_passed": False,
        }

    return {
        **admission,
        "status": "NEEDS_AUTHORIZED_ENROLLMENT",
        "reason": "cryptography_valid_but_enrollment_unverified",
        "cryptographic_verification_passed": True,
        "enrollment_authorized": False,
        "constitutional_release_authorized": False,
    }
