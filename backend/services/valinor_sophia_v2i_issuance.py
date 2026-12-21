"""V2I-042: offline machine-bound challenge issuance.

The registry must be independently protected before production use.
"""

from backend.services.valinor_sophia_v2i_enrollment import (
    authorize_machine_bound,
)


def issue_enrolled_challenge(
    registry,
    enrollment_path,
    *,
    context,
    machine_id,
    ak_name_hex,
    public_key_sha256,
    ttl=120,
):
    if not authorize_machine_bound(
        enrollment_path,
        machine_id=machine_id,
        ak_name_hex=ak_name_hex,
        public_key_sha256=public_key_sha256,
    ):
        return {
            "ok": False,
            "reason": "ak_not_enrolled_for_machine",
            "challenge_issued": False,
            "production_authorized": False,
        }

    try:
        challenge = registry.issue(
            context=context,
            authorized_ak_name=ak_name_hex,
            ttl=ttl,
        )
    except (ValueError, TypeError):
        return {
            "ok": False,
            "reason": "challenge_issuance_failed",
            "challenge_issued": False,
            "production_authorized": False,
        }

    return {
        "ok": True,
        "status": "LAB_CHALLENGE_ISSUED",
        "challenge": challenge,
        "challenge_issued": True,
        "production_authorized": False,
    }
