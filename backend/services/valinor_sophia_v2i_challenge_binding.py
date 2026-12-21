"""V2I-054: verify durable challenge metadata and quote commitment."""

from backend.services.valinor_sophia_v2i_challenge_validation import (
    validate_challenge,
)
from backend.services.valinor_sophia_v2i_qualifying import (
    expected_qualifying_data,
)


def verify_challenge_binding(
    registry, *, challenge_id, challenge_nonce, context, quote_extra_data
):
    refused = {
        "ok": False,
        "challenge_authorized": False,
        "signature_verified": False,
        "production_authorized": False,
        "constitutional_release_authorized": False,
    }

    challenge = validate_challenge(
        registry,
        challenge_id=challenge_id,
        nonce=challenge_nonce,
        context=context,
    )

    if not challenge["ok"]:
        return {
            **refused,
            "reason": challenge.get("reason", "invalid_challenge"),
        }

    try:
        expected = expected_qualifying_data(
            challenge_id=challenge_id,
            challenge_nonce=challenge_nonce,
            context=context,
        )

        if (
            not isinstance(quote_extra_data, bytes)
            or len(quote_extra_data) != 32
        ):
            return {**refused, "reason": "invalid_extra_data"}

        import hmac
        if not hmac.compare_digest(expected, quote_extra_data):
            return {**refused, "reason": "qualifying_data_mismatch"}

    except (ValueError, TypeError, KeyError):
        return {**refused, "reason": "invalid_commitment"}

    return {
        **refused,
        "ok": True,
        "status": "LAB_CHALLENGE_COMMITMENT_MATCH",
    }
