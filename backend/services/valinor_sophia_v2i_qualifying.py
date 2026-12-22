"""V2I-053: TPM qualifying-data construction.

A commitment is not proof of issuance, enrollment or attestation.
"""

import hashlib

from backend.services.valinor_sophia_v2i_context import context_digest_v2i

DOMAIN = b"DIO|VALINOR|V2I|TPM-QUOTE|V1\x00"


def expected_qualifying_data(*, challenge_id, challenge_nonce, context):
    if not isinstance(challenge_id, str) or len(challenge_id) != 32:
        raise ValueError("invalid_challenge_id")
    if not isinstance(challenge_nonce, str) or len(challenge_nonce) != 64:
        raise ValueError("invalid_challenge_nonce")

    try:
        if len(bytes.fromhex(challenge_id)) != 16:
            raise ValueError("invalid_challenge_id")
        if len(bytes.fromhex(challenge_nonce)) != 32:
            raise ValueError("invalid_challenge_nonce")
    except ValueError:
        raise ValueError("invalid_challenge_encoding") from None

    context_hash = context_digest_v2i(context)

    fields = (
        challenge_id.encode("ascii"),
        challenge_nonce.encode("ascii"),
        context_hash.encode("ascii"),
    )

    message = DOMAIN + b"".join(
        len(field).to_bytes(4, "big") + field
        for field in fields
    )

    return hashlib.sha256(message).digest()
