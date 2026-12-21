"""Valinor V2E: TPM quote qualifying-data commitment.

Calculates expected qualifying data only.
Does not inspect or authenticate TPM quotes.
"""

import hashlib
import hmac

from backend.services.valinor_sophia_challenge import verify_binding

DOMAIN = b"DIO|VALINOR|SOPHIA|TPM-QUOTE|V1\x00"


def expected_qualifying_data(binding: dict) -> bytes:
    if not verify_binding(binding):
        raise ValueError("invalid_sophia_binding")

    fields = (
        binding["challenge_id"],
        binding["challenge_nonce"],
        binding["binding_sha256"],
    )

    encoded = bytearray(DOMAIN)

    for field in fields:
        value = field.encode("utf-8")
        encoded.extend(len(value).to_bytes(4, "big"))
        encoded.extend(value)

    return hashlib.sha256(encoded).digest()


def matches_verified_quote(
    binding: dict,
    verified_quote_qualifying_data: bytes,
) -> bool:
    """Only call with bytes extracted from an authenticated TPM quote."""

    if not isinstance(verified_quote_qualifying_data, bytes):
        return False

    try:
        expected = expected_qualifying_data(binding)
    except (ValueError, KeyError, TypeError):
        return False

    return hmac.compare_digest(
        expected,
        verified_quote_qualifying_data,
    )
