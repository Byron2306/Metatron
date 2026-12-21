"""V2I-009: offline TPM AK enrollment-candidate validation.

Validates identity consistency only.
Never enrolls, authorizes, or releases anything.
"""
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def validate_candidate(tpm_public, tpm_name, pem_public):
    refused = {
        "status": "REFUSE",
        "enrollment_authorized": False,
        "constitutional_release_authorized": False,
    }

    if not all(isinstance(x, bytes) for x in
               (tpm_public, tpm_name, pem_public)):
        return {**refused, "reason": "invalid_input"}

    if len(tpm_public) < 16 or len(tpm_name) != 34:
        return {**refused, "reason": "invalid_structure"}

    size = int.from_bytes(tpm_public[:2], "big")
    if size != len(tpm_public) - 2:
        return {**refused, "reason": "invalid_public_size"}

    if tpm_public[2:6] != b"\x00\x01\x00\x0b":
        return {**refused, "reason": "unsupported_key"}

    computed_name = b"\x00\x0b" + hashlib.sha256(
        tpm_public[2:]
    ).digest()

    if computed_name != tpm_name:
        return {**refused, "reason": "name_mismatch"}

    try:
        key = serialization.load_pem_public_key(pem_public)
        if not isinstance(key, rsa.RSAPublicKey):
            return {**refused, "reason": "not_rsa"}

        offset = 10
        policy_size = int.from_bytes(
            tpm_public[offset:offset + 2], "big"
        )
        offset += 2 + policy_size

        offset += 12
        modulus_size = int.from_bytes(
            tpm_public[offset:offset + 2], "big"
        )
        offset += 2

        if modulus_size != 256:
            return {**refused, "reason": "invalid_modulus_size"}

        modulus = int.from_bytes(
            tpm_public[offset:offset + modulus_size], "big"
        )

        numbers = key.public_numbers()
        if numbers.n != modulus or numbers.e != 65537:
            return {**refused, "reason": "public_key_mismatch"}

    except (ValueError, TypeError, IndexError):
        return {**refused, "reason": "public_key_parse_failed"}

    return {
        "status": "NEEDS_AUTHORIZED_ENROLLMENT",
        "ak_name_hex": computed_name.hex(),
        "public_key_sha256": hashlib.sha256(
            pem_public
        ).hexdigest(),
        "enrollment_authorized": False,
        "constitutional_release_authorized": False,
    }
