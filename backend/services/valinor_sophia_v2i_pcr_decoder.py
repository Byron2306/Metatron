"""V2I-032: strict decoder for the verified 668-byte PCR fixture format.

This is an accepted-format subset, not a general TPM parser.
Cryptographic signature verification and authorization remain separate.
"""

import hashlib
import hmac

EXPECTED_HEADER = bytes.fromhex("010000000b0003830800")
EXPECTED_SIZE = 668
PCR_OFFSETS = {0: 142, 1: 208, 7: 274, 11: 340}


def decode_pcr_fixture(data, signed_digest):
    refused = {
        "ok": False,
        "pcr_provenance_verified": False,
        "measured_state_authorized": False,
        "constitutional_release_authorized": False,
    }

    if not isinstance(data, bytes) or len(data) != EXPECTED_SIZE:
        return {**refused, "reason": "unsupported_format"}

    if data[:10] != EXPECTED_HEADER:
        return {**refused, "reason": "selection_mismatch"}

    # Accepted subset: fixed header-to-record region is zero except
    # for the observed record-count metadata at 132:140.
    if any(data[10:132]):
        return {**refused, "reason": "unexpected_header_padding"}

    if data[132:140] != bytes.fromhex("01000000040000002000")[:8]:
        return {**refused, "reason": "unexpected_record_metadata"}

    values = {}

    for index, offset in PCR_OFFSETS.items():
        if data[offset - 2:offset] != b"\x20\x00":
            return {**refused, "reason": "invalid_record_length"}

        value = data[offset:offset + 32]
        padding = data[offset + 32:offset + 64]

        if len(value) != 32 or any(padding):
            return {**refused, "reason": "invalid_record_padding"}

        values[index] = value

    if any(data[404:]):
        return {**refused, "reason": "unexpected_trailing_data"}

    if not isinstance(signed_digest, bytes) or len(signed_digest) != 32:
        return {**refused, "reason": "invalid_signed_digest"}

    computed = hashlib.sha256(
        b"".join(values[i] for i in (0, 1, 7, 11))
    ).digest()

    if not hmac.compare_digest(computed, signed_digest):
        return {**refused, "reason": "pcr_digest_mismatch"}

    return {
        "ok": True,
        "status": "FIXTURE_PCR_DIGEST_RECONSTRUCTED",
        "pcrs": {str(i): v.hex() for i, v in values.items()},
        "pcr_provenance_verified": False,
        "measured_state_authorized": False,
        "constitutional_release_authorized": False,
    }
