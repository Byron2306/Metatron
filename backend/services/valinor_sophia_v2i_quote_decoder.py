"""V2I-035: bounded TPMS_ATTEST quote decoder.

Parsing is not cryptographic verification or admission.
Supported subset: TPM_ST_ATTEST_QUOTE, SHA256 PCR 0,1,7,11.
"""

MAGIC = 0xFF544347
QUOTE_TYPE = 0x8018


def decode_quote(data):
    refused = {
        "ok": False,
        "signature_verified": False,
        "challenge_authorized": False,
        "constitutional_release_authorized": False,
    }

    if not isinstance(data, bytes) or len(data) > 4096:
        return {**refused, "reason": "invalid_quote_size"}

    offset = 0

    def take(n):
        nonlocal offset
        if n < 0 or offset + n > len(data):
            raise ValueError("truncated_quote")
        result = data[offset:offset+n]
        offset += n
        return result

    def u16():
        return int.from_bytes(take(2), "big")

    def u32():
        return int.from_bytes(take(4), "big")

    def sized():
        length = u16()
        return take(length)

    try:
        if u32() != MAGIC:
            raise ValueError("invalid_magic")

        if u16() != QUOTE_TYPE:
            raise ValueError("invalid_quote_type")

        signer = sized()
        extra_data = sized()

        # TPMS_CLOCK_INFO: clock(8), resetCount(4),
        # restartCount(4), safe(1)
        clock = int.from_bytes(take(8), "big")
        reset_count = u32()
        restart_count = u32()
        safe = take(1)[0]

        firmware_version = int.from_bytes(take(8), "big")

        if u32() != 1:
            raise ValueError("unexpected_pcr_bank_count")

        if u16() != 0x000B:
            raise ValueError("unexpected_pcr_algorithm")

        selection_size = take(1)[0]
        selection = take(selection_size)

        if selection_size != 3 or selection != bytes.fromhex("830800"):
            raise ValueError("unexpected_pcr_selection")

        pcr_digest = sized()

        if len(pcr_digest) != 32:
            raise ValueError("unexpected_pcr_digest_size")

        if offset != len(data):
            raise ValueError("unexpected_trailing_data")

        if safe != 1:
            raise ValueError("unsafe_clock")

        return {
            **refused,
            "ok": True,
            "status": "QUOTE_STRUCTURE_PARSED",
            "qualified_signer": signer.hex(),
            "extra_data": extra_data.hex(),
            "clock": clock,
            "reset_count": reset_count,
            "restart_count": restart_count,
            "firmware_version": firmware_version,
            "pcr_selection": "sha256:0,1,7,11",
            "pcr_digest": pcr_digest.hex(),
        }

    except ValueError as error:
        return {**refused, "reason": str(error)}
