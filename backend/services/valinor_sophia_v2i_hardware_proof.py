"""V2I-036: offline hardware-evidence consistency verification."""

from pathlib import Path

from backend.services.valinor_sophia_v2i_crypto import verify_quote
from backend.services.valinor_sophia_v2i_quote_decoder import decode_quote
from backend.services.valinor_sophia_v2i_pcr_decoder import decode_pcr_fixture


def verify_hardware_proof(*, binding, quote, signature, pcrs, lab_ak_public):
    refused = {
        "ok": False,
        "signature_verified": False,
        "pcr_digest_verified": False,
        "challenge_authorized": False,
        "enrollment_authorized": False,
        "measured_state_authorized": False,
        "constitutional_release_authorized": False,
    }

    try:
        quote_bytes = Path(quote).read_bytes()
        pcr_bytes = Path(pcrs).read_bytes()

        parsed = decode_quote(quote_bytes)
        if not parsed["ok"]:
            return {**refused, "reason": parsed["reason"]}

        reconstructed = decode_pcr_fixture(
            pcr_bytes,
            bytes.fromhex(parsed["pcr_digest"]),
        )
        if not reconstructed["ok"]:
            return {**refused, "reason": reconstructed["reason"]}

        crypto = verify_quote(
            binding=binding,
            quote=quote,
            signature=signature,
            pcrs=pcrs,
            trusted_ak_public=lab_ak_public,
        )
        if not crypto["ok"]:
            return {
                **refused,
                "reason": crypto.get("reason", "invalid_signature"),
            }

    except (OSError, ValueError, TypeError, KeyError):
        return {**refused, "reason": "invalid_evidence"}

    return {
        **refused,
        "ok": True,
        "status": "LOCAL_HARDWARE_EVIDENCE_VERIFIED",
        "signature_verified": True,
        "pcr_digest_verified": True,
        "pcr_selection": parsed["pcr_selection"],
        "pcr11_zero": reconstructed["pcrs"]["11"] == "0" * 64,
    }
