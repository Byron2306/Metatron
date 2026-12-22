"""V2I-049: read-only challenge validation.

Validates issued challenge metadata only.
Does not authenticate TPM evidence or grant admission.
"""

import hashlib
import hmac
import sqlite3
import time

from backend.services.valinor_sophia_v2i_context import context_digest_v2i


def validate_challenge(registry, *, challenge_id, nonce, context, now=None):
    refused = {
        "ok": False,
        "challenge_valid": False,
        "cryptographic_verification_passed": False,
        "enrollment_authorized": False,
        "production_authorized": False,
        "constitutional_release_authorized": False,
    }

    if not isinstance(challenge_id, str) or len(challenge_id) != 32:
        return {**refused, "reason": "invalid_challenge_id"}

    if not isinstance(nonce, str) or len(nonce) != 64:
        return {**refused, "reason": "invalid_nonce"}

    try:
        int(challenge_id, 16)
        int(nonce, 16)
        digest = context_digest_v2i(context)
        current = int(time.time()) if now is None else int(now)
    except (ValueError, TypeError, KeyError):
        return {**refused, "reason": "invalid_challenge_context"}

    try:
        with sqlite3.connect(
            f"file:{registry.path}?mode=ro",
            uri=True,
            timeout=5,
        ) as db:
            row = db.execute(
                """SELECT nonce_hash, context_hash, machine_id,
                          ak_name_hex, proof_domain, expires_at, state
                   FROM challenges WHERE id=?""",
                (challenge_id,),
            ).fetchone()
    except (sqlite3.Error, OSError):
        return {**refused, "reason": "registry_unavailable"}

    if row is None:
        return {**refused, "reason": "challenge_not_found"}

    if row[6] != "ISSUED":
        return {**refused, "reason": "challenge_not_issued"}

    if current >= row[5]:
        return {**refused, "reason": "challenge_expired"}

    checks = (
        hmac.compare_digest(
            row[0], hashlib.sha256(nonce.encode("ascii")).hexdigest()
        ),
        hmac.compare_digest(row[1], digest),
        hmac.compare_digest(row[2], context["machine_id"]),
        hmac.compare_digest(row[3], context["ak_name_hex"]),
        hmac.compare_digest(row[4], context["proof_domain"]),
    )

    if not all(checks):
        return {**refused, "reason": "challenge_binding_mismatch"}

    return {
        **refused,
        "ok": True,
        "challenge_valid": True,
        "status": "ISSUED_CHALLENGE_METADATA_VALID",
    }
