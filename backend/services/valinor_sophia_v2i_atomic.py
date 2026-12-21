"""V2I-050: offline atomic challenge lifecycle.

No production admission or independent authorization.
Do not expose this function to untrusted request handlers.
"""

import hashlib
import hmac
import sqlite3
import time

from backend.services.valinor_sophia_v2i_context import context_digest_v2i


def consume_lab_challenge(registry, *, challenge_id, nonce, context, now=None):
    refused = {
        "ok": False,
        "production_authorized": False,
        "constitutional_release_authorized": False,
    }

    try:
        if (
            not isinstance(challenge_id, str)
            or len(challenge_id) != 32
            or not isinstance(nonce, str)
            or len(nonce) != 64
        ):
            return {**refused, "reason": "invalid_challenge"}

        bytes.fromhex(challenge_id)
        bytes.fromhex(nonce)

        digest = context_digest_v2i(context)
        nonce_hash = hashlib.sha256(nonce.encode("ascii")).hexdigest()
        current = int(time.time()) if now is None else int(now)

        with sqlite3.connect(str(registry.path), timeout=10) as db:
            db.execute("BEGIN IMMEDIATE")

            row = db.execute(
                """SELECT nonce_hash, context_hash, machine_id,
                          ak_name_hex, proof_domain, expires_at, state
                   FROM challenges WHERE id=?""",
                (challenge_id,),
            ).fetchone()

            if row is None:
                return {**refused, "reason": "challenge_not_found"}

            if row[6] != "ISSUED":
                return {**refused, "reason": "challenge_not_issued"}

            if current >= row[5]:
                return {**refused, "reason": "challenge_expired"}

            matches = (
                hmac.compare_digest(row[0], nonce_hash)
                and hmac.compare_digest(row[1], digest)
                and hmac.compare_digest(row[2], context["machine_id"])
                and hmac.compare_digest(row[3], context["ak_name_hex"])
                and hmac.compare_digest(row[4], context["proof_domain"])
            )

            if not matches:
                return {**refused, "reason": "challenge_binding_mismatch"}

            updated = db.execute(
                """UPDATE challenges SET state='CONSUMED'
                   WHERE id=? AND state='ISSUED'
                   AND expires_at>?""",
                (challenge_id, current),
            ).rowcount

            if updated != 1:
                return {**refused, "reason": "challenge_update_failed"}

        return {
            **refused,
            "ok": True,
            "status": "LAB_CHALLENGE_CONSUMED",
        }

    except (
        sqlite3.Error, OSError, ValueError,
        TypeError, KeyError, UnicodeError,
    ):
        return {**refused, "reason": "challenge_transaction_failed"}
