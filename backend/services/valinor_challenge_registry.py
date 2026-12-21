"""Valinor V2B: durable, one-use challenge protocol.

Protocol component only. Does not authenticate TPM evidence or authorize release.
"""

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from pathlib import Path

from backend.services.valinor_sophia_challenge import (
    ARTIFACT_NAMES,
    canonical_bytes,
    verify_binding,
)


def context_from_binding(binding):
    return {
        "artifact_sha256": binding["artifact_sha256"],
        "generation": binding["generation"],
        "manifest_id": binding["manifest_id"],
        "policy_generation": binding["policy_generation"],
        "workload_identity": binding["workload_identity"],
    }


def context_digest(context):
    if set(context) != {
        "artifact_sha256", "generation", "manifest_id",
        "policy_generation", "workload_identity",
    }:
        raise ValueError("invalid_context_fields")

    if set(context["artifact_sha256"]) != ARTIFACT_NAMES:
        raise ValueError("invalid_artifact_set")

    for value in context["artifact_sha256"].values():
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ValueError("invalid_digest")

    if type(context["generation"]) is not int or context["generation"] <= 0:
        raise ValueError("invalid_generation")

    for field in ("manifest_id", "policy_generation", "workload_identity"):
        if not isinstance(context[field], str) or not context[field].strip():
            raise ValueError("invalid_" + field)

    return hashlib.sha256(canonical_bytes(context)).hexdigest()


class ChallengeRegistry:
    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS challenges (
                    id TEXT PRIMARY KEY,
                    nonce_hash TEXT NOT NULL,
                    context_hash TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                )
            """)

    def _db(self):
        db = sqlite3.connect(str(self.db_path), timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def issue(self, *, context, ttl_seconds=120, now=None):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300:
            raise ValueError("invalid_ttl")

        now = int(time.time()) if now is None else int(now)
        cid = secrets.token_hex(16)
        nonce = secrets.token_hex(32)
        commitment = context_digest(context)

        with self._db() as db:
            db.execute(
                "INSERT INTO challenges VALUES (?,?,?,?,0)",
                (
                    cid,
                    hashlib.sha256(nonce.encode()).hexdigest(),
                    commitment,
                    now + ttl_seconds,
                ),
            )

        return {
            "challenge_id": cid,
            "challenge_nonce": nonce,
            "expires_at": now + ttl_seconds,
            "authority": "CHALLENGE_ISSUED_NOT_ATTESTED",
        }

    def consume(self, binding, *, now=None):
        """Atomically spend challenge after canonical context validation.

        Caller must separately validate TPM quote and workload provenance.
        """
        if not verify_binding(binding):
            return False

        try:
            commitment = context_digest(context_from_binding(binding))
            cid = binding["challenge_id"]
            nonce_hash = hashlib.sha256(
                binding["challenge_nonce"].encode()
            ).hexdigest()
        except (KeyError, TypeError, ValueError):
            return False

        now = int(time.time()) if now is None else int(now)

        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT nonce_hash, context_hash, expires_at, consumed "
                "FROM challenges WHERE id=?",
                (cid,),
            ).fetchone()

            if (
                row is None
                or row[3] != 0
                or now >= row[2]
                or not hmac.compare_digest(row[0], nonce_hash)
                or not hmac.compare_digest(row[1], commitment)
            ):
                return False

            updated = db.execute(
                "UPDATE challenges SET consumed=1 "
                "WHERE id=? AND consumed=0",
                (cid,),
            ).rowcount

            return updated == 1
