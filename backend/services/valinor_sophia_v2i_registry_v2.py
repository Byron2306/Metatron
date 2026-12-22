"""V2I-047: durable challenge issuance, offline prototype.

Issuance is not attestation. No acceptance or finalization API.
The caller must be a separately authenticated verifier coordinator.
"""

import hashlib
import secrets
import sqlite3
import time
from pathlib import Path

from backend.services.valinor_sophia_v2i_context import context_digest_v2i


class V2IChallengeRegistryV2:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with self._db() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS challenges (
                    id TEXT PRIMARY KEY,
                    nonce_hash TEXT NOT NULL,
                    context_hash TEXT NOT NULL,
                    machine_id TEXT NOT NULL,
                    ak_name_hex TEXT NOT NULL,
                    proof_domain TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    state TEXT NOT NULL
                )
            """)

    def _db(self):
        db = sqlite3.connect(str(self.path), timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def issue(self, *, context, ttl=120):
        digest = context_digest_v2i(context)

        if type(ttl) is not int or not 1 <= ttl <= 300:
            raise ValueError("invalid_ttl")

        challenge_id = secrets.token_hex(16)
        nonce = secrets.token_hex(32)
        expires_at = int(time.time()) + ttl

        with self._db() as db:
            db.execute("""
                INSERT INTO challenges
                VALUES (?, ?, ?, ?, ?, ?, ?, 'ISSUED')
            """, (
                challenge_id,
                hashlib.sha256(nonce.encode("ascii")).hexdigest(),
                digest,
                context["machine_id"],
                context["ak_name_hex"],
                context["proof_domain"],
                expires_at,
            ))

        return {
            "challenge_id": challenge_id,
            "challenge_nonce": nonce,
            "expires_at": expires_at,
            "authority": "CHALLENGE_ISSUED_NOT_ATTESTED",
            "production_authorized": False,
        }

    def finalize(self, *args, **kwargs):
        raise PermissionError(
            "REFUSE: authenticated_finalization_not_implemented"
        )
