"""V2I verifier-owned challenge registry.

Protocol storage only. Does not authenticate TPM signatures,
verify workload provenance, or authorize release.
"""

import hashlib
import hmac
import secrets
import sqlite3
import time
from pathlib import Path

from backend.services.valinor_challenge_registry import context_digest
from backend.services.valinor_sophia_challenge import verify_binding


class V2IRegistry:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS challenges (
                    id TEXT PRIMARY KEY,
                    nonce_hash TEXT NOT NULL,
                    context_hash TEXT NOT NULL,
                    authorized_ak_name TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    accepted_evidence_sha256 TEXT
                )
            """)

    def _connect(self):
        db = sqlite3.connect(str(self.path), timeout=10)
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def issue(self, *, context, authorized_ak_name, ttl=120):
        if not isinstance(authorized_ak_name, str) or not authorized_ak_name:
            raise ValueError("authorized_ak_required")

        if type(ttl) is not int or not 1 <= ttl <= 300:
            raise ValueError("invalid_ttl")

        cid = secrets.token_hex(16)
        nonce = secrets.token_hex(32)

        with self._connect() as db:
            db.execute(
                "INSERT INTO challenges VALUES (?,?,?,?,?,?,NULL)",
                (
                    cid,
                    hashlib.sha256(nonce.encode()).hexdigest(),
                    context_digest(context),
                    authorized_ak_name,
                    int(time.time()) + ttl,
                    "ISSUED",
                ),
            )

        return {
            "challenge_id": cid,
            "challenge_nonce": nonce,
            "authority": "CHALLENGE_ISSUED_NOT_ATTESTED",
        }

    def finalize(
        self, *args, **kwargs
    ):
        """Disabled until verifier-owned cryptographic admission exists."""
        raise PermissionError("REFUSE: unauthenticated_finalization_disabled")
