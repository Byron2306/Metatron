"""Valinor Sophia V2D: scoped Ed25519 receipt signing and verification.

Cryptographic envelope only. Signing is not evidence of TPM validity.
"""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from backend.services.valinor_sophia_challenge import (
    canonical_bytes,
    verify_binding,
)

SCHEMA = "dio.valinor.sophia_signed_receipt.v1"
DOMAIN = b"DIO|VALINOR|SOPHIA|ATTESTATION|V1\x00"


def _message(payload):
    return DOMAIN + canonical_bytes(payload)


def sign_receipt(
    *,
    binding,
    platform_verdict_digest,
    challenge_id,
    verifier_id,
    private_key,
):
    if not verify_binding(binding):
        raise ValueError("invalid_binding")

    if binding["challenge_id"] != challenge_id:
        raise ValueError("challenge_mismatch")

    if (
        not isinstance(platform_verdict_digest, str)
        or len(platform_verdict_digest) != 64
        or any(c not in "0123456789abcdef"
               for c in platform_verdict_digest)
    ):
        raise ValueError("invalid_platform_digest")

    if not isinstance(verifier_id, str) or not verifier_id.strip():
        raise ValueError("invalid_verifier_id")

    payload = {
        "schema": SCHEMA,
        "verifier_id": verifier_id,
        "challenge_id": challenge_id,
        "binding_sha256": binding["binding_sha256"],
        "artifact_sha256": binding["artifact_sha256"],
        "generation": binding["generation"],
        "manifest_id": binding["manifest_id"],
        "policy_generation": binding["policy_generation"],
        "workload_identity": binding["workload_identity"],
        "challenge_nonce": binding["challenge_nonce"],
        "platform_verdict_sha256": platform_verdict_digest,
        "scope": "SOPHIA_ARTIFACT_ATTESTATION",
        "constitutional_release_authorized": False,
    }

    signature = private_key.sign(_message(payload))

    return {
        "payload": payload,
        "signature_algorithm": "Ed25519",
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def verify_receipt(
    receipt,
    *,
    trusted_public_key,
    expected_binding,
    expected_platform_verdict_digest,
    expected_verifier_id,
):
    """Authenticate a receipt against independently supplied expectations."""

    try:
        if not isinstance(receipt, dict):
            return False

        if set(receipt) != {
            "payload", "signature_algorithm", "signature_b64"
        }:
            return False

        payload = receipt["payload"]

        if not isinstance(payload, dict) or not verify_binding(
            expected_binding
        ):
            return False

        if payload.get("schema") != SCHEMA:
            return False

        if payload.get("scope") != "SOPHIA_ARTIFACT_ATTESTATION":
            return False

        if payload.get("constitutional_release_authorized") is not False:
            return False

        if payload.get("verifier_id") != expected_verifier_id:
            return False

        if payload.get("platform_verdict_sha256") != (
            expected_platform_verdict_digest
        ):
            return False

        if payload.get("binding_sha256") != (
            expected_binding["binding_sha256"]
        ):
            return False

        expected_fields = {
            "challenge_id": expected_binding["challenge_id"],
            "artifact_sha256": expected_binding["artifact_sha256"],
            "generation": expected_binding["generation"],
            "manifest_id": expected_binding["manifest_id"],
            "policy_generation": expected_binding["policy_generation"],
            "workload_identity": expected_binding["workload_identity"],
            "challenge_nonce": expected_binding["challenge_nonce"],
        }

        if any(payload.get(k) != v for k, v in expected_fields.items()):
            return False

        if set(payload) != {
            "schema", "verifier_id", "challenge_id",
            "binding_sha256", "artifact_sha256",
            "generation", "manifest_id",
            "policy_generation", "workload_identity",
            "challenge_nonce", "platform_verdict_sha256",
            "scope", "constitutional_release_authorized",
        }:
            return False

        if receipt["signature_algorithm"] != "Ed25519":
            return False

        signature = base64.b64decode(
            receipt["signature_b64"], validate=True
        )

        trusted_public_key.verify(signature, _message(payload))
        return True

    except (
        InvalidSignature, ValueError, TypeError,
        KeyError, AttributeError, OverflowError
    ):
        return False
