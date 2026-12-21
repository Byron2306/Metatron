"""Valinor Sophia V2A: canonical artifact binding, no trust claims."""

from __future__ import annotations

import hashlib
import json
from typing import Mapping


ARTIFACT_NAMES = frozenset({
    "manuscript",
    "rubric",
    "zpd_guidance",
    "prompt",
    "response",
})


def canonical_bytes(value: dict) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def build_binding(
    *,
    artifact_digests: Mapping[str, str],
    generation: int,
    manifest_id: str,
    policy_generation: str,
    workload_identity: str,
    challenge_id: str,
    challenge_nonce: str,
) -> dict:
    if set(artifact_digests) != ARTIFACT_NAMES:
        raise ValueError("artifact_digest_set_invalid")

    for name, value in artifact_digests.items():
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ValueError(f"invalid_artifact_digest:{name}")

    if type(generation) is not int or generation <= 0:
        raise ValueError("invalid_generation")

    for name, value in {
        "manifest_id": manifest_id,
        "policy_generation": policy_generation,
        "workload_identity": workload_identity,
        "challenge_id": challenge_id,
        "challenge_nonce": challenge_nonce,
    }.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"invalid_{name}")

    if len(challenge_nonce) < 32:
        raise ValueError("challenge_nonce_too_short")

    payload = {
        "schema": "dio.valinor.sophia_artifact_binding.v1",
        "artifact_sha256": dict(artifact_digests),
        "generation": generation,
        "manifest_id": manifest_id,
        "policy_generation": policy_generation,
        "workload_identity": workload_identity,
        "challenge_id": challenge_id,
        "challenge_nonce": challenge_nonce,
    }

    return {
        **payload,
        "binding_sha256": sha256_bytes(canonical_bytes(payload)),
        "authority": "UNVERIFIED_BINDING_ONLY",
        "artifact_provenance_verified": False,
        "constitutional_release_authorized": False,
    }


def verify_binding(binding: dict) -> bool:
    if not isinstance(binding, dict):
        return False

    try:
        expected = build_binding(
            artifact_digests=binding["artifact_sha256"],
            generation=binding["generation"],
            manifest_id=binding["manifest_id"],
            policy_generation=binding["policy_generation"],
            workload_identity=binding["workload_identity"],
            challenge_id=binding["challenge_id"],
            challenge_nonce=binding["challenge_nonce"],
        )
    except (KeyError, TypeError, ValueError):
        return False

    return (
        binding == expected
        and binding.get("authority") == "UNVERIFIED_BINDING_ONLY"
        and binding.get("artifact_provenance_verified") is False
        and binding.get("constitutional_release_authorized") is False
    )
