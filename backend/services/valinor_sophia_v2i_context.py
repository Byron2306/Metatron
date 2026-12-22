"""V2I-045: strict machine-bound challenge context.

Canonical commitment only. No enrollment or admission authority.
"""

import hashlib
import json

SCHEMA = "dio.valinor.v2i.challenge_context.v1"

FIELDS = frozenset({
    "schema",
    "proof_domain",
    "machine_id",
    "ak_name_hex",
    "public_key_sha256",
    "artifact_commitment_sha256",
    "generation",
    "manifest_id",
    "policy_generation",
})

DOMAINS = frozenset({
    "SOPHIA_ARTIFACT",
    "ARDA_PHASE4",
})


def context_digest_v2i(context):
    if not isinstance(context, dict) or set(context) != FIELDS:
        raise ValueError("invalid_context_schema")

    if context["schema"] != SCHEMA:
        raise ValueError("invalid_schema")

    if context["proof_domain"] not in DOMAINS:
        raise ValueError("invalid_proof_domain")

    for field in ("machine_id", "manifest_id", "policy_generation"):
        value = context[field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError("invalid_" + field)

    if type(context["generation"]) is not int or context["generation"] <= 0:
        raise ValueError("invalid_generation")

    name = context["ak_name_hex"]
    if (
        not isinstance(name, str)
        or len(name) != 68
        or not name.startswith("000b")
        or any(c not in "0123456789abcdef" for c in name)
    ):
        raise ValueError("invalid_ak_name")

    for field in ("public_key_sha256", "artifact_commitment_sha256"):
        value = context[field]
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ValueError("invalid_" + field)

    encoded = json.dumps(
        context,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(
        b"DIO|V2I|CHALLENGE_CONTEXT|V1\x00" + encoded
    ).hexdigest()
