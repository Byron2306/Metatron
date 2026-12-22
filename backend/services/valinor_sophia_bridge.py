"""Valinor V1: read-only platform attestation diagnostic for Sophia."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

VERDICT_PATH = Path("/var/lib/arda/verifier/latest-verdict.json")
RESTORE_PATH = Path("/run/arda/ring0-restore.json")


def inspect_platform(
    *,
    verdict_path: Path = VERDICT_PATH,
    restore_path: Path = RESTORE_PATH,
    verified_grade: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = {
        "schema": "dio.valinor.sophia_platform.v1",
        "status": "INSUFFICIENT_EVIDENCE",
        "authority": "PLATFORM_DIAGNOSTIC_ONLY",
        "platform_signature_valid": False,
        "platform_fresh": False,
        "platform_generation_bound": False,
        "artifact_provenance_verified": False,
        "constitutional_release_authorized": False,
        "reason": "evidence_not_verified",
    }

    try:
        verdict = json.loads(verdict_path.read_text())
        restore = json.loads(restore_path.read_text())

        if not isinstance(verified_grade, dict):
            result["reason"] = "verified_grade_missing"
            return result

        signed = verdict.get("signed_verdict") or {}
        gate = verdict.get("gate") or {}
        active = restore.get("active_generation") or {}

        if not isinstance(active, dict):
            result["reason"] = "invalid_live_generation_record"
            return result

        manifest = restore.get("manifest_id")
        generation = active.get("generation")

        result["manifest_id"] = manifest
        result["generation"] = generation

        result["platform_signature_valid"] = (
            verified_grade.get("verifier_signature_verified") is True
            and verified_grade.get("signed_verdict_green") is True
        )

        result["platform_fresh"] = (
            verified_grade.get("remote_verifier_signed_fresh") is True
        )

        result["platform_generation_bound"] = (
            isinstance(manifest, str)
            and bool(manifest)
            and signed.get("manifest_id") == manifest
            and gate.get("manifest_id") == manifest
            and (
                (gate.get("local_evidence") or {})
                .get("software_state_binding") or {}
            ).get("generation") == generation
        )

        if not result["platform_signature_valid"]:
            result["reason"] = "platform_signature_not_verified"
        elif not result["platform_generation_bound"]:
            result["reason"] = "platform_generation_mismatch"
        elif not result["platform_fresh"]:
            result["reason"] = "platform_verdict_stale"
        else:
            result["status"] = "PLATFORM_VERIFIED"
            result["reason"] = "platform_verified_artifact_provenance_pending"

    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        result["reason"] = "platform_evidence_unavailable"

    return result
