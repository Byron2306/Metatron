"""V2I independent TPM cryptographic verification.

No challenge consumption, workload provenance, or release authority.
"""
import hmac
import subprocess
from pathlib import Path

from backend.services.valinor_sophia_challenge import verify_binding
from backend.services.valinor_sophia_quote_commitment import expected_qualifying_data


def verify_quote(*, binding, quote, signature, pcrs, trusted_ak_public):
    if not verify_binding(binding):
        return {"ok": False, "reason": "invalid_binding"}

    expected = expected_qualifying_data(binding)

    try:
        paths = [Path(x) for x in (quote, signature, pcrs, trusted_ak_public)]
        if any(not p.is_file() for p in paths):
            return {"ok": False, "reason": "missing_artifacts"}
    except (TypeError, ValueError):
        return {"ok": False, "reason": "invalid_artifact_path"}

    result = subprocess.run(
        [
            "/usr/bin/tpm2_checkquote",
            "-u", str(paths[3]),
            "-m", str(paths[0]),
            "-s", str(paths[1]),
            "-f", str(paths[2]),
            "-g", "sha256",
            "-q", expected.hex(),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    if result.returncode != 0:
        return {"ok": False, "reason": "quote_verification_failed"}

    return {
        "ok": True,
        "status": "CRYPTOGRAPHICALLY_VERIFIED",
        "workload_provenance_verified": False,
        "constitutional_release_authorized": False,
    }
