"""V2I-037: consistent offline evidence snapshot.

No enrollment, production admission, or constitutional authority.
"""

import tempfile
from pathlib import Path

from backend.services.valinor_sophia_v2i_hardware_proof import (
    verify_hardware_proof,
)

LIMITS = {
    "quote": 4096,
    "signature": 4096,
    "pcrs": 4096,
    "lab_ak_public": 8192,
}


def verify_snapshot(*, binding, quote, signature, pcrs, lab_ak_public):
    refused = {
        "ok": False,
        "signature_verified": False,
        "pcr_digest_verified": False,
        "challenge_authorized": False,
        "enrollment_authorized": False,
        "measured_state_authorized": False,
        "constitutional_release_authorized": False,
    }

    sources = {
        "quote": quote,
        "signature": signature,
        "pcrs": pcrs,
        "lab_ak_public": lab_ak_public,
    }

    captured = {}

    try:
        for name, source in sources.items():
            with open(source, "rb") as handle:
                data = handle.read(LIMITS[name] + 1)

            if not data or len(data) > LIMITS[name]:
                return {**refused, "reason": "invalid_evidence_size"}

            captured[name] = data

        with tempfile.TemporaryDirectory(
            prefix="v2i037-"
        ) as directory:
            root = Path(directory)

            paths = {}

            for name, data in captured.items():
                destination = root / name
                destination.write_bytes(data)
                paths[name] = destination

            result = verify_hardware_proof(
                binding=binding,
                **paths,
            )

            return {
                **result,
                "snapshot_consistent": bool(result.get("ok")),
                "enrollment_authorized": False,
                "measured_state_authorized": False,
                "constitutional_release_authorized": False,
            }

    except (OSError, TypeError, ValueError):
        return {**refused, "reason": "snapshot_failed"}
