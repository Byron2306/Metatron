"""SERAPH Phase 1-4, Q117B, Q118, and Q119 Read-Only Qualification Posture Router."""

from fastapi import APIRouter, Depends, HTTPException, Query

from .dependencies import get_current_user

try:
    from backend.services.qualification_posture import collect_qualification_posture
except ImportError:
    from services.qualification_posture import collect_qualification_posture

try:
    from backend.services import pq_posture_signer
except ImportError:
    from services import pq_posture_signer

router = APIRouter(prefix="/seraph/qualification", tags=["SERAPH Qualification Posture"])


@router.get("/posture")
async def get_qualification_posture(
    sign: bool = Query(
        False,
        description=(
            "When true, return the posture wrapped in a strict hybrid "
            "Ed25519 + ML-DSA-65 signature envelope (requires configured signing keys)."
        ),
    ),
    current_user: dict = Depends(get_current_user),
):
    """Return live read-only Phase 1-4 module readiness, catalog pins, Q117B/Q118/Q119 status.

    Default (no sign parameter) is unchanged. With ?sign=true the response is a
    hybrid PQ envelope; if signing keys are not configured or OpenSSL cannot do
    real ML-DSA-65, the request fails closed (409 / 503) instead of returning an
    unsigned or classical-only export.
    """
    posture = await collect_qualification_posture()
    if not sign:
        return posture
    if not pq_posture_signer.signing_keys_configured():
        raise HTTPException(
            status_code=409,
            detail={
                "error": "pq_posture_signing_not_configured",
                "required_env": [
                    pq_posture_signer.ENV_ED25519_PRIVATE_KEY,
                    pq_posture_signer.ENV_MLDSA65_PRIVATE_KEY,
                ],
            },
        )
    try:
        return pq_posture_signer.sign_posture_from_env(posture)
    except pq_posture_signer.PQUnavailableError:
        raise HTTPException(status_code=503, detail={"error": "hybrid_pq_unavailable"})
    except pq_posture_signer.PQPostureError:
        raise HTTPException(status_code=503, detail={"error": "pq_posture_signing_failed"})
