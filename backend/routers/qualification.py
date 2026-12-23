"""SERAPH Phase 1-4, Q117B, Q118, and Q119 Read-Only Qualification Posture Router."""

from fastapi import APIRouter, Depends

from .dependencies import get_current_user

try:
    from backend.services.qualification_posture import collect_qualification_posture
except ImportError:
    from services.qualification_posture import collect_qualification_posture

router = APIRouter(prefix="/seraph/qualification", tags=["SERAPH Qualification Posture"])


@router.get("/posture")
async def get_qualification_posture(current_user: dict = Depends(get_current_user)):
    """Return live read-only Phase 1-4 module readiness, catalog pins, Q117B/Q118/Q119 status."""
    return await collect_qualification_posture()
