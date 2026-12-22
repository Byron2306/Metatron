"""
Threat Intelligence Router
"""
from fastapi import APIRouter, HTTPException, Depends
from typing import Optional, List
from pydantic import BaseModel, Field

from .dependencies import get_current_user, check_permission

# Import threat intel service
from threat_intel import threat_intel, ThreatIntelManager

# Optional threat intel services
try:
    from services.academic_retrieval import get_academic_retrieval_service
except ImportError:
    get_academic_retrieval_service = None

try:
    from services.attack_metadata import extract_attack_techniques, build_celery_attack_metadata
except ImportError:
    extract_attack_techniques = None
    build_celery_attack_metadata = None

router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])

class IOCCheckRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=2048)
    ioc_type: Optional[str] = None

class BulkIOCCheckRequest(BaseModel):
    values: List[str] = Field(..., min_length=1, max_length=100)
    ioc_type: Optional[str] = None

@router.get("/stats")
async def get_threat_intel_stats(current_user: dict = Depends(get_current_user)):
    """Get threat intelligence statistics"""
    return threat_intel.get_stats()

@router.post("/check")
async def check_indicator(request: IOCCheckRequest, current_user: dict = Depends(get_current_user)):
    """Check a single indicator against threat feeds"""
    match = await threat_intel.check_and_log(
        request.value, 
        request.ioc_type,
        {"checked_by": current_user.get("email")}
    )
    
    result = {
        "matched": match.matched,
        "query_value": match.query_value,
        "query_type": match.query_type,
        "matched_at": match.matched_at,
        "feed_health": match.feed_health,
    }
    
    if match.indicator:
        from dataclasses import asdict
        result["indicator"] = asdict(match.indicator)
    
    return result

@router.post("/check-bulk")
async def check_indicators_bulk(request: BulkIOCCheckRequest, current_user: dict = Depends(get_current_user)):
    """Check multiple indicators against threat feeds"""
    matches = threat_intel.check_bulk(request.values, request.ioc_type)
    
    results = []
    for match in matches:
        result = {
            "matched": match.matched,
            "query_value": match.query_value,
            "query_type": match.query_type,
            "feed_health": match.feed_health,
        }
        if match.indicator:
            from dataclasses import asdict
            result["indicator"] = asdict(match.indicator)
        results.append(result)
    
    return {
        "total_checked": len(request.values),
        "matches_found": len([r for r in results if r["matched"]]),
        "results": results
    }

@router.post("/update")
async def update_feeds(current_user: dict = Depends(check_permission("write"))):
    """Manually trigger threat feed update"""
    await threat_intel.update_all_feeds()
    return {"message": "Feeds updated", "stats": threat_intel.get_stats()}

@router.get("/matches/recent")
async def get_recent_matches(limit: int = 50, current_user: dict = Depends(get_current_user)):
    """Get recent threat matches"""
    return threat_intel.get_recent_matches(limit)

@router.get("/feeds")
async def get_feeds_status(current_user: dict = Depends(get_current_user)):
    """Get status of all threat intelligence feeds"""
    stats = threat_intel.get_stats()
    return {
        "enabled_feeds": stats["enabled_feeds"],
        "by_feed": stats["by_feed"],
        "total_indicators": stats["total_indicators"]
    }


@router.post("/attack-techniques/extract")
async def extract_attack_techniques_endpoint(
    payload: dict,
    current_user: dict = Depends(check_permission("read")),
):
    """Extract MITRE ATT&CK techniques from detection/alert data."""
    if not extract_attack_techniques:
        raise HTTPException(status_code=501, detail="Attack metadata service not available")
    
    try:
        techniques = extract_attack_techniques(payload)
        return {
            "success": True,
            "techniques": techniques,
            "count": len(techniques),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to extract techniques: {str(e)}")


@router.get("/academic/research")
async def search_academic_research(
    query: str,
    limit: int = 10,
    current_user: dict = Depends(get_current_user),
):
    """Search academic threat research publications."""
    if not get_academic_retrieval_service:
        raise HTTPException(status_code=501, detail="Academic retrieval service not available")
    
    try:
        service = get_academic_retrieval_service()
        results = await service.search(query, limit=limit)
        return {
            "success": True,
            "query": query,
            "results": results,
            "count": len(results),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Research search failed: {str(e)}")


class IOCSightingRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=2048)
    sighting_type: int = Field(..., ge=0, le=2, description="0=positive, 1=false-positive, 2=expiration")
    ioc_type: Optional[str] = None
    reason: str = Field(default="", max_length=512)


@router.post("/sighting")
async def record_ioc_sighting(
    request: IOCSightingRequest,
    current_user: dict = Depends(check_permission("write")),
):
    """Record a MISP-style IOC sighting (0=positive, 1=false-positive, 2=expiration soft-withdrawal)."""
    return await threat_intel.record_sighting(
        request.value,
        request.sighting_type,
        ioc_type=request.ioc_type,
        source=str(current_user.get("email") or "analyst"),
        reason=request.reason,
    )


@router.post("/warninglist/check")
async def check_warninglist(
    request: IOCCheckRequest,
    current_user: dict = Depends(get_current_user),
):
    """Check whether an IOC is protected by SERAPH built-in MISP warninglists."""
    from threat_intel import warninglist_matches
    ioc_type = request.ioc_type or threat_intel._detect_ioc_type(request.value.strip().lower())
    hit = warninglist_matches(ioc_type, request.value)
    return {
        "value": request.value,
        "ioc_type": ioc_type,
        "protected": hit is not None,
        "warninglist": hit,
    }
