"""
Container Security Router
"""
import subprocess
from fastapi import APIRouter, HTTPException, Depends
from typing import Optional
from pydantic import BaseModel

from .dependencies import get_current_user, check_permission, get_db

# Import container security service
from container_security import container_security, ContainerSecurityManager
import container_security as container_security_module

router = APIRouter(prefix="/containers", tags=["Container Security"])

class ScanImageRequest(BaseModel):
    image_name: str
    force: bool = False

@router.get("/stats")
async def get_container_stats(current_user: dict = Depends(get_current_user)):
    """Get container security statistics"""
    db = get_db()
    
    # Get stats from service
    service_stats = container_security.get_stats()
    
    # Also get from database
    total_scans = await db.container_scans.count_documents({})
    total_containers = await db.containers.count_documents({})
    total_events = await db.container_runtime_events.count_documents({})
    
    # Count vulnerabilities from scans
    scans = await db.container_scans.find({}, {"_id": 0}).to_list(100)
    critical_vulns = sum(s.get("critical_count", 0) for s in scans)
    high_vulns = sum(s.get("high_count", 0) for s in scans)
    
    return {
        **service_stats,
        "total_scans": total_scans,
        "total_containers": total_containers,
        "runtime_events": total_events,
        "critical_vulnerabilities": critical_vulns,
        "high_vulnerabilities": high_vulns
    }

@router.get("")
async def get_containers(current_user: dict = Depends(get_current_user)):
    """Get running containers with security info"""
    db = get_db()
    
    # Try to get from Docker first
    containers = await container_security.get_containers()
    
    # If empty, get from database (sample data)
    if not containers:
        containers = await db.containers.find({}, {"_id": 0}).to_list(100)
    
    return {"containers": containers, "count": len(containers)}

@router.get("/{container_id}/security")
async def check_container_security(container_id: str, current_user: dict = Depends(get_current_user)):
    """Run security check on a specific container"""
    result = await container_security.check_container(container_id)
    return result

@router.post("/scan")
async def scan_container_image(request: ScanImageRequest, current_user: dict = Depends(get_current_user)):
    """Scan a container image for vulnerabilities"""
    db = get_db()
    result = await container_security.scan_image(request.image_name, request.force)
    
    # Store in database
    await db.container_scans.update_one(
        {"image_name": request.image_name},
        {"$set": result},
        upsert=True
    )
    
    return result

@router.post("/scan-all")
async def scan_all_images(current_user: dict = Depends(check_permission("write"))):
    """Scan all local container images"""
    results = await container_security.scan_all_images()
    
    # Summary
    total_vulns = sum(r.get("total_vulnerabilities", 0) for r in results)
    critical = sum(r.get("critical_count", 0) for r in results)
    
    return {
        "images_scanned": len(results),
        "total_vulnerabilities": total_vulns,
        "critical_count": critical,
        "results": results
    }

@router.get("/scans/history")
async def get_scan_history(limit: int = 20, current_user: dict = Depends(get_current_user)):
    """Get container scan history"""
    db = get_db()
    
    # Get from database
    scans = await db.container_scans.find({}, {"_id": 0}).sort("scanned_at", -1).to_list(limit)
    
    return {
        "scans": scans,
        "total": len(scans)
    }

@router.get("/runtime-events")
async def get_runtime_events(limit: int = 50, current_user: dict = Depends(get_current_user)):
    """Get container runtime security events"""
    db = get_db()
    
    events = await db.container_runtime_events.find({}, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    
    return {"events": events, "count": len(events)}


@router.post("/posture-scan")
async def scan_docker_posture(current_user: dict = Depends(check_permission("write"))):
    """Run Docker runtime posture checks without Falco/eBPF."""
    result = await container_security.scan_docker_posture()
    return result


def _docker_container_status(name: str) -> dict:
    """Check the status of a named Docker container via the CLI."""
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Status}}|{{.State.Running}}", name],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            parts = result.stdout.strip().split("|")
            state = parts[0] if parts else "unknown"
            running = parts[1].lower() == "true" if len(parts) > 1 else False
            return {"name": name, "status": state, "running": running, "available": True}
    except Exception:
        pass
    return {"name": name, "status": "unavailable", "running": False, "available": False}


@router.get("/runtime-status")
async def get_runtime_status(current_user: dict = Depends(get_current_user)):
    """Get status of container runtime security services"""
    db = get_db()

    falco = _docker_container_status("seraph-falco")
    suricata = _docker_container_status("seraph-suricata")
    posture_status = {}
    try:
        runtime_status = await container_security.get_runtime_security_status()
        posture_status = runtime_status.get("docker_posture", {})
    except Exception:
        posture_status = {}

    # Get event counts from DB
    falco_events = await db.container_runtime_events.count_documents({"source": "falco"}) if db is not None else 0
    suricata_events = await db.container_runtime_events.count_documents({"source": "suricata"}) if db is not None else 0

    # Live alert sources (read-only file tails; never starts Falco/Suricata or loads BPF).
    falco_file_alerts = 0
    falco_file_readable = False
    try:
        falco_file_readable = container_security.falco.alerts_file_readable()
        falco_file_alerts = int(container_security.falco.count_alerts())
    except Exception:
        pass
    suricata_live = {"available": False, "alert_count": 0, "path": None}
    try:
        suricata_live = container_security_module.count_suricata_alerts()
    except Exception:
        pass
    falco_db_events = falco_events
    suricata_db_events = suricata_events
    falco_events = max(falco_events, falco_file_alerts)
    suricata_events = max(suricata_events, int(suricata_live.get("alert_count") or 0))
    posture_events = await db.container_runtime_events.count_documents({"source": "docker_posture"}) if db is not None else 0
    total_runtime_events = await db.container_runtime_events.count_documents({}) if db is not None else 0

    return {
        "falco": {
            **falco,
            "description": "Runtime threat detection for containers",
            "event_count": falco_events,
            "db_event_count": falco_db_events,
            "file_alert_count": falco_file_alerts,
            "alerts_file_readable": falco_file_readable,
            "ingestion": "read_only_alert_file",
        },
        "suricata": {
            **suricata,
            "description": "Network IDS/IPS for container traffic",
            "event_count": suricata_events,
            "db_event_count": suricata_db_events,
            "eve_alert_count": int(suricata_live.get("alert_count") or 0),
            "eve_json_available": bool(suricata_live.get("available")),
        },
        "docker_posture": {
            "name": "docker-posture",
            "available": bool(posture_status.get("available", True)),
            "running": bool(posture_status.get("enabled", True)),
            "status": posture_status.get("status", "ready"),
            "description": posture_status.get(
                "description",
                "Docker CLI posture scanner for privileged containers, dangerous capabilities, sensitive mounts, and suspicious processes.",
            ),
            "event_count": posture_events,
        },
        "total_runtime_events": total_runtime_events,
    }


# ============================================================================
# STREAMLINED INTEGRATION CONTAINER MANAGEMENT
# ============================================================================

try:
    from backend.services.integration_containers import (
        ContainerNotFoundError,
        ContainerSafetyLockError,
        DockerUnavailableError,
        execute_container_action,
        get_integration_containers_overview,
    )
except ImportError:
    from services.integration_containers import (
        ContainerNotFoundError,
        ContainerSafetyLockError,
        DockerUnavailableError,
        execute_container_action,
        get_integration_containers_overview,
    )


class ContainerActionRequest(BaseModel):
    action: str  # "start" | "stop" | "restart" | "start_with_dependencies"


@router.get("/integrations")
async def get_integration_containers(current_user: dict = Depends(get_current_user)):
    """Return grouped SERAPH integration container statuses, dependency readiness, and crash-loop alerts."""
    return get_integration_containers_overview()


@router.get("/integrations/summary")
async def get_integration_containers_summary(current_user: dict = Depends(get_current_user)):
    """Lightweight read-only integration container health summary for local agent dashboards."""
    overview = get_integration_containers_overview()
    return {
        "docker_available": overview["docker_available"],
        "docker_unavailable_reason": overview["docker_unavailable_reason"],
        "summary": overview["summary"],
        "crash_loop_containers": [
            {"name": c["name"], "restart_count": c["restart_count"], "reason": c["crash_loop_reason"]}
            for c in overview["containers"]
            if c["crash_loop"]
        ],
        "safety_locked_containers": [
            {"name": c["name"], "lock_reason": c["lock_reason"]}
            for c in overview["containers"]
            if c["locked"]
        ],
        "checked_at": overview["checked_at"],
    }


@router.post("/integrations/{container_name}/action")
async def run_integration_container_action(
    container_name: str,
    request: ContainerActionRequest,
    current_user: dict = Depends(check_permission("write")),
):
    """Run start / stop / restart / start_with_dependencies on a registered integration container.

    Safety-locked kernel/host-network sensors (seraph-falco, seraph-suricata) are hard-locked
    and always rejected with HTTP 403.
    """
    try:
        result = execute_container_action(container_name, request.action)
    except ContainerSafetyLockError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ContainerNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except DockerUnavailableError as exc:
        raise HTTPException(status_code=503, detail=f"docker_unavailable: {exc}")

    if not result.get("ok"):
        raise HTTPException(status_code=500, detail=result.get("error") or "Container action failed")
    return result
