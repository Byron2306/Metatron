"""
Honeypots Router
================
Integrated with Seraph Deception Engine for campaign tracking.
"""
from fastapi import APIRouter, HTTPException, Depends, WebSocket, Request
from datetime import datetime, timezone
from typing import List, Dict, Any
import uuid

from backend.services.sensor_auth import verify_sensor_request
from .dependencies import (
    HoneypotCreate, HoneypotResponse, HoneypotInteraction,
    get_current_user, get_db, check_permission
)
try:
    from backend.schemas.deception_models import DeceptionMode
    from backend.services.deception_authority import DeceptionAuthorityService
except Exception:
    from schemas.deception_models import DeceptionMode  # type: ignore
    from services.deception_authority import DeceptionAuthorityService  # type: ignore

router = APIRouter(prefix="/honeypots", tags=["Honeypots"])

# Deception engine integration (lazy import to avoid circular deps)
_deception_engine = None

def get_deception_engine():
    """Lazy load deception engine to avoid circular imports"""
    global _deception_engine
    if _deception_engine is None:
        try:
            from deception_engine import deception_engine
            _deception_engine = deception_engine
        except ImportError:
            pass
    return _deception_engine

# WebSocket manager for real-time updates
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass

ws_manager = ConnectionManager()

@router.post("", response_model=HoneypotResponse)
async def create_honeypot(honeypot_data: HoneypotCreate, current_user: dict = Depends(check_permission("write"))):
    """Create a new honeypot"""
    db = get_db()
    honeypot_id = str(uuid.uuid4())
    honeypot_doc = {
        "id": honeypot_id,
        "name": honeypot_data.name,
        "type": honeypot_data.type,
        "ip": honeypot_data.ip,
        "port": honeypot_data.port,
        "description": honeypot_data.description,
        "status": "active",
        "interactions": 0,
        "last_interaction": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "created_by": current_user["id"]
    }
    await db.honeypots.insert_one(honeypot_doc)
    return HoneypotResponse(**honeypot_doc)

@router.get("", response_model=List[HoneypotResponse])
async def get_honeypots(current_user: dict = Depends(get_current_user)):
    """Get all honeypots"""
    db = get_db()
    honeypots = await db.honeypots.find({}, {"_id": 0}).sort("created_at", -1).to_list(50)
    return [HoneypotResponse(**h) for h in honeypots]

@router.post("/{honeypot_id}/interaction")
async def record_honeypot_interaction(
    honeypot_id: str,
    source_ip: str,
    action: str,
    request: Request,
    data: dict = {},
):
    """Record an interaction with a honeypot (called by authenticated honeypot sensors)"""
    db = get_db()
    
    # Find honeypot
    honeypot = await db.honeypots.find_one({"id": honeypot_id}, {"_id": 0})
    if not honeypot:
        raise HTTPException(status_code=404, detail="Honeypot not found")
    sensor_meta = await verify_sensor_request(
        request,
        db,
        expected_sensor_id=honeypot_id,
        payload={
            "honeypot_id": honeypot_id,
            "source_ip": source_ip,
            "action": action,
            "data": data or {},
        },
    )
    sensor_id = sensor_meta["sensor_id"]
    sensor_config_version = (
        (data or {}).get("sensor_config_version")
        or (sensor_meta.get("sensor_config_version") if sensor_meta.get("sensor_config_version") != "unversioned" else None)
        or honeypot.get("config_version")
        or "unversioned"
    )
    
    # Determine threat level based on action
    threat_levels = {
        "connection": "low",
        "login_attempt": "medium",
        "command": "high",
        "file_access": "high"
    }
    
    interaction_id = str(uuid.uuid4())
    interaction_doc = {
        "id": interaction_id,
        "honeypot_id": honeypot_id,
        "sensor_id": sensor_id,
        "sensor_config_version": sensor_config_version,
        "source_ip": source_ip,
        "source_port": data.get("source_port", 0),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "data": data,
        "threat_level": threat_levels.get(action, "medium"),
        "deception_only": True,
    }

    headers = data.get("headers", {})
    session_id = data.get("session_id")
    authority = DeceptionAuthorityService(db)
    case, validation = await authority.create_case(
        session_id=session_id,
        campaign_id=None,
        source_ip=source_ip,
        path=f"/honeypots/{honeypot_id}/interaction",
        trigger_reason="honeypot_triggered",
        triggering_signals=[
            "decoy_touched",
            f"honeypot_action:{action}",
            f"honeypot_type:{honeypot.get('type', 'unknown')}",
        ],
        desired_mode=DeceptionMode.TRAP_SINK,
        risk_score=100 if threat_levels.get(action) == "high" else 85,
        headers=headers,
        behavior_flags={
            "decoy_touched": True,
            "actor_type": data.get("actor_type"),
            "machine_plausibility": data.get("machine_plausibility", 0.85),
            "agenticity_score": data.get("agenticity_score", 0.75),
        },
        evidence_refs=[interaction_id, honeypot_id],
    )
    interaction_doc["deception_case_id"] = case.deception_case_id
    if not validation.allowed:
        interaction_doc["deception_validation_reasons"] = list(validation.reasons)
    
    await db.honeypot_interactions.insert_one(interaction_doc)
    # Propagate OpenCanary-attributed honeypot telemetry into canonical observation_fabric
    try:
        from backend.services.observation_fabric import ObservationStore, build_observation
        obs = build_observation(
            source="opencanary_honeypot",
            source_id=f"honeypot:{honeypot_id}:{interaction_id}",
            event_type=f"honeypot.{action}",
            observed_at=interaction_doc["timestamp"],
            subject={"sensor_id": sensor_id, "honeypot_id": honeypot_id, "source_ip": source_ip},
            payload={
                "interaction_id": interaction_id,
                "honeypot_id": honeypot_id,
                "sensor_id": sensor_id,
                "sensor_config_version": sensor_config_version,
                "source_ip": source_ip,
                "action": action,
                "threat_level": interaction_doc["threat_level"],
                "deception_only": True,
            },
            provenance={
                "sensor_id": sensor_id,
                "sensor_config_version": sensor_config_version,
                "authenticated_sensor": True,
            },
        )
        await ObservationStore(db).claim(obs)
        interaction_doc["observation_id"] = obs.observation_id
    except Exception:
        pass
    
    # Update honeypot stats
    await db.honeypots.update_one(
        {"id": honeypot_id},
        {
            "$inc": {"interactions": 1},
            "$set": {
                "last_interaction": datetime.now(timezone.utc).isoformat(),
                "status": "triggered"
            }
        }
    )
    
    # Notify deception engine for campaign tracking
    deception = get_deception_engine()
    campaign_info = None
    if deception:
        try:
            assessment = await deception.record_decoy_interaction(
                ip=source_ip,
                decoy_type="honeypot",
                decoy_id=honeypot_id,
                session_id=session_id,
                headers=headers
            )
            campaign_info = {
                "campaign_id": assessment.campaign_id,
                "escalation_level": assessment.escalation_level.value,
                "risk_score": assessment.score
            }
            interaction_doc["campaign_id"] = assessment.campaign_id
            case.campaign_id = assessment.campaign_id
            await authority.record_execution_outcome(
                case=case,
                status="engaged",
                note="honeypot interaction correlated to active campaign",
                output_class="event_capture",
                extra={
                    "campaign_id": assessment.campaign_id,
                    "fingerprint_id": assessment.fingerprint_id,
                    "escalation_level": assessment.escalation_level.value,
                },
            )
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(f"Deception engine notification failed: {e}")
            await authority.record_execution_outcome(
                case=case,
                status="partial",
                note="honeypot interaction recorded but campaign correlation failed",
                output_class="event_capture",
                extra={"campaign_error": str(e)},
            )
    else:
        await authority.record_execution_outcome(
            case=case,
            status="captured",
            note="honeypot interaction recorded without campaign engine",
            output_class="event_capture",
        )
    
    # Auto-create threat if high severity
    if threat_levels.get(action) == "high":
        threat_doc = {
            "id": str(uuid.uuid4()),
            "name": f"Honeypot Triggered: {honeypot['name']}",
            "type": "honeypot",
            "severity": "high",
            "status": "active",
            "source_ip": source_ip,
            "target_system": f"Honeypot {honeypot['name']}",
            "description": f"High-threat interaction detected on honeypot. Action: {action}",
            "indicators": [f"Honeypot IP: {honeypot['ip']}", f"Action: {action}", f"Source: {source_ip}"],
            "ai_analysis": None,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat()
        }
        await db.threats.insert_one(threat_doc)
        
        # Broadcast via WebSocket
        await ws_manager.broadcast({
            "type": "honeypot_alert",
            "honeypot": honeypot["name"],
            "source_ip": source_ip,
            "action": action,
            "threat_level": "high"
        })
    
    response = {
        "message": "Interaction recorded",
        "id": interaction_id,
        "threat_level": threat_levels.get(action),
        "deception_case_id": case.deception_case_id,
    }
    if campaign_info:
        response["campaign_tracking"] = campaign_info
    return response

@router.get("/{honeypot_id}/interactions", response_model=List[HoneypotInteraction])
async def get_honeypot_interactions(honeypot_id: str, current_user: dict = Depends(get_current_user)):
    """Get interactions for a specific honeypot"""
    db = get_db()
    interactions = await db.honeypot_interactions.find(
        {"honeypot_id": honeypot_id}, {"_id": 0}
    ).sort("timestamp", -1).to_list(100)
    return [HoneypotInteraction(**i) for i in interactions]

@router.patch("/{honeypot_id}/status")
async def update_honeypot_status(honeypot_id: str, status: str, current_user: dict = Depends(check_permission("write"))):
    """Update honeypot status"""
    db = get_db()
    if status not in ["active", "inactive", "triggered"]:
        raise HTTPException(status_code=400, detail="Invalid status")
    
    result = await db.honeypots.update_one({"id": honeypot_id}, {"$set": {"status": status}})
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Honeypot not found")
    return {"message": "Status updated", "status": status}

# Export ws_manager for use in other modules
__all__ = ['router', 'ws_manager']
