"""
Settings Router - Notification and Integration Configuration
"""
import os
from fastapi import APIRouter, HTTPException, Depends
from datetime import datetime, timezone
from typing import Optional
from pydantic import BaseModel

from .dependencies import get_current_user, get_db, check_permission, logger

# Import notification services
from notifications import (
    config as notification_config,
    send_slack_notification, send_email_notification, send_sms_notification
)

router = APIRouter(prefix="/settings", tags=["Settings"])

class NotificationSettings(BaseModel):
    slack_webhook_url: Optional[str] = None
    slack_enabled: bool = False
    email_enabled: bool = False
    sendgrid_api_key: Optional[str] = None
    email_from: Optional[str] = None
    email_to: Optional[str] = None
    elasticsearch_url: Optional[str] = None
    elasticsearch_api_key: Optional[str] = None
    elasticsearch_enabled: bool = False
    # Twilio SMS settings
    twilio_account_sid: Optional[str] = None
    twilio_auth_token: Optional[str] = None
    twilio_from_number: Optional[str] = None
    sms_recipients: Optional[str] = None
    sms_enabled: bool = False

@router.get("/notifications")
async def get_notification_settings(current_user: dict = Depends(get_current_user)):
    """Get current notification settings"""
    db = get_db()
    settings = await db.notification_settings.find_one({}, {"_id": 0})
    if not settings:
        settings = {
            "slack_webhook_url": "",
            "slack_enabled": False,
            "email_enabled": False,
            "sendgrid_api_key": "",
            "email_from": "",
            "email_to": "",
            "elasticsearch_url": "",
            "elasticsearch_api_key": "",
            "elasticsearch_enabled": False,
            "twilio_account_sid": "",
            "twilio_auth_token": "",
            "twilio_from_number": "",
            "sms_recipients": "",
            "sms_enabled": False
        }
    
    # Mask sensitive data
    if settings.get("sendgrid_api_key"):
        settings["sendgrid_api_key"] = "***" + settings["sendgrid_api_key"][-4:]
    if settings.get("elasticsearch_api_key"):
        settings["elasticsearch_api_key"] = "***" + settings["elasticsearch_api_key"][-4:]
    if settings.get("twilio_auth_token"):
        settings["twilio_auth_token"] = "***" + settings["twilio_auth_token"][-4:]
    
    return settings

@router.post("/notifications")
async def update_notification_settings(settings: NotificationSettings, current_user: dict = Depends(check_permission("write"))):
    """Update notification settings"""
    db = get_db()
    
    # Get current settings to preserve masked values
    current = await db.notification_settings.find_one({}, {"_id": 0}) or {}
    
    update_doc = {
        "slack_webhook_url": settings.slack_webhook_url if settings.slack_webhook_url else current.get("slack_webhook_url", ""),
        "slack_enabled": settings.slack_enabled,
        "email_enabled": settings.email_enabled,
        "email_from": settings.email_from if settings.email_from else current.get("email_from", ""),
        "email_to": settings.email_to if settings.email_to else current.get("email_to", ""),
        "elasticsearch_url": settings.elasticsearch_url if settings.elasticsearch_url else current.get("elasticsearch_url", ""),
        "elasticsearch_enabled": settings.elasticsearch_enabled,
        # Twilio settings
        "twilio_account_sid": settings.twilio_account_sid if settings.twilio_account_sid else current.get("twilio_account_sid", ""),
        "twilio_from_number": settings.twilio_from_number if settings.twilio_from_number else current.get("twilio_from_number", ""),
        "sms_recipients": settings.sms_recipients if settings.sms_recipients else current.get("sms_recipients", ""),
        "sms_enabled": settings.sms_enabled,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "updated_by": current_user["id"]
    }
    
    # Only update API keys/tokens if new values provided (not masked)
    if settings.sendgrid_api_key and not settings.sendgrid_api_key.startswith("***"):
        update_doc["sendgrid_api_key"] = settings.sendgrid_api_key
    else:
        update_doc["sendgrid_api_key"] = current.get("sendgrid_api_key", "")
    
    if settings.elasticsearch_api_key and not settings.elasticsearch_api_key.startswith("***"):
        update_doc["elasticsearch_api_key"] = settings.elasticsearch_api_key
    else:
        update_doc["elasticsearch_api_key"] = current.get("elasticsearch_api_key", "")
    
    if settings.twilio_auth_token and not settings.twilio_auth_token.startswith("***"):
        update_doc["twilio_auth_token"] = settings.twilio_auth_token
    else:
        update_doc["twilio_auth_token"] = current.get("twilio_auth_token", "")
    
    await db.notification_settings.update_one(
        {},
        {"$set": update_doc},
        upsert=True
    )
    
    # Update in-memory config
    notification_config.slack_webhook_url = update_doc.get("slack_webhook_url")
    notification_config.sendgrid_api_key = update_doc.get("sendgrid_api_key")
    notification_config.elasticsearch_url = update_doc.get("elasticsearch_url")
    notification_config.elasticsearch_api_key = update_doc.get("elasticsearch_api_key")
    
    return {"message": "Settings updated", "updated_at": update_doc["updated_at"]}

@router.post("/notifications/test")
async def test_notifications(channel: str, current_user: dict = Depends(get_current_user)):
    """Test notification channel"""
    db = get_db()
    settings = await db.notification_settings.find_one({}, {"_id": 0}) or {}
    
    if channel == "slack":
        webhook_url = settings.get("slack_webhook_url")
        if not webhook_url:
            raise HTTPException(status_code=400, detail="Slack webhook URL not configured")
        
        try:
            await send_slack_notification(
                "Test Notification",
                "This is a test message from Anti-AI Defense System",
                "info",
                None,  # fields
                webhook_url
            )
            return {"success": True, "message": "Slack test sent"}
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Slack test failed: {str(e)}")
    
    elif channel == "email":
        api_key = settings.get("sendgrid_api_key")
        from_email = settings.get("email_from")
        to_email = settings.get("email_to")
        
        if not all([api_key, from_email, to_email]):
            raise HTTPException(status_code=400, detail="Email settings incomplete")
        
        try:
            # Temporarily update config for the test
            notification_config.sendgrid_api_key = api_key
            notification_config.sender_email = from_email
            notification_config.alert_recipients = [to_email]
            
            result = await send_email_notification(
                "Test: Anti-AI Defense System",
                "This is a test email from Anti-AI Defense System.\n\nIf you received this email, your email notifications are configured correctly.",
                "info",
                [to_email]
            )
            return {"success": result, "message": "Email test sent" if result else "Email test failed"}
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Email test failed: {str(e)}")
    
    elif channel == "sms":
        account_sid = settings.get("twilio_account_sid")
        auth_token = settings.get("twilio_auth_token")
        from_number = settings.get("twilio_from_number")
        sms_recipients = settings.get("sms_recipients", "")
        
        if not all([account_sid, auth_token, from_number, sms_recipients]):
            raise HTTPException(status_code=400, detail="Twilio settings incomplete")
        
        try:
            recipients = [r.strip() for r in sms_recipients.split(",") if r.strip()]
            result = await send_sms_notification(
                "Test: Anti-AI Defense System is configured correctly.",
                "info",
                recipients,
                account_sid,
                auth_token,
                from_number
            )
            return {"success": result, "message": "SMS test sent" if result else "SMS test failed"}
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"SMS test failed: {str(e)}")
    
    raise HTTPException(status_code=400, detail=f"Unknown channel: {channel}")

async def _probe_elasticsearch(es_url: str, api_key: Optional[str] = None) -> Optional[dict]:
    """Return Elasticsearch root info if reachable, else None (never raises)."""
    if not es_url:
        return None
    try:
        import httpx
        headers = {"Authorization": f"ApiKey {api_key}"} if api_key else {}
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(es_url.rstrip("/") + "/", headers=headers)
        if resp.status_code == 200:
            data = resp.json()
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.debug("Elasticsearch probe failed for %s: %s", es_url, exc.__class__.__name__)
    return None


async def _resolve_elasticsearch_connection() -> tuple:
    """Resolve the Elasticsearch URL/api key for index/search/test-event endpoints.

    Uses saved notification settings when present; otherwise falls back to the live
    deployment (ELASTICSEARCH_URL, then the bundled seraph-elasticsearch/elasticsearch
    services) exactly like GET /elasticsearch/status.
    """
    db = get_db()
    settings = {}
    if db is not None:
        try:
            settings = await db.notification_settings.find_one({}, {"_id": 0}) or {}
        except Exception:
            settings = {}
    es_url = (settings.get("elasticsearch_url") or "").strip()
    if es_url:
        return es_url, settings.get("elasticsearch_api_key")
    candidates = []
    env_url = (os.environ.get("ELASTICSEARCH_URL") or "").strip()
    if env_url:
        candidates.append(env_url)
    candidates.extend(["http://seraph-elasticsearch:9200", "http://elasticsearch:9200"])
    for candidate in dict.fromkeys(candidates):
        if await _probe_elasticsearch(candidate) is not None:
            return candidate, None
    return None, None


# Elasticsearch Settings
@router.get("/elasticsearch/status")
async def get_elasticsearch_status(current_user: dict = Depends(get_current_user)):
    """Get Elasticsearch connection status"""
    db = get_db()
    settings = await db.notification_settings.find_one({}, {"_id": 0}) or {}
    
    es_url = (settings.get("elasticsearch_url") or "").strip()
    es_enabled = settings.get("elasticsearch_enabled", False)
    source = "settings"

    if not es_url or not es_enabled:
        # No explicit notification-settings entry: fall back to the deployment's live
        # Elasticsearch (env ELASTICSEARCH_URL, else the bundled seraph-elasticsearch /
        # elasticsearch service on the compose network) and report its real health.
        candidates = []
        env_url = (os.environ.get("ELASTICSEARCH_URL") or "").strip()
        if env_url:
            candidates.append(env_url)
        candidates.extend(["http://seraph-elasticsearch:9200", "http://elasticsearch:9200"])
        for candidate in dict.fromkeys(candidates):
            info = await _probe_elasticsearch(candidate)
            if info is not None:
                return {
                    "connected": True,
                    "status": "connected",
                    "source": "environment" if candidate == env_url else "deployment",
                    "elasticsearch_url": candidate,
                    "cluster_name": info.get("cluster_name"),
                    "version": (info.get("version") or {}).get("number"),
                    "message": f"Elasticsearch reachable at {candidate}",
                }
        return {
            "connected": False,
            "status": "not_configured",
            "message": "Elasticsearch not configured",
        }

    info = await _probe_elasticsearch(es_url, api_key=settings.get("elasticsearch_api_key"))
    if info is not None:
        return {
            "connected": True,
            "status": "connected",
            "source": source,
            "elasticsearch_url": es_url,
            "cluster_name": info.get("cluster_name"),
            "version": (info.get("version") or {}).get("number"),
            "message": "Elasticsearch connected",
        }
    logger.error("Elasticsearch connection error for configured URL")
    return {"connected": False, "status": "disconnected", "source": source, "message": "Elasticsearch unreachable"}

@router.post("/elasticsearch/setup-kibana")
async def setup_kibana_index_pattern(current_user: dict = Depends(check_permission("write"))):
    """Create Elasticsearch index template for Kibana dashboards"""
    db = get_db()
    settings = await db.notification_settings.find_one({}, {"_id": 0}) or {}
    
    es_url = settings.get("elasticsearch_url")
    es_api_key = settings.get("elasticsearch_api_key")
    
    if not es_url:
        raise HTTPException(status_code=400, detail="Elasticsearch not configured")
    
    # Update notification config
    from notifications import config as notification_config, create_elasticsearch_index_template, log_security_event
    notification_config.elasticsearch_url = es_url
    notification_config.elasticsearch_api_key = es_api_key
    
    # Create index template
    result = await create_elasticsearch_index_template("security-events")
    
    if result.get("success"):
        # Log a test event
        await log_security_event(
            event_type="system",
            severity="info",
            description="Elasticsearch index template created for Kibana",
            action_taken="index_template_created"
        )
        return {
            "success": True,
            "message": "Index template 'security-events' created",
            "kibana_instructions": {
                "step1": "Go to Kibana → Stack Management → Index Patterns",
                "step2": "Create index pattern: security-events-*",
                "step3": "Select @timestamp as the time field",
                "step4": "Go to Discover to see security events"
            }
        }
    else:
        raise HTTPException(status_code=500, detail=result.get("error", "Failed to create index template"))

@router.post("/elasticsearch/log-test-event")
async def log_test_security_event(current_user: dict = Depends(get_current_user)):
    """Log a test security event to Elasticsearch"""
    es_url, es_api_key = await _resolve_elasticsearch_connection()

    if not es_url:
        raise HTTPException(status_code=400, detail="Elasticsearch not configured")
    
    from notifications import config as notification_config, log_security_event
    notification_config.elasticsearch_url = es_url
    notification_config.elasticsearch_api_key = es_api_key
    
    result = await log_security_event(
        event_type="test",
        severity="info",
        description="Test security event from Anti-AI Defense System",
        user=current_user.get("email", "unknown"),
        action_taken="test_event_logged",
        extra_fields={
            "tags": ["test", "verification"],
            "agent_id": "web-dashboard"
        }
    )
    
    return {"success": result, "message": "Test event logged" if result else "Failed to log event"}

# Elasticsearch 8.x rejects the compatibility media type sent by the elasticsearch-py
# 9.x client ("Accept version must be either version 8 or 7, but found 9"), and
# elastic_transport's ListApiResponse is not JSON-serialisable by FastAPI (it encodes
# as {}). Talk to Elasticsearch over plain HTTP with version-neutral JSON headers so
# index listing and search work against both ES 8.x and 9.x without an image rebuild.
_ES_JSON_HEADERS = {"Accept": "application/json", "Content-Type": "application/json"}


async def _elasticsearch_http_request(
    method: str,
    es_url: str,
    path: str,
    api_key: Optional[str] = None,
    json_body: Optional[dict] = None,
    params: Optional[dict] = None,
    timeout: float = 15.0,
):
    """Plain-HTTP Elasticsearch request compatible with ES 7.x/8.x/9.x. Returns parsed JSON."""
    import httpx

    headers = dict(_ES_JSON_HEADERS)
    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.request(
            method,
            es_url.rstrip("/") + path,
            headers=headers,
            json=json_body,
            params=params,
        )
    if resp.status_code >= 400:
        detail = resp.text[:500]
        raise HTTPException(
            status_code=502,
            detail=f"Elasticsearch returned HTTP {resp.status_code}: {detail}",
        )
    try:
        return resp.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Elasticsearch returned a non-JSON response")


def _safe_es_index_expression(index: str) -> str:
    """Validate an index / index-pattern expression used in the request path."""
    import re

    expr = (index or "").strip()
    if not expr or not re.fullmatch(r"[A-Za-z0-9_.*,:+\-]+", expr) or ".." in expr:
        raise HTTPException(status_code=400, detail="Invalid Elasticsearch index expression")
    return expr


@router.get("/elasticsearch/indices")
async def get_elasticsearch_indices(current_user: dict = Depends(get_current_user)):
    """Get Elasticsearch indices (works with ES 8.x and 9.x)."""
    es_url, es_api_key = await _resolve_elasticsearch_connection()
    if not es_url:
        raise HTTPException(status_code=400, detail="Elasticsearch not configured")

    try:
        indices = await _elasticsearch_http_request(
            "GET", es_url, "/_cat/indices", api_key=es_api_key,
            params={"format": "json", "s": "index"},
        )
        if not isinstance(indices, list):
            indices = []
        indices = [dict(i) for i in indices if isinstance(i, dict)]
        return {"indices": indices, "count": len(indices), "elasticsearch_url": es_url}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Elasticsearch indices error: {str(e)}")
        raise HTTPException(status_code=502, detail=f"Elasticsearch unreachable: {e.__class__.__name__}")

@router.post("/elasticsearch/search")
async def search_elasticsearch(index: str, query: dict, current_user: dict = Depends(get_current_user)):
    """Search Elasticsearch (works with ES 8.x and 9.x)."""
    es_url, es_api_key = await _resolve_elasticsearch_connection()
    if not es_url:
        raise HTTPException(status_code=400, detail="Elasticsearch not configured")
    index_expr = _safe_es_index_expression(index)

    try:
        results = await _elasticsearch_http_request(
            "POST", es_url, f"/{index_expr}/_search", api_key=es_api_key, json_body=query or {"query": {"match_all": {}}},
        )
        if isinstance(results, dict):
            return dict(results)
        return {"results": results}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Elasticsearch search error: {str(e)}")
        raise HTTPException(status_code=502, detail=f"Elasticsearch unreachable: {e.__class__.__name__}")
