"""HMAC-authenticated sensor envelope verification with replay protection."""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional

from fastapi import HTTPException, Request


def _sensor_keys() -> Dict[str, str]:
    raw = os.environ.get("SERAPH_SENSOR_KEYS", "")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("SERAPH_SENSOR_KEYS must be a JSON object") from exc
    if not isinstance(data, dict):
        raise RuntimeError("SERAPH_SENSOR_KEYS must be a JSON object")
    return {str(k): str(v) for k, v in data.items() if k and isinstance(v, str) and len(v) >= 32}


def sign_sensor_envelope(
    sensor_id: str,
    timestamp: str,
    nonce: str,
    payload: Mapping[str, Any],
    key: str,
) -> str:
    canonical = json.dumps(
        {"sensor_id": sensor_id, "timestamp": timestamp, "nonce": nonce, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def sign_sensor_headers(
    sensor_id: str,
    payload: Mapping[str, Any],
    key: str,
    *,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
    config_version: Optional[str] = None,
) -> Dict[str, str]:
    ts = str(timestamp or int(time.time()))
    nc = str(nonce or secrets.token_hex(16))
    sig = sign_sensor_envelope(sensor_id, ts, nc, payload, key)
    headers = {
        "X-Seraph-Sensor-Id": sensor_id,
        "X-Seraph-Sensor-Timestamp": ts,
        "X-Seraph-Sensor-Nonce": nc,
        "X-Seraph-Sensor-Signature": sig,
    }
    if config_version:
        headers["X-Seraph-Sensor-Config-Version"] = str(config_version)
    return headers


async def verify_sensor_request(
    request: Request,
    db: Any,
    *,
    expected_sensor_id: str,
    payload: Mapping[str, Any],
    max_skew_seconds: int = 300,
) -> Dict[str, str]:
    sensor_id = request.headers.get("x-seraph-sensor-id", "")
    timestamp = request.headers.get("x-seraph-sensor-timestamp", "")
    nonce = request.headers.get("x-seraph-sensor-nonce", "")
    signature = request.headers.get("x-seraph-sensor-signature", "")
    config_version = request.headers.get("x-seraph-sensor-config-version", "").strip()
    if not sensor_id or sensor_id != expected_sensor_id:
        raise HTTPException(status_code=401, detail="Sensor identity mismatch")
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
        raise HTTPException(status_code=401, detail="Invalid sensor nonce")
    try:
        issued = int(timestamp)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid sensor timestamp")
    if abs(int(time.time()) - issued) > max_skew_seconds:
        raise HTTPException(status_code=401, detail="Sensor request outside allowed time window")
    try:
        key = _sensor_keys().get(sensor_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    if key is None:
        raise HTTPException(status_code=503, detail="Sensor authentication is not configured")
    expected = sign_sensor_envelope(sensor_id, timestamp, nonce, payload, key)
    if not signature or not hmac.compare_digest(signature, expected):
        raise HTTPException(status_code=401, detail="Invalid sensor signature")
    if db is None:
        raise HTTPException(status_code=503, detail="Replay protection store unavailable")
    collection = db.sensor_event_nonces
    try:
        await collection.create_index("expires_at", expireAfterSeconds=0)
        await collection.insert_one({
            "_id": hashlib.sha256(f"{sensor_id}:{nonce}".encode()).hexdigest(),
            "sensor_id": sensor_id,
            "created_at": datetime.now(timezone.utc),
            "expires_at": datetime.now(timezone.utc) + timedelta(seconds=max_skew_seconds * 2),
        })
    except Exception as exc:
        if getattr(exc, "code", None) == 11000 or "duplicate key" in str(exc).lower():
            raise HTTPException(status_code=409, detail="Replayed sensor event")
        raise HTTPException(status_code=503, detail="Could not persist replay-protection nonce")
    return {
        "sensor_id": sensor_id,
        "sensor_config_version": config_version or "unversioned",
    }
