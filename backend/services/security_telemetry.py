"""Normalization, freshness checks, and durable storage for sensor telemetry."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SENSOR_LOGS = {
    "suricata": Path(os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json")),
    "falco": Path(os.getenv("FALCO_ALERTS_PATH", "/var/log/falco/falco_alerts.json")),
    # Compose writes Zeek's logs directly into this shared volume root.
    "zeek": Path(os.getenv("ZEEK_LOG_DIR", "/usr/local/zeek/logs")),
    "osquery": Path(os.getenv("OSQUERY_RESULTS_LOG", "/var/log/osquery/osqueryd.results.log")),
}


def _first(*values: Any) -> Optional[str]:
    for value in values:
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


def _normalize_time(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    try:
        value = str(raw).strip()
        try:
            instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            instant = datetime.fromtimestamp(float(value), timezone.utc)
        if instant.tzinfo is None:
            instant = instant.replace(tzinfo=timezone.utc)
        return instant.astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _severity(raw: Any) -> str:
    if raw is None:
        return "unknown"
    try:
        number = int(raw)
        return "critical" if number <= 1 else "high" if number == 2 else "medium" if number == 3 else "low"
    except (ValueError, TypeError):
        val = str(raw).lower()
        if val in {"emergency", "alert", "critical"}:
            return "critical"
        if val in {"error", "high"}:
            return "high"
        if val in {"warning", "medium"}:
            return "medium"
        if val in {"notice", "low"}:
            return "low"
        if val in {"info", "informational"}:
            return "info"
        return "unknown"


def normalize_event(source: str, event: Dict[str, Any], host: Optional[str] = None) -> Dict[str, Any]:
    """Map common Suricata/Falco/Zeek/osquery fields into a stable event envelope."""
    source = source.lower()
    alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
    output_fields = event.get("output_fields") if isinstance(event.get("output_fields"), dict) else {}
    process = event.get("process") if isinstance(event.get("process"), dict) else {}
    timestamp = _normalize_time(_first(event.get("timestamp"), event.get("time"), event.get("ts"), event.get("calendarTime"), event.get("event_time")))
    canonical = {
        "source": source,
        "event_time": timestamp,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "host": _first(host, event.get("hostIdentifier"), event.get("host"), event.get("hostname"), output_fields.get("host.hostname"), event.get("node")),
        "user": _first(event.get("user"), output_fields.get("user.name"), event.get("username")),
        "process": _first(event.get("process_name"), output_fields.get("proc.name"), process.get("name"), event.get("name")),
        "pid": event.get("pid") or output_fields.get("proc.pid") or process.get("pid"),
        "src_ip": _first(event.get("src_ip"), event.get("id.orig_h"), output_fields.get("fd.sip")),
        "src_port": event.get("src_port") or event.get("id.orig_p") or output_fields.get("fd.sport"),
        "dst_ip": _first(event.get("dest_ip"), event.get("dst_ip"), event.get("id.resp_h"), output_fields.get("fd.dip")),
        "dst_port": event.get("dest_port") or event.get("dst_port") or event.get("id.resp_p") or output_fields.get("fd.dport"),
        "event_type": _first(event.get("event_type"), event.get("type"), event.get("rule"), event.get("name"), "telemetry"),
        "rule": _first(alert.get("signature"), event.get("rule"), event.get("name")),
        "severity": _severity(alert.get("severity", event.get("priority", event.get("severity")))),
        "message": _first(event.get("output"), event.get("msg"), event.get("description"), event.get("message")),
        "source_event_id": _first(event.get("flow_id"), event.get("uid"), event.get("alert_id"), event.get("id")),
        "raw": event,
    }
    canonical["fingerprint"] = hashlib.sha256(
        json.dumps({k: canonical[k] for k in ("source", "event_time", "host", "event_type", "rule", "message", "src_ip", "dst_ip", "source_event_id")}, sort_keys=True, default=str).encode()
    ).hexdigest()
    return canonical


def _read_json_lines(path: Path, limit: int) -> List[Dict[str, Any]]:
    if not path.exists() or not path.is_file():
        return []
    rows: List[Dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            size = path.stat().st_size
            if size > 4 * 1024 * 1024:
                handle.seek(size - 4 * 1024 * 1024)
                handle.readline()  # discard a potentially partial JSON record
            for line in handle:
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict):
                    rows.append(value)
        return rows[-limit:]
    except OSError:
        return []


def _read_zeek(path: Path, limit: int) -> List[Dict[str, Any]]:
    if not path.exists() or not path.is_file():
        return []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            size = path.stat().st_size
            if size > 5 * 1024 * 1024:
                handle.seek(size - 5 * 1024 * 1024)
                handle.readline()
            lines = handle.read().splitlines()
    except OSError:
        return []
    fields: List[str] = []
    rows = []
    for line in lines:
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
            continue
        if not line or line.startswith("#") or not fields:
            continue
        values = line.split("\t")
        if len(values) != len(fields):
            continue
        rows.append(dict(zip(fields, values)))
    return rows[-limit:]


def read_sensor_events(sensor: str, limit: int = 500) -> List[Dict[str, Any]]:
    """Read bounded recent events from mounted sensor logs; never fabricates events."""
    sensor = sensor.lower()
    path = SENSOR_LOGS.get(sensor)
    if path is None:
        raise ValueError(f"Unsupported sensor: {sensor}")
    limit = max(1, min(int(limit), 5000))
    if sensor == "zeek":
        candidates = [path / name for name in ("notice.log", "conn.log", "dns.log")]
        raw = []
        for candidate in candidates:
            raw.extend(_read_zeek(candidate, limit))
        return [normalize_event(sensor, row) for row in raw[-limit:]]
    return [normalize_event(sensor, row) for row in _read_json_lines(path, limit)]


def sensor_health(sensor: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Report local telemetry presence and freshness, explicitly distinguishing missing."""
    sensor = sensor.lower()
    path = SENSOR_LOGS.get(sensor)
    if path is None:
        raise ValueError(f"Unsupported sensor: {sensor}")
    now = now or datetime.now(timezone.utc)
    candidates = [path / name for name in ("notice.log", "conn.log", "dns.log")] if sensor == "zeek" else [path]
    existing = [p for p in candidates if p.exists() and p.is_file()]
    newest = max((p.stat().st_mtime for p in existing), default=None)
    if sensor == "zeek":
        raw_events = []
        for candidate in existing:
            raw_events.extend(_read_zeek(candidate, 1000))
    else:
        raw_events = _read_json_lines(path, 1000) if existing else []
    normalized = [normalize_event(sensor, row) for row in raw_events]
    parsed_times = []
    for event in normalized:
        try:
            parsed_times.append(datetime.fromisoformat(event["event_time"].replace("Z", "+00:00")).timestamp())
        except (ValueError, AttributeError, TypeError):
            continue
    latest_event = max(parsed_times, default=None)
    freshness_timestamp = latest_event if latest_event is not None else newest
    freshness_basis = "event_timestamp" if latest_event is not None else ("file_mtime" if newest is not None else "none")
    last_event = datetime.fromtimestamp(freshness_timestamp, timezone.utc).isoformat() if freshness_timestamp is not None else None
    age = max(0, int(now.timestamp() - freshness_timestamp)) if freshness_timestamp is not None else None
    stale_after = max(60, int(os.getenv("SENSOR_STALE_AFTER_SECONDS", "900")))
    state = "missing" if not existing else ("stale" if age is not None and age > stale_after else "present")
    return {
        "sensor": sensor,
        "state": state,
        "source_paths": [str(p) for p in existing],
        "last_event_at": last_event,
        "freshness_basis": freshness_basis,
        "seconds_since_last_event": age,
        "stale_after_seconds": stale_after,
        "demo_mode": os.getenv("OSQUERY_DEMO_MODE", "false").lower() in {"1", "true", "yes", "on"} if sensor == "osquery" else False,
        "event_count_recent": len(raw_events),
    }


async def persist_events(db: Any, events: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Idempotently persist normalized events and bucket related observations into incidents."""
    if db is None:
        raise RuntimeError("Database unavailable; telemetry was not persisted")
    inserted = 0
    duplicates = 0
    incident_keys = set()
    for event in events:
        fingerprint = event["fingerprint"]
        try:
            result = await db.security_events.update_one(
                {"fingerprint": fingerprint},
                {"$setOnInsert": event},
                upsert=True,
            )
        except Exception as exc:
            # Concurrent workers can race on the unique fingerprint index.
            if exc.__class__.__name__ != "DuplicateKeyError":
                raise
            result = await db.security_events.update_one(
                {"fingerprint": fingerprint}, {"$setOnInsert": event}, upsert=False
            )
        if getattr(result, "upserted_id", None) is not None:
            inserted += 1
        else:
            duplicates += 1
        identities = list(dict.fromkeys(
            str(value) for value in (event.get("host"), event.get("src_ip"), event.get("dst_ip")) if value
        ))
        if identities:
            timestamp = event.get("event_time") or event.get("observed_at")
            try:
                instant = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
                bucket = int(instant.timestamp()) // 300
            except (ValueError, TypeError):
                try:
                    bucket = int(float(timestamp)) // 300
                except (ValueError, TypeError):
                    bucket = int(datetime.now(timezone.utc).timestamp()) // 300
            for identity in identities:
                key = hashlib.sha256(f"{identity}|{bucket}".encode()).hexdigest()
                incident_keys.add(key)
                incident_update = {
                    "$setOnInsert": {"incident_key": key, "primary_entity": identity, "opened_at": event.get("event_time") or event.get("observed_at"), "status": "open", "event_count": 0},
                    "$addToSet": {"event_fingerprints": fingerprint},
                }
                incident_time = event.get("event_time") or event.get("observed_at")
                if incident_time:
                    incident_update["$max"] = {"last_event_at": incident_time}
                sources = [value for value in (event.get("source"),) if value]
                rules = [value for value in (event.get("rule"),) if value]
                if sources:
                    incident_update["$addToSet"]["sources"] = {"$each": sources}
                if rules:
                    incident_update["$addToSet"]["rules"] = {"$each": rules}
                if getattr(result, "upserted_id", None) is not None:
                    incident_update["$inc"] = {"event_count": 1}
                await db.security_incidents.update_one(
                    {"incident_key": key}, incident_update, upsert=True
                )
    return {"inserted": inserted, "duplicates": duplicates, "incident_buckets_touched": len(incident_keys)}
