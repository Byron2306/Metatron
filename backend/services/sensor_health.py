"""Security Onion-style sensor health/freshness and event-to-alert lineage on canonical observation_fabric.

Operates directly on db.canonical_observations (no parallel event/incident store).
Also provides a safe Zeek log tail reader that preserves #fields headers even on >5 MB files.
"""
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _as_mapping(value: Any) -> Dict[str, Any]:
    """Return value if it is a dict; canonical observations may store provenance as a string."""
    return value if isinstance(value, dict) else {}


async def get_sensor_health_summary(
    db: Any,
    *,
    stale_after_seconds: int = 300,
    expected_sensors: Optional[List[str]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Compute per-sensor freshness (healthy, stale, missing) directly from canonical_observations."""
    current = now or datetime.now(timezone.utc)
    sensors: Dict[str, Dict[str, Any]] = {}

    if db is not None and hasattr(db, "canonical_observations"):
        docs = await db.canonical_observations.find({}, {"_id": 0}).to_list(10000)
        for doc in docs:
            provenance = _as_mapping(doc.get("provenance"))
            subject = _as_mapping(doc.get("subject"))
            payload = _as_mapping(doc.get("payload"))
            provenance_label = doc.get("provenance") if isinstance(doc.get("provenance"), str) else None
            sensor_id = (
                provenance.get("sensor_id")
                or subject.get("sensor_id")
                or payload.get("sensor_id")
                or provenance_label
                or doc.get("source")
                or "unknown"
            )
            obs_ts = doc.get("observed_at") or doc.get("created_at")
            obs_dt = _parse_iso_dt(obs_ts)
            cfg_ver = (
                provenance.get("sensor_config_version")
                or payload.get("sensor_config_version")
                or "unversioned"
            )
            entry = sensors.setdefault(
                str(sensor_id),
                {
                    "sensor_id": str(sensor_id),
                    "source": doc.get("source", "unknown"),
                    "event_count": 0,
                    "last_seen": None,
                    "_last_dt": None,
                    "sensor_config_version": cfg_ver,
                    "freshness": "missing",
                },
            )
            entry["event_count"] += 1
            if obs_dt is not None and (entry["_last_dt"] is None or obs_dt > entry["_last_dt"]):
                entry["_last_dt"] = obs_dt
                entry["last_seen"] = obs_dt.isoformat()
                if cfg_ver and cfg_ver != "unversioned":
                    entry["sensor_config_version"] = cfg_ver

    for expected in (expected_sensors or []):
        sensors.setdefault(
            str(expected),
            {
                "sensor_id": str(expected),
                "source": "expected",
                "event_count": 0,
                "last_seen": None,
                "_last_dt": None,
                "sensor_config_version": "unversioned",
                "freshness": "missing",
            },
        )

    counts = {"healthy": 0, "stale": 0, "missing": 0}
    out_sensors: List[Dict[str, Any]] = []
    for sid in sorted(sensors):
        item = sensors[sid]
        last_dt = item.pop("_last_dt")
        if last_dt is None:
            freshness = "missing"
            age_seconds = None
        else:
            age_seconds = max(0.0, (current - last_dt).total_seconds())
            freshness = "healthy" if age_seconds <= stale_after_seconds else "stale"
        item["freshness"] = freshness
        item["age_seconds"] = round(age_seconds, 2) if age_seconds is not None else None
        counts[freshness] += 1
        out_sensors.append(item)

    return {
        "evaluated_at": current.isoformat(),
        "stale_after_seconds": stale_after_seconds,
        "summary": counts,
        "sensors": out_sensors,
    }


async def build_event_to_alert_lineage(
    db: Any,
    *,
    observation_ids: Optional[List[str]] = None,
    alert_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Trace canonical lineage: raw observations -> alert -> incident/SOAR receipts."""
    obs_ids = list(observation_ids or [])
    alert_doc: Optional[Dict[str, Any]] = None

    if db is not None and alert_id:
        for coll_name in ("unified_alerts", "alerts"):
            if hasattr(db, coll_name):
                coll = getattr(db, coll_name)
                found = await coll.find_one({"$or": [{"alert_id": alert_id}, {"id": alert_id}]}, {"_id": 0})
                if found:
                    alert_doc = found
                    for oid in found.get("source_observation_ids") or []:
                        if oid not in obs_ids:
                            obs_ids.append(oid)
                    if found.get("observation_id") and found["observation_id"] not in obs_ids:
                        obs_ids.append(found["observation_id"])
                    break

    observations: List[Dict[str, Any]] = []
    if db is not None and obs_ids and hasattr(db, "canonical_observations"):
        for oid in obs_ids:
            rec = await db.canonical_observations.find_one({"observation_id": oid}, {"_id": 0})
            if rec:
                observations.append({
                    "observation_id": rec.get("observation_id"),
                    "source": rec.get("source"),
                    "event_type": rec.get("event_type"),
                    "observed_at": rec.get("observed_at"),
                    "evidence_digest": rec.get("evidence_digest"),
                    "sensor_id": (rec.get("provenance") or {}).get("sensor_id") or (rec.get("subject") or {}).get("sensor_id"),
                    "sensor_config_version": (rec.get("provenance") or {}).get("sensor_config_version"),
                })

    soar_receipts: List[Dict[str, Any]] = []
    if db is not None and hasattr(db, "soar_executions"):
        query_ids = [x for x in [alert_id, *obs_ids] if x]
        if query_ids:
            docs = await db.soar_executions.find(
                {"$or": [
                    {"trigger_event.alert_id": {"$in": query_ids}},
                    {"trigger_event.observation_id": {"$in": query_ids}},
                ]},
                {"_id": 0},
            ).to_list(50)
            for d in docs:
                soar_receipts.append({
                    "execution_id": d.get("id") or d.get("execution_id"),
                    "playbook_id": d.get("playbook_id"),
                    "status": d.get("status"),
                    "semantic_response_state": d.get("semantic_response_state"),
                })

    return {
        "alert_id": alert_id,
        "source_observation_ids": obs_ids,
        "lineage": {
            "observations": observations,
            "alert": {
                "alert_id": alert_doc.get("alert_id") or alert_doc.get("id"),
                "severity": alert_doc.get("severity"),
                "message": alert_doc.get("message"),
                "source_observation_ids": obs_ids,
            } if alert_doc else None,
            "soar_receipts": soar_receipts,
        },
    }


def read_zeek_log_safe(
    log_path: Path,
    *,
    max_tail_bytes: int = 5 * 1024 * 1024,
    max_rows: int = 500,
) -> List[Dict[str, str]]:
    """Read Zeek TSV logs safely, preserving #fields header even when tailing >5 MB files."""
    path = Path(log_path)
    if not path.is_file():
        return []

    separator = "\t"
    fields: List[str] = []
    file_size = path.stat().st_size

    with path.open("rb") as fh:
        # Always parse header lines from the top of the file first
        for _ in range(64):
            raw_line = fh.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line.startswith("#"):
                break
            if line.startswith("#separator"):
                parts = line.split(" ", 1)
                if len(parts) == 2:
                    sep_token = parts[1].strip()
                    if sep_token.startswith("\\x"):
                        try:
                            separator = bytes([int(sep_token[2:4], 16)]).decode("latin-1")
                        except ValueError:
                            separator = "\t"
            elif line.startswith("#fields"):
                fields = line.split(separator)[1:]
                if not fields:
                    fields = line.split()[1:]

        if not fields:
            return []

        if file_size > max_tail_bytes:
            fh.seek(max(0, file_size - max_tail_bytes))
            fh.readline()
        else:
            fh.seek(0)

        rows: List[Dict[str, str]] = []
        for raw_line in fh:
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split(separator)
            if len(cols) != len(fields):
                continue
            rows.append(dict(zip(fields, cols)))
            if len(rows) > max_rows:
                rows = rows[-max_rows:]
    return rows

async def assess_car_detection_blindspots(
    db: Any,
    *,
    stale_after_seconds: int = 300,
    expected_sensors: Optional[List[str]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Phase 4 (MITRE CAR): Report ATT&CK detection blind spots caused by stale or missing sensors."""
    from backend.services.rba_storyline import evaluate_car_sensor_blindspots

    summary = await get_sensor_health_summary(
        db,
        stale_after_seconds=stale_after_seconds,
        expected_sensors=expected_sensors,
        now=now,
    )
    blindspots = evaluate_car_sensor_blindspots(summary)
    return {
        "sensor_health": summary,
        "car_blindspots": blindspots,
    }
