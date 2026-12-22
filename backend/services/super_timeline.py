"""Timesketch-style Plaso-normalized UTC super-timeline, saved views, Markdown storyboards, and sequence analyzers.

Implements Phase 1 - #7 Timesketch Evidence Chronology directly over MongoDB collections
(canonical_observations, soar_executions, audit_logs / kernel_audit_events) with zero extra container stack.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
from typing import Any, Dict, Iterable, List, Optional, Tuple

VALID_TIMESTAMP_DESCS = frozenset({
    "Creation Time",
    "Process Execution",
    "Network Flow Start",
    "Policy Decision",
    "Action Receipt",
    "Deception Hit",
    "Kernel Audit",
    "Indicator Withdrawal",
    "Detection Alert",
    "Agent Telemetry",
    "Persistence Modification",
})

VALID_SOURCE_SHORTS = frozenset({
    "ARDA_LSM",
    "ZEEK",
    "SURICATA",
    "AGENT",
    "SOAR",
    "POLICY",
    "DECEPTION",
    "INTEL",
    "SYSTEM",
})


def normalize_utc_timestamp(value: Any) -> str:
    """Normalize datetime, ISO-8601 string (with offset/Z), or epoch seconds into canonical UTC ISO-8601 Z."""
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Empty timestamp string")
        # Reject unnormalized naive local strings that omit timezone unless explicit ISO with Z or +/-HH:MM
        if raw.endswith("Z") or raw.endswith("z"):
            dt = datetime.fromisoformat(raw[:-1] + "+00:00")
        else:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                raise ValueError(f"Unnormalized naive timestamp rejected (UTC/offset required): {raw}")
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    raise ValueError(f"Unsupported timestamp value: {type(value).__name__}")


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


@dataclass
class SuperTimelineEvent:
    event_id: str
    timestamp_utc: str
    timestamp_desc: str
    source_short: str
    host_id: str
    trace_id: str = ""
    canonical_observation_id: str = ""
    message: str = ""
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.timestamp_utc = normalize_utc_timestamp(self.timestamp_utc)
        if self.timestamp_desc not in VALID_TIMESTAMP_DESCS:
            raise ValueError(f"Invalid Plaso timestamp_desc: {self.timestamp_desc}")
        if self.source_short not in VALID_SOURCE_SHORTS:
            self.source_short = "SYSTEM"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _infer_obs_semantics(doc: Dict[str, Any]) -> Tuple[str, str]:
    src = str(doc.get("source_kind") or doc.get("witness") or "").lower()
    etype = str(doc.get("source_event_type") or "").lower()
    if "arda" in src or "lsm" in src or "kernel" in etype:
        return "ARDA_LSM", "Kernel Audit"
    if "zeek" in src:
        return "ZEEK", "Network Flow Start"
    if "suricata" in src:
        return "SURICATA", "Detection Alert"
    if "honeypot" in src or "deception" in src or "canary" in src:
        return "DECEPTION", "Deception Hit"
    if "withdraw" in etype or "intel" in src or "ioc" in etype:
        return "INTEL", "Indicator Withdrawal"
    if "policy" in src or "policy" in etype:
        return "POLICY", "Policy Decision"
    if "soar" in src or "receipt" in etype:
        return "SOAR", "Action Receipt"
    if "exec" in etype or "process" in etype or "cli" in etype:
        return "AGENT", "Process Execution"
    if "persist" in etype or "cron" in etype or "systemd" in etype:
        return "AGENT", "Persistence Modification"
    return "AGENT", "Agent Telemetry"


def project_observation_to_timeline(doc: Dict[str, Any]) -> SuperTimelineEvent:
    payload = doc.get("payload") if isinstance(doc.get("payload"), dict) else {}
    source_short, default_desc = _infer_obs_semantics(doc)
    ts_raw = doc.get("observed_at") or doc.get("ingested_at") or datetime.now(timezone.utc)
    ts_desc = payload.get("timestamp_desc") if payload.get("timestamp_desc") in VALID_TIMESTAMP_DESCS else default_desc
    obs_id = str(doc.get("observation_id") or "")
    host_id = str(payload.get("host_id") or payload.get("hostname") or (doc.get("entity_refs") or ["unknown"])[0])
    trace_id = str(doc.get("trace_id") or payload.get("trace_id") or "")
    msg = str(payload.get("message") or payload.get("command") or payload.get("summary") or doc.get("source_event_type") or "")
    tags = list(payload.get("tags") or [])
    if doc.get("source_event_type") and doc["source_event_type"] not in tags:
        tags.append(str(doc["source_event_type"]))
    eid = "tl_" + hashlib.sha256(f"obs|{obs_id}|{ts_raw}".encode("utf-8")).hexdigest()[:16]
    return SuperTimelineEvent(
        event_id=eid,
        timestamp_utc=normalize_utc_timestamp(ts_raw),
        timestamp_desc=ts_desc,
        source_short=source_short,
        host_id=host_id,
        trace_id=trace_id,
        canonical_observation_id=obs_id,
        message=msg[:512],
        tags=sorted(set(str(t) for t in tags if t)),
        metadata={"witness": doc.get("witness"), "source_kind": doc.get("source_kind")},
    )


def project_soar_to_timeline(doc: Dict[str, Any]) -> SuperTimelineEvent:
    ts_raw = doc.get("executed_at") or doc.get("started_at") or doc.get("timestamp") or datetime.now(timezone.utc)
    exec_id = str(doc.get("execution_id") or doc.get("idempotency_key") or secrets.token_hex(6))
    action = str(doc.get("action") or doc.get("connector_name") or doc.get("playbook_id") or "soar_action")
    status = str(doc.get("status") or "completed")
    host_id = str(doc.get("host_id") or doc.get("target") or "seraph")
    trace_id = str(doc.get("trace_id") or "")
    eid = "tl_" + hashlib.sha256(f"soar|{exec_id}|{ts_raw}".encode("utf-8")).hexdigest()[:16]
    return SuperTimelineEvent(
        event_id=eid,
        timestamp_utc=normalize_utc_timestamp(ts_raw),
        timestamp_desc="Action Receipt",
        source_short="SOAR",
        host_id=host_id,
        trace_id=trace_id,
        canonical_observation_id=str(doc.get("canonical_observation_id") or ""),
        message=f"SOAR {action} -> {status}",
        tags=sorted(set(["soar", action, status])),
        metadata={"execution_id": exec_id, "status": status},
    )


def project_audit_to_timeline(doc: Dict[str, Any]) -> SuperTimelineEvent:
    ts_raw = doc.get("timestamp_utc") or doc.get("timestamp") or datetime.now(timezone.utc)
    host_id = str(doc.get("host_id") or doc.get("hostname") or "debian")
    trace_id = str(doc.get("trace_id") or "")
    msg = str(doc.get("message") or doc.get("action") or doc.get("event") or "kernel audit event")
    src = "ARDA_LSM" if ("arda" in msg.lower() or doc.get("source") == "arda_lsm") else "SYSTEM"
    desc = "Kernel Audit" if src == "ARDA_LSM" else "Policy Decision"
    raw_id = str(doc.get("event_id") or doc.get("_id") or msg)
    eid = "tl_" + hashlib.sha256(f"audit|{raw_id}|{ts_raw}".encode("utf-8")).hexdigest()[:16]
    return SuperTimelineEvent(
        event_id=eid,
        timestamp_utc=normalize_utc_timestamp(ts_raw),
        timestamp_desc=desc,
        source_short=src,
        host_id=host_id,
        trace_id=trace_id,
        message=msg[:512],
        tags=sorted(set(str(t) for t in (doc.get("tags") or [src.lower()]) if t)),
        metadata={"source": doc.get("source") or src},
    )


async def _collect_cursor(coll: Any, query: Dict[str, Any], limit: int) -> List[Dict[str, Any]]:
    if coll is None:
        return []
    cursor = coll.find(query)
    if hasattr(cursor, "to_list"):
        return await cursor.to_list(length=limit)
    results: List[Dict[str, Any]] = []
    async for item in cursor:
        results.append(item)
        if len(results) >= limit:
            break
    return results


class SuperTimelineService:
    """Unified cursor-paginated super-timeline, saved views, Markdown storyboards, and sequence analyzers."""

    async def query_super_timeline(
        self,
        db: Any,
        *,
        host_id: Optional[str] = None,
        source_short: Optional[str] = None,
        trace_id: Optional[str] = None,
        tag: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        fetch_cap = max(limit * 3, 300)
        events: List[SuperTimelineEvent] = []

        if db is not None:
            obs_docs = await _collect_cursor(getattr(db, "canonical_observations", None), {}, fetch_cap)
            for d in obs_docs:
                try:
                    events.append(project_observation_to_timeline(d))
                except Exception:
                    continue
            soar_docs = await _collect_cursor(getattr(db, "soar_executions", None), {}, fetch_cap)
            for d in soar_docs:
                try:
                    events.append(project_soar_to_timeline(d))
                except Exception:
                    continue
            for coll_name in ("kernel_audit_events", "audit_logs"):
                audit_docs = await _collect_cursor(getattr(db, coll_name, None), {}, fetch_cap)
                for d in audit_docs:
                    try:
                        events.append(project_audit_to_timeline(d))
                    except Exception:
                        continue

        return self.paginate_events(
            events,
            host_id=host_id,
            source_short=source_short,
            trace_id=trace_id,
            tag=tag,
            start_utc=start_utc,
            end_utc=end_utc,
            cursor=cursor,
            limit=limit,
        )

    @staticmethod
    def paginate_events(
        events: Iterable[SuperTimelineEvent],
        *,
        host_id: Optional[str] = None,
        source_short: Optional[str] = None,
        trace_id: Optional[str] = None,
        tag: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        start_norm = normalize_utc_timestamp(start_utc) if start_utc else None
        end_norm = normalize_utc_timestamp(end_utc) if end_utc else None
        filtered: List[SuperTimelineEvent] = []
        for ev in events:
            if host_id and ev.host_id != host_id:
                continue
            if source_short and ev.source_short != source_short:
                continue
            if trace_id and ev.trace_id != trace_id:
                continue
            if tag and tag not in ev.tags:
                continue
            if start_norm and ev.timestamp_utc < start_norm:
                continue
            if end_norm and ev.timestamp_utc > end_norm:
                continue
            filtered.append(ev)

        filtered.sort(key=lambda e: (e.timestamp_utc, e.event_id))
        if cursor:
            filtered = [e for e in filtered if f"{e.timestamp_utc}|{e.event_id}" > cursor]

        page = filtered[: max(1, limit)]
        next_cursor = None
        if len(filtered) > len(page) and page:
            next_cursor = f"{page[-1].timestamp_utc}|{page[-1].event_id}"
        return {
            "count": len(page),
            "total_matching": len(filtered),
            "next_cursor": next_cursor,
            "events": [e.to_dict() for e in page],
        }

    async def save_view(
        self,
        db: Any,
        *,
        name: str,
        query_filters: Dict[str, Any],
        created_by: str = "analyst",
    ) -> Dict[str, Any]:
        view = {
            "view_id": f"view_{secrets.token_hex(6)}",
            "name": name.strip(),
            "query_filters": dict(query_filters),
            "created_by": created_by,
            "created_at": normalize_utc_timestamp(datetime.now(timezone.utc)),
        }
        if db is not None and hasattr(db, "timeline_views"):
            await db.timeline_views.insert_one(dict(view))
        return view

    async def list_views(self, db: Any, limit: int = 50) -> List[Dict[str, Any]]:
        if db is None or not hasattr(db, "timeline_views"):
            return []
        docs = await _collect_cursor(db.timeline_views, {}, limit)
        return [{k: v for k, v in d.items() if k != "_id"} for d in docs]

    async def create_storyboard(
        self,
        db: Any,
        *,
        title: str,
        summary: str,
        events: List[SuperTimelineEvent],
        created_by: str = "analyst",
        trace_id: str = "",
    ) -> Dict[str, Any]:
        story_id = f"story_{secrets.token_hex(6)}"
        ordered = sorted(events, key=lambda e: (e.timestamp_utc, e.event_id))
        story = {
            "story_id": story_id,
            "title": title.strip(),
            "summary": summary.strip(),
            "trace_id": trace_id,
            "created_by": created_by,
            "created_at": normalize_utc_timestamp(datetime.now(timezone.utc)),
            "event_ids": [e.event_id for e in ordered],
            "events": [e.to_dict() for e in ordered],
        }
        story["markdown"] = self.render_storyboard_markdown(story)
        if db is not None and hasattr(db, "timeline_stories"):
            await db.timeline_stories.insert_one(dict(story))
        return story

    @staticmethod
    def render_storyboard_markdown(story: Dict[str, Any]) -> str:
        lines = [
            f"# Forensic Storyboard: {story.get('title', 'Untitled')}",
            "",
            f"- **Story ID:** `{story.get('story_id', '')}`",
            f"- **Trace ID:** `{story.get('trace_id', '')}`",
            f"- **Created At (UTC):** {story.get('created_at', '')}",
            f"- **Author:** {story.get('created_by', 'analyst')}",
            "",
            "## Executive Summary",
            str(story.get("summary") or ""),
            "",
            "## Anchored Event Chronology (UTC)",
            "| Timestamp (UTC) | Desc | Source | Host | Event ID | Message |",
            "|---|---|---|---|---|---|",
        ]
        for ev in (story.get("events") or []):
            msg = str(ev.get("message") or "").replace("|", "\\|")
            lines.append(
                f"| {ev.get('timestamp_utc', '')} | {ev.get('timestamp_desc', '')} | "
                f"{ev.get('source_short', '')} | {ev.get('host_id', '')} | "
                f"`{ev.get('event_id', '')}` | {msg} |"
            )
        return "\n".join(lines) + "\n"

    @staticmethod
    def run_sequence_analyzers(
        events: Iterable[SuperTimelineEvent],
        *,
        window_seconds: int = 300,
    ) -> List[Dict[str, Any]]:
        """Automated timeline sequence analyzers (e.g. exec -> outbound beacon -> persistence)."""
        ordered = sorted(events, key=lambda e: (e.timestamp_utc, e.event_id))
        by_host: Dict[str, List[SuperTimelineEvent]] = {}
        for ev in ordered:
            by_host.setdefault(ev.host_id, []).append(ev)

        findings: List[Dict[str, Any]] = []
        window = timedelta(seconds=max(1, window_seconds))

        for host_id, host_events in by_host.items():
            for idx, ev in enumerate(host_events):
                if ev.timestamp_desc != "Process Execution":
                    continue
                t0 = _parse_utc(ev.timestamp_utc)
                beacon_ev: Optional[SuperTimelineEvent] = None
                persist_ev: Optional[SuperTimelineEvent] = None
                for nxt in host_events[idx + 1 :]:
                    t_nxt = _parse_utc(nxt.timestamp_utc)
                    if t_nxt - t0 > window:
                        break
                    if beacon_ev is None and (
                        nxt.timestamp_desc == "Network Flow Start"
                        or "beacon" in nxt.message.lower()
                        or "outbound" in nxt.message.lower()
                    ):
                        beacon_ev = nxt
                    elif beacon_ev is not None and (
                        nxt.timestamp_desc in {"Persistence Modification", "Creation Time"}
                        or any(k in nxt.message.lower() for k in ("cron", "systemd", "persistence", "authorized_keys", "rc.local"))
                    ):
                        persist_ev = nxt
                        break
                if beacon_ev is not None and persist_ev is not None:
                    findings.append({
                        "analyzer": "exec_beacon_persistence",
                        "severity": "high",
                        "host_id": host_id,
                        "window_seconds": window_seconds,
                        "event_ids": [ev.event_id, beacon_ev.event_id, persist_ev.event_id],
                        "trace_id": ev.trace_id or beacon_ev.trace_id or persist_ev.trace_id,
                        "summary": f"Suspicious sequence on {host_id}: Process Execution -> Outbound Beacon -> Persistence within {window_seconds}s",
                    })
        return findings


super_timeline_service = SuperTimelineService()
