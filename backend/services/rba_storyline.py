"""SERAPH Phase 4: Splunk ES RBA + Storyline Correlation + Retro-Hunt + MITRE CAR Coverage.

Implements four high-ROI Adopt Patterns from the SERAPH competitive architecture:
1. Splunk ES Risk-Based Alerting (RBA): weighted, time-decayed entity risk scoring
   requiring multi-tactic / multi-source corroboration before notable alert emission.
2. SentinelOne / CrowdStrike Storyline Correlation: deterministic storyline_id
   linking 1-hop process-socket-identity CanonicalObservations.
3. Google SecOps Retroactive IOC Retro-Hunt: sweeps stored observations when a new
   high-confidence IOC enters threat_intel.py (respecting MISP warninglists & decay).
4. MITRE CAR Telemetry-Field Requirements: maps ATT&CK detections to required
   sensor telemetry fields so sensor_health.py reports exact blind spots.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import sys as _sys
from pathlib import Path as _Path

_BACKEND_DIR = str(_Path(__file__).resolve().parent.parent)
if _BACKEND_DIR not in _sys.path:
    _sys.path.insert(0, _BACKEND_DIR)

from backend.threat_intel import ThreatIndicator, effective_ioc_score, warninglist_matches


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


# =============================================================================
# 1. Splunk ES Risk-Based Alerting (RBA)
# =============================================================================

@dataclass(frozen=True)
class RiskEvent:
    event_id: str
    entity_type: str  # host, user, process, ip, container
    entity_id: str
    risk_score: float
    tactic: str
    technique_id: str
    source: str
    observed_at: datetime
    observation_id: Optional[str] = None
    storyline_id: Optional[str] = None


@dataclass(frozen=True)
class RBANotableAlert:
    notable_id: str
    entity_type: str
    entity_id: str
    cumulative_risk: float
    distinct_tactics: List[str]
    distinct_sources: List[str]
    contributing_event_ids: List[str]
    contributing_observation_ids: List[str]
    storyline_ids: List[str]
    direct_soar_allowed: bool
    emitted_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "notable_id": self.notable_id,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "cumulative_risk": round(self.cumulative_risk, 3),
            "distinct_tactics": list(self.distinct_tactics),
            "distinct_sources": list(self.distinct_sources),
            "contributing_event_ids": list(self.contributing_event_ids),
            "contributing_observation_ids": list(self.contributing_observation_ids),
            "storyline_ids": list(self.storyline_ids),
            "direct_soar_allowed": self.direct_soar_allowed,
            "emitted_at": self.emitted_at,
        }


class RBAEngine:
    """Entity-risk accumulator with exponential time decay and corroboration thresholds."""

    def __init__(
        self,
        *,
        risk_threshold: float = 100.0,
        min_distinct_tactics: int = 2,
        min_distinct_sources: int = 2,
        half_life_hours: float = 24.0,
        max_window_hours: float = 168.0,
    ):
        self.risk_threshold = float(risk_threshold)
        self.min_distinct_tactics = int(min_distinct_tactics)
        self.min_distinct_sources = int(min_distinct_sources)
        self.half_life_hours = float(half_life_hours)
        self.max_window_hours = float(max_window_hours)
        self._events: Dict[Tuple[str, str], List[RiskEvent]] = {}

    def record_risk_event(self, event: RiskEvent) -> Dict[str, Any]:
        key = (event.entity_type.lower(), event.entity_id)
        bucket = self._events.setdefault(key, [])
        bucket.append(event)
        return {
            "recorded": True,
            "entity_key": f"{key[0]}:{key[1]}",
            "direct_soar_allowed": False,
            "reason": "RBA requires cumulative multi-tactic/multi-source threshold before notable emission",
        }

    def decayed_score(self, event: RiskEvent, now: Optional[datetime] = None) -> float:
        ref = now or datetime.now(timezone.utc)
        age_hours = max(0.0, (ref - event.observed_at).total_seconds() / 3600.0)
        if age_hours > self.max_window_hours:
            return 0.0
        return float(event.risk_score) * math.pow(0.5, age_hours / self.half_life_hours)

    def evaluate_entity(
        self,
        entity_type: str,
        entity_id: str,
        *,
        now: Optional[datetime] = None,
    ) -> Tuple[float, Optional[RBANotableAlert]]:
        ref = now or datetime.now(timezone.utc)
        key = (entity_type.lower(), entity_id)
        events = self._events.get(key, [])
        active: List[Tuple[RiskEvent, float]] = []
        for ev in events:
            sc = self.decayed_score(ev, now=ref)
            if sc > 0.01:
                active.append((ev, sc))

        cumulative = sum(sc for _, sc in active)
        tactics = sorted({ev.tactic for ev, _ in active if ev.tactic})
        sources = sorted({ev.source for ev, _ in active if ev.source})

        if (
            cumulative >= self.risk_threshold
            and len(tactics) >= self.min_distinct_tactics
            and len(sources) >= self.min_distinct_sources
        ):
            ev_ids = [ev.event_id for ev, _ in active]
            obs_ids = sorted({ev.observation_id for ev, _ in active if ev.observation_id})
            story_ids = sorted({ev.storyline_id for ev, _ in active if ev.storyline_id})
            nid_seed = f"{key[0]}|{key[1]}|{','.join(sorted(ev_ids))}"
            notable_id = "rba-" + hashlib.sha256(nid_seed.encode("utf-8")).hexdigest()[:20]
            return cumulative, RBANotableAlert(
                notable_id=notable_id,
                entity_type=key[0],
                entity_id=key[1],
                cumulative_risk=cumulative,
                distinct_tactics=tactics,
                distinct_sources=sources,
                contributing_event_ids=ev_ids,
                contributing_observation_ids=obs_ids,
                storyline_ids=story_ids,
                direct_soar_allowed=False,  # Must still pass PolicyEngine / Cedar / Case promotion
                emitted_at=ref.isoformat(),
            )
        return cumulative, None


# =============================================================================
# 2. SentinelOne / CrowdStrike Deterministic Storyline Correlation
# =============================================================================

def extract_correlation_keys(observation: Any) -> Dict[str, Any]:
    """Extract 1-hop process-socket-identity correlation keys from an observation."""
    doc = observation.to_document() if hasattr(observation, "to_document") else dict(observation)
    payload = doc.get("payload") or {}
    provenance = doc.get("provenance") or {}
    host = (
        payload.get("host_id")
        or payload.get("hostname")
        or provenance.get("host_id")
        or "local-host"
    )
    root_exec = (
        payload.get("root_exec_id")
        or payload.get("parent_exec_id")
        or payload.get("exec_id")
        or (f"pid:{payload['ppid']}" if payload.get("ppid") is not None else None)
        or (f"pid:{payload['pid']}" if payload.get("pid") is not None else None)
    )
    user = payload.get("user_id") or payload.get("username") or payload.get("uid")
    socket_tuple = None
    if payload.get("src_ip") and payload.get("dst_ip"):
        socket_tuple = f"{payload.get('src_ip')}:{payload.get('src_port', 0)}->{payload.get('dst_ip')}:{payload.get('dst_port', 0)}"
    return {
        "host": str(host),
        "root_exec": str(root_exec) if root_exec is not None else None,
        "exec_id": str(payload["exec_id"]) if payload.get("exec_id") else None,
        "parent_exec_id": str(payload["parent_exec_id"]) if payload.get("parent_exec_id") else None,
        "user": str(user) if user is not None else None,
        "socket_tuple": socket_tuple,
        "entity_refs": list(doc.get("entity_refs") or []),
    }


def assign_storyline_id(
    *,
    host_id: str,
    root_exec_id: Optional[str] = None,
    user_id: Optional[str] = None,
    socket_tuple: Optional[str] = None,
) -> str:
    """Compute a deterministic SentinelOne-style storyline_id for a correlated chain."""
    anchor = root_exec_id or socket_tuple or user_id or "unanchored"
    seed = f"seraph.storyline.v1|{host_id.strip().lower()}|{anchor.strip().lower()}"
    return "story-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:20]


def correlate_storyline_observations(observations: Sequence[Any]) -> Dict[str, List[str]]:
    """Group CanonicalObservations into deterministic storyline chains via 1-hop pivots."""
    # Map exec_id -> canonical root anchor on same host
    parent_map: Dict[Tuple[str, str], str] = {}
    extracted: List[Tuple[str, Dict[str, Any]]] = []

    for obs in observations:
        doc = obs.to_document() if hasattr(obs, "to_document") else dict(obs)
        obs_id = str(doc.get("observation_id") or "obs-unknown")
        keys = extract_correlation_keys(doc)
        extracted.append((obs_id, keys))
        if keys["exec_id"] and keys["parent_exec_id"]:
            parent_map[(keys["host"], keys["exec_id"])] = keys["parent_exec_id"]

    def _resolve_root(host: str, exec_id: Optional[str]) -> Optional[str]:
        if not exec_id:
            return None
        cur = exec_id
        seen: Set[str] = {cur}
        while (host, cur) in parent_map:
            nxt = parent_map[(host, cur)]
            if nxt in seen:
                break
            seen.add(nxt)
            cur = nxt
        return cur

    # Index socket/user pivots to already-anchored storylines on the same host
    pivot_to_story: Dict[Tuple[str, str], str] = {}
    storylines: Dict[str, List[str]] = {}

    for obs_id, keys in extracted:
        host = keys["host"]
        root = _resolve_root(host, keys["exec_id"] or keys["root_exec"])
        story_id: Optional[str] = None

        if root:
            story_id = assign_storyline_id(host_id=host, root_exec_id=root)
        elif keys["socket_tuple"] and (host, f"sock:{keys['socket_tuple']}") in pivot_to_story:
            story_id = pivot_to_story[(host, f"sock:{keys['socket_tuple']}")]
        elif keys["user"] and (host, f"user:{keys['user']}") in pivot_to_story:
            story_id = pivot_to_story[(host, f"user:{keys['user']}")]
        else:
            story_id = assign_storyline_id(
                host_id=host,
                root_exec_id=None,
                user_id=keys["user"],
                socket_tuple=keys["socket_tuple"],
            )

        if keys["socket_tuple"]:
            pivot_to_story.setdefault((host, f"sock:{keys['socket_tuple']}"), story_id)
        if keys["user"]:
            pivot_to_story.setdefault((host, f"user:{keys['user']}"), story_id)
        storylines.setdefault(story_id, []).append(obs_id)

    return storylines


# =============================================================================
# 3. Google SecOps Retroactive IOC Retro-Hunt
# =============================================================================

@dataclass(frozen=True)
class RetroHuntReceipt:
    indicator_value: str
    ioc_type: str
    effective_score: float
    skipped_reason: Optional[str]
    scanned_observations: int
    matched_observation_ids: List[str]
    matched_storyline_ids: List[str]
    swept_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator_value": self.indicator_value,
            "ioc_type": self.ioc_type,
            "effective_score": round(self.effective_score, 3),
            "skipped_reason": self.skipped_reason,
            "scanned_observations": self.scanned_observations,
            "matched_observation_ids": list(self.matched_observation_ids),
            "matched_storyline_ids": list(self.matched_storyline_ids),
            "swept_at": self.swept_at,
        }


def _collect_strings(obj: Any, out: Set[str]) -> None:
    if isinstance(obj, str):
        s = obj.strip().lower()
        if s:
            out.add(s)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_strings(v, out)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            _collect_strings(item, out)


class RetroHuntEngine:
    """Sweeps stored CanonicalObservations whenever a new high-confidence IOC arrives."""

    def __init__(self, *, min_effective_score: float = 0.5):
        self.min_effective_score = float(min_effective_score)

    def sweep_observations(
        self,
        indicator: ThreatIndicator,
        observations: Sequence[Any],
        *,
        now: Optional[datetime] = None,
    ) -> RetroHuntReceipt:
        ref = now or datetime.now(timezone.utc)
        wl = warninglist_matches(indicator.ioc_type, indicator.value)
        if wl is not None:
            return RetroHuntReceipt(
                indicator_value=indicator.value,
                ioc_type=indicator.ioc_type,
                effective_score=0.0,
                skipped_reason=f"warninglist_protected:{wl}",
                scanned_observations=0,
                matched_observation_ids=[],
                matched_storyline_ids=[],
                swept_at=ref.isoformat(),
            )

        score = float(effective_ioc_score(indicator, now=ref))
        if score < self.min_effective_score:
            return RetroHuntReceipt(
                indicator_value=indicator.value,
                ioc_type=indicator.ioc_type,
                effective_score=score,
                skipped_reason=f"below_min_effective_score:{score:.3f}<{self.min_effective_score:.3f}",
                scanned_observations=0,
                matched_observation_ids=[],
                matched_storyline_ids=[],
                swept_at=ref.isoformat(),
            )

        needle = indicator.value.strip().lower()
        matched_obs: List[str] = []
        matched_stories: Set[str] = set()

        for obs in observations:
            doc = obs.to_document() if hasattr(obs, "to_document") else dict(obs)
            bag: Set[str] = set()
            _collect_strings(doc.get("payload") or {}, bag)
            _collect_strings(doc.get("entity_refs") or [], bag)
            if any(needle == item or needle in item for item in bag):
                obs_id = str(doc.get("observation_id") or "obs-unknown")
                matched_obs.append(obs_id)
                if doc.get("storyline_id"):
                    matched_stories.add(str(doc["storyline_id"]))

        return RetroHuntReceipt(
            indicator_value=indicator.value,
            ioc_type=indicator.ioc_type,
            effective_score=score,
            skipped_reason=None,
            scanned_observations=len(observations),
            matched_observation_ids=matched_obs,
            matched_storyline_ids=sorted(matched_stories),
            swept_at=ref.isoformat(),
        )


# =============================================================================
# 4. MITRE CAR Telemetry-Field Coverage & Sensor Blind-Spot Mapping
# =============================================================================

CAR_TELEMETRY_REQUIREMENTS: Dict[str, Dict[str, Any]] = {
    "T1059": {
        "car_id": "CAR-2020-09-001",
        "data_model": "process",
        "required_sensors": ["arda_lsm", "osquery"],
        "required_fields": ["process.executable", "process.command_line", "process.parent_pid"],
    },
    "T1055": {
        "car_id": "CAR-2019-07-001",
        "data_model": "process",
        "required_sensors": ["arda_lsm"],
        "required_fields": ["process.pid", "process.target_pid", "syscall.ptrace"],
    },
    "T1071": {
        "car_id": "CAR-2013-05-004",
        "data_model": "flow",
        "required_sensors": ["suricata", "zeek"],
        "required_fields": ["network.src_ip", "network.dst_ip", "network.dst_port", "network.protocol"],
    },
    "T1048": {
        "car_id": "CAR-2014-11-004",
        "data_model": "flow",
        "required_sensors": ["suricata", "zeek"],
        "required_fields": ["network.bytes_out", "network.dst_ip", "dns.query"],
    },
    "T1110": {
        "car_id": "CAR-2013-07-001",
        "data_model": "authentication",
        "required_sensors": ["auditd", "auth_log"],
        "required_fields": ["auth.user", "auth.src_ip", "auth.outcome"],
    },
    "T1547": {
        "car_id": "CAR-2013-05-002",
        "data_model": "file",
        "required_sensors": ["arda_lsm", "osquery"],
        "required_fields": ["file.path", "file.action", "process.executable"],
    },
    "T1003": {
        "car_id": "CAR-2019-04-004",
        "data_model": "process",
        "required_sensors": ["arda_lsm", "auditd"],
        "required_fields": ["process.executable", "file.path", "process.uid"],
    },
}


def evaluate_car_sensor_blindspots(
    sensor_health_summary: Dict[str, Any],
    *,
    requirements: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Identify which ATT&CK / CAR detections lose visibility due to stale or missing sensors."""
    reqs = requirements or CAR_TELEMETRY_REQUIREMENTS
    sensor_state: Dict[str, str] = {}
    for s in sensor_health_summary.get("sensors") or []:
        sid = str(s.get("sensor_id") or "").strip().lower()
        if sid:
            sensor_state[sid] = str(s.get("freshness") or "missing").lower()

    degraded_sensors = sorted(sid for sid, st in sensor_state.items() if st in {"stale", "missing"})
    blind_techniques: List[Dict[str, Any]] = []
    degraded_techniques: List[Dict[str, Any]] = []
    healthy_techniques: List[str] = []

    for tech_id, spec in sorted(reqs.items()):
        needed = [s.lower() for s in spec.get("required_sensors") or []]
        healthy_needed = [s for s in needed if sensor_state.get(s) == "healthy"]
        missing_or_stale = [s for s in needed if sensor_state.get(s, "missing") != "healthy"]
        if not healthy_needed:
            blind_techniques.append(
                {
                    "technique_id": tech_id,
                    "car_id": spec.get("car_id"),
                    "data_model": spec.get("data_model"),
                    "missing_or_stale_sensors": missing_or_stale,
                    "required_fields": list(spec.get("required_fields") or []),
                }
            )
        elif missing_or_stale:
            degraded_techniques.append(
                {
                    "technique_id": tech_id,
                    "car_id": spec.get("car_id"),
                    "data_model": spec.get("data_model"),
                    "missing_or_stale_sensors": missing_or_stale,
                    "healthy_sensors": healthy_needed,
                    "required_fields": list(spec.get("required_fields") or []),
                }
            )
        else:
            healthy_techniques.append(tech_id)

    return {
        "schema": "seraph.mitre_car_blindspots.v1",
        "degraded_sensors": degraded_sensors,
        "blind_techniques": blind_techniques,
        "degraded_techniques": degraded_techniques,
        "healthy_techniques": healthy_techniques,
        "blind_count": len(blind_techniques),
        "degraded_count": len(degraded_techniques),
        "healthy_count": len(healthy_techniques),
    }
