"""Streamlined SERAPH Integration Container Registry & Lifecycle Manager.

Provides a declarative registry of SERAPH core, integration, and safety-locked
Docker containers with dependency graph resolution, crash-loop detection,
graceful fallback when Docker is unavailable, and hard-locked safety guards
refusing lifecycle mutations on kernel/host-network sensors (seraph-falco,
seraph-suricata).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple


CRASH_LOOP_RESTART_THRESHOLD = 5
VALID_ACTIONS = ("start", "stop", "restart", "start_with_dependencies")


class ContainerSafetyLockError(PermissionError):
    """Raised when a lifecycle action targets a safety-locked container."""

    def __init__(self, container_name: str, reason: str) -> None:
        self.container_name = container_name
        self.reason = reason
        super().__init__(f"Container '{container_name}' is safety-locked: {reason}")


class ContainerNotFoundError(KeyError):
    """Raised when a container name is not in the declarative registry."""


class DockerUnavailableError(RuntimeError):
    """Raised when the Docker CLI or daemon socket is not reachable."""


@dataclass(frozen=True)
class ContainerSpec:
    name: str
    group: str  # "core" | "integrations" | "safety_locked"
    role: str
    description: str
    depends_on: Tuple[str, ...] = field(default_factory=tuple)
    locked: bool = False
    lock_reason: Optional[str] = None
    ports: Tuple[str, ...] = field(default_factory=tuple)


INTEGRATION_CONTAINERS: Tuple[ContainerSpec, ...] = (
    # Core services
    ContainerSpec(
        name="seraph-mongodb",
        group="core",
        role="Database",
        description="Primary MongoDB telemetry, agent, and policy state store.",
        ports=("27017",),
    ),
    ContainerSpec(
        name="seraph-backend",
        group="core",
        role="Control Plane API",
        description="SERAPH FastAPI control plane & qualification backend.",
        depends_on=("seraph-mongodb",),
        ports=("8001",),
    ),
    ContainerSpec(
        name="seraph-frontend",
        group="core",
        role="Admin Dashboard",
        description="SERAPH Main Admin Dashboard web UI.",
        depends_on=("seraph-backend",),
        ports=("3000",),
    ),
    ContainerSpec(
        name="seraph-unified-agent",
        group="core",
        role="Unified Agent",
        description="Unified Endpoint Agent & local dashboard (:5000) with Q117B signed heartbeats.",
        depends_on=("seraph-backend",),
        ports=("5000",),
    ),
    # Active / optional integration sensors & sandboxes
    ContainerSpec(
        name="seraph-elasticsearch",
        group="integrations",
        role="Search & Index Store",
        description="Elasticsearch index store required by Cuckoo, Kibana, and Arkime.",
        ports=("9200",),
    ),
    ContainerSpec(
        name="seraph-cuckoo",
        group="integrations",
        role="Malware Sandbox",
        description="Cuckoo automated malware detonation sandbox.",
        depends_on=("seraph-elasticsearch",),
    ),
    ContainerSpec(
        name="seraph-cuckoo-web",
        group="integrations",
        role="Sandbox Web UI",
        description="Cuckoo sandbox web interface.",
        depends_on=("seraph-cuckoo",),
    ),
    ContainerSpec(
        name="seraph-zeek",
        group="integrations",
        role="Network Forensics",
        description="Zeek passive protocol analyzer & forensic log sensor.",
    ),
    ContainerSpec(
        name="seraph-wireguard",
        group="integrations",
        role="Mesh VPN",
        description="WireGuard encrypted mesh VPN gateway.",
    ),
    ContainerSpec(
        name="seraph-kibana",
        group="integrations",
        role="SIEM Analytics UI",
        description="Kibana log exploration & SIEM dashboard.",
        depends_on=("seraph-elasticsearch",),
    ),
    ContainerSpec(
        name="seraph-osquery",
        group="integrations",
        role="Endpoint SQL",
        description="Osquery host state telemetry collector.",
    ),
    ContainerSpec(
        name="seraph-clamav",
        group="integrations",
        role="AV Scanner",
        description="ClamAV signature-based malware scanner.",
    ),
    ContainerSpec(
        name="seraph-yara",
        group="integrations",
        role="Pattern Scanner",
        description="YARA rule-based file & artifact scanner.",
    ),
    ContainerSpec(
        name="seraph-trivy",
        group="integrations",
        role="Vuln Scanner",
        description="Trivy container image & IaC vulnerability scanner.",
    ),
    ContainerSpec(
        name="seraph-bloodhound-postgres",
        group="integrations",
        role="Identity DB",
        description="PostgreSQL backing store for BloodHound.",
    ),
    ContainerSpec(
        name="seraph-neo4j",
        group="integrations",
        role="Graph DB",
        description="Neo4j graph database for BloodHound attack paths.",
    ),
    ContainerSpec(
        name="seraph-bloodhound",
        group="integrations",
        role="Attack Graph",
        description="BloodHound Active Directory attack-path analyzer.",
        depends_on=("seraph-bloodhound-postgres", "seraph-neo4j"),
    ),
    ContainerSpec(
        name="seraph-fleet-mysql",
        group="integrations",
        role="Fleet DB",
        description="MySQL backing store for FleetDM.",
    ),
    ContainerSpec(
        name="seraph-fleet-redis",
        group="integrations",
        role="Fleet Cache",
        description="Redis cache for FleetDM.",
    ),
    ContainerSpec(
        name="seraph-fleet",
        group="integrations",
        role="Osquery Fleet",
        description="FleetDM osquery fleet orchestration server.",
        depends_on=("seraph-fleet-mysql", "seraph-fleet-redis"),
    ),
    ContainerSpec(
        name="seraph-arkime-capture",
        group="integrations",
        role="Full-PCAP",
        description="Arkime full-packet capture indexer.",
        depends_on=("seraph-elasticsearch",),
    ),
    ContainerSpec(
        name="seraph-velociraptor",
        group="integrations",
        role="DFIR Hunting",
        description="Velociraptor endpoint DFIR & VQL hunting server.",
    ),
    ContainerSpec(
        name="seraph-amass",
        group="integrations",
        role="Attack Surface",
        description="Amass external asset & subdomain discovery.",
    ),
    ContainerSpec(
        name="seraph-spiderfoot",
        group="integrations",
        role="OSINT",
        description="SpiderFoot automated OSINT intelligence collector.",
    ),
    ContainerSpec(
        name="seraph-ollama",
        group="integrations",
        role="Local LLM",
        description="Ollama local model inference service.",
    ),
    # Safety-locked kernel / host-network sensors (HARD-LOCKED)
    ContainerSpec(
        name="seraph-falco",
        group="safety_locked",
        role="Kernel eBPF Sensor (LOCKED)",
        description="Falco runtime eBPF probe (disabled on ARDA BPF LSM hosts).",
        locked=True,
        lock_reason="Safety-locked: loads eBPF kernel probes and conflicts with host ARDA BPF LSM",
    ),
    ContainerSpec(
        name="seraph-suricata",
        group="safety_locked",
        role="Host-Net IDS (LOCKED)",
        description="Suricata inline host-network IDS/IPS (disabled to protect host networking).",
        locked=True,
        lock_reason="Safety-locked: requires host-network / CAP_NET_ADMIN inline packet capture",
    ),
)

REGISTRY_BY_NAME: Dict[str, ContainerSpec] = {spec.name: spec for spec in INTEGRATION_CONTAINERS}
SAFETY_LOCKED_CONTAINERS = frozenset(spec.name for spec in INTEGRATION_CONTAINERS if spec.locked)


def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw or raw.startswith("0001-01-01"):
        return None
    try:
        cleaned = raw.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        if "." in cleaned:
            prefix, rest = cleaned.split(".", 1)
            tz_idx = max(rest.find("+"), rest.find("-"))
            if tz_idx != -1:
                frac = rest[:tz_idx][:6]
                tz = rest[tz_idx:]
                cleaned = f"{prefix}.{frac}{tz}"
            else:
                cleaned = f"{prefix}.{rest[:6]}"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def resolve_dependency_chain(container_name: str) -> List[str]:
    """Return topological startup order (dependencies first, target last).

    Raises ContainerNotFoundError for unknown containers and
    ContainerSafetyLockError if the target or any transitive dependency is locked.
    """
    if container_name not in REGISTRY_BY_NAME:
        raise ContainerNotFoundError(f"Unknown integration container: {container_name}")

    visited: set[str] = set()
    visiting: set[str] = set()
    order: List[str] = []

    def dfs(name: str) -> None:
        if name in visited:
            return
        if name in visiting:
            raise ValueError(f"Cyclic container dependency detected at {name}")
        spec = REGISTRY_BY_NAME.get(name)
        if spec is None:
            raise ContainerNotFoundError(f"Unknown dependency container: {name}")
        if spec.locked:
            raise ContainerSafetyLockError(spec.name, spec.lock_reason or "Safety-locked container")
        visiting.add(name)
        for dep in spec.depends_on:
            dfs(dep)
        visiting.remove(name)
        visited.add(name)
        order.append(name)

    dfs(container_name)
    return order


def _default_docker_runner(args: List[str], timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _inspect_containers_live(
    names: List[str],
    runner: Callable[..., subprocess.CompletedProcess] = _default_docker_runner,
) -> Tuple[bool, Optional[str], Dict[str, Dict[str, Any]]]:
    """Batch-inspect Docker containers. Returns (docker_available, error_reason, by_name)."""
    try:
        ping = runner(["info", "--format", "{{.ServerVersion}}"], timeout=5)
        if ping.returncode != 0:
            reason = (ping.stderr or ping.stdout or "Docker daemon unreachable").strip()
            return False, reason, {}
    except FileNotFoundError:
        return False, "Docker CLI not installed in backend container", {}
    except subprocess.TimeoutExpired:
        return False, "Docker daemon timed out", {}
    except Exception as exc:
        return False, f"Docker unavailable: {exc}", {}

    by_name: Dict[str, Dict[str, Any]] = {}
    if not names:
        return True, None, by_name

    try:
        proc = runner(["inspect", *names], timeout=10)
        raw_out = (proc.stdout or "").strip()
        if raw_out:
            parsed = json.loads(raw_out)
            if isinstance(parsed, list):
                for item in parsed:
                    cname = str(item.get("Name", "")).lstrip("/")
                    if cname:
                        by_name[cname] = item
    except Exception as exc:
        return False, f"Docker inspect failed: {exc}", {}

    return True, None, by_name


def build_container_record(
    spec: ContainerSpec,
    inspect_data: Optional[Dict[str, Any]],
    running_by_name: Dict[str, bool],
    docker_available: bool,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    now_dt = now or datetime.now(timezone.utc)
    if not docker_available:
        status = "docker_unavailable"
        running = False
        health = "unknown"
        restart_count = 0
        started_at = None
        uptime_seconds = None
        image = None
        exists = False
    elif not inspect_data:
        status = "not_created"
        running = False
        health = "none"
        restart_count = 0
        started_at = None
        uptime_seconds = None
        image = None
        exists = False
    else:
        state = inspect_data.get("State") or {}
        config = inspect_data.get("Config") or {}
        status = str(state.get("Status") or "unknown")
        running = bool(state.get("Running", False))
        health_obj = state.get("Health") or {}
        health = str(health_obj.get("Status") or ("healthy" if running else "none"))
        restart_count = int(inspect_data.get("RestartCount") or 0)
        started_at = state.get("StartedAt")
        started_dt = _parse_iso_utc(started_at) if running else None
        uptime_seconds = max(0, int((now_dt - started_dt).total_seconds())) if started_dt else None
        image = config.get("Image")
        exists = True

    crash_loop = bool(
        status == "restarting"
        or restart_count >= CRASH_LOOP_RESTART_THRESHOLD
        or (running and uptime_seconds is not None and uptime_seconds < 60 and restart_count >= 3)
    )
    crash_loop_reason = None
    if crash_loop:
        if status == "restarting":
            crash_loop_reason = f"Container is actively restarting ({restart_count} restarts)"
        else:
            crash_loop_reason = f"High restart count ({restart_count} restarts)"

    missing_deps = [dep for dep in spec.depends_on if not running_by_name.get(dep, False)]
    dependencies_ready = len(missing_deps) == 0
    if not spec.depends_on:
        dependency_summary = "No dependencies"
    elif dependencies_ready:
        dependency_summary = "All dependencies running"
    else:
        dependency_summary = "Waiting on " + ", ".join(missing_deps)

    return {
        "name": spec.name,
        "group": spec.group,
        "role": spec.role,
        "description": spec.description,
        "depends_on": list(spec.depends_on),
        "dependencies_ready": dependencies_ready,
        "missing_dependencies": missing_deps,
        "dependency_summary": dependency_summary,
        "locked": spec.locked,
        "lock_reason": spec.lock_reason,
        "ports": list(spec.ports),
        "exists": exists,
        "status": status,
        "running": running,
        "health": health,
        "restart_count": restart_count,
        "crash_loop": crash_loop,
        "crash_loop_reason": crash_loop_reason,
        "started_at": started_at if running else None,
        "uptime_seconds": uptime_seconds,
        "image": image,
        "allowed_actions": [] if spec.locked else list(VALID_ACTIONS),
    }


def get_integration_containers_overview(
    runner: Callable[..., subprocess.CompletedProcess] = _default_docker_runner,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return full grouped integration container status, dependency readiness, and crash-loop alerts."""
    names = [spec.name for spec in INTEGRATION_CONTAINERS]
    docker_available, unavailable_reason, live_map = _inspect_containers_live(names, runner=runner)

    running_by_name: Dict[str, bool] = {}
    for name in names:
        info = live_map.get(name)
        running_by_name[name] = bool((info or {}).get("State", {}).get("Running", False))

    containers = [
        build_container_record(
            spec=spec,
            inspect_data=live_map.get(spec.name),
            running_by_name=running_by_name,
            docker_available=docker_available,
            now=now,
        )
        for spec in INTEGRATION_CONTAINERS
    ]

    groups = {
        "core": [c for c in containers if c["group"] == "core"],
        "integrations": [c for c in containers if c["group"] == "integrations"],
        "safety_locked": [c for c in containers if c["group"] == "safety_locked"],
    }

    summary = {
        "total": len(containers),
        "running": sum(1 for c in containers if c["running"]),
        "stopped": sum(1 for c in containers if c["exists"] and not c["running"] and not c["locked"]),
        "not_created": sum(1 for c in containers if docker_available and not c["exists"]),
        "crash_looping": sum(1 for c in containers if c["crash_loop"]),
        "safety_locked": sum(1 for c in containers if c["locked"]),
        "dependency_blocked": sum(1 for c in containers if not c["dependencies_ready"] and not c["locked"]),
    }

    return {
        "docker_available": docker_available,
        "docker_unavailable_reason": unavailable_reason,
        "crash_loop_threshold": CRASH_LOOP_RESTART_THRESHOLD,
        "summary": summary,
        "groups": groups,
        "containers": containers,
        "checked_at": (now or datetime.now(timezone.utc)).isoformat(),
    }


def execute_container_action(
    container_name: str,
    action: str,
    runner: Callable[..., subprocess.CompletedProcess] = _default_docker_runner,
) -> Dict[str, Any]:
    """Execute a lifecycle action on a registered container with safety locks and dependency resolution."""
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported action '{action}'. Must be one of: {', '.join(VALID_ACTIONS)}")

    spec = REGISTRY_BY_NAME.get(container_name)
    if spec is None:
        raise ContainerNotFoundError(f"Container '{container_name}' is not in the SERAPH integration registry")

    if spec.locked:
        raise ContainerSafetyLockError(spec.name, spec.lock_reason or "Safety-locked container")

    chain = resolve_dependency_chain(container_name) if action == "start_with_dependencies" else [container_name]

    docker_available, unavailable_reason, live_map = _inspect_containers_live(chain, runner=runner)
    if not docker_available:
        raise DockerUnavailableError(unavailable_reason or "Docker daemon unavailable")

    steps: List[Dict[str, Any]] = []

    if action == "start_with_dependencies":
        for target in chain:
            info = live_map.get(target)
            already_running = bool((info or {}).get("State", {}).get("Running", False))
            if already_running and target != container_name:
                steps.append({"container": target, "action": "skip_already_running", "ok": True})
                continue
            proc = runner(["start", target], timeout=30)
            ok = proc.returncode == 0
            steps.append({
                "container": target,
                "action": "start",
                "ok": ok,
                "stderr": (proc.stderr or "").strip() if not ok else "",
            })
            if not ok:
                return {
                    "ok": False,
                    "container": container_name,
                    "action": action,
                    "steps": steps,
                    "error": f"Failed to start '{target}': {(proc.stderr or proc.stdout or '').strip()}",
                }
        return {
            "ok": True,
            "container": container_name,
            "action": action,
            "steps": steps,
        }

    proc = runner([action, container_name], timeout=30)
    ok = proc.returncode == 0
    steps.append({
        "container": container_name,
        "action": action,
        "ok": ok,
        "stderr": (proc.stderr or "").strip() if not ok else "",
    })
    return {
        "ok": ok,
        "container": container_name,
        "action": action,
        "steps": steps,
        "error": None if ok else (proc.stderr or proc.stdout or f"docker {action} failed").strip(),
    }
