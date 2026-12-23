"""Tests for SERAPH :5000 & :3000 dashboard updates (Phase 1-4, Q117B, Q118, Q119, and Integration Containers)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import subprocess
from types import SimpleNamespace
import pytest


# ============================================================================
# 1. Unified Agent (:5000) Q117B / Q119 Telemetry & Zero-Secret-Leak Tests
# ============================================================================

def test_unified_agent_q117b_q119_telemetry_and_no_secret_leak():
    from unified_agent.core.agent import AgentConfig, UnifiedAgent

    sentinel_token = "super-secret-agent-token-do-not-leak-9911"
    cfg = AgentConfig(
        agent_id="test-agent-q117b-01",
        agent_name="test-host",
        server_url="http://127.0.0.1:8001",
        auth_token=sentinel_token,
    )
    agent = UnifiedAgent(cfg)
    agent.registered = True

    # Before any heartbeat -> NEVER_REPORTED
    t0 = agent.get_q117b_q119_telemetry(stale_threshold_seconds=300)
    assert t0["heartbeat_auth"]["mode"] == "HMAC-SHA256 (Q117B)"
    assert t0["heartbeat_auth"]["signing_active"] is True
    assert t0["heartbeat_auth"]["token_configured"] is True
    assert t0["heartbeat_auth"]["sync_mode"] == "connected"
    assert t0["drift"]["drift_state"] == "NEVER_REPORTED"
    assert t0["config_measurement"]["config_sha256"] is not None
    assert t0["phase1_4_capabilities"]["signed_heartbeats_q117b"] is True
    assert t0["phase1_4_capabilities"]["five_state_drift_q119"] is True

    # Fresh accepted heartbeat matching baseline -> IN_SYNC
    agent.last_heartbeat = datetime.now(timezone.utc)
    agent.last_heartbeat_status = 200
    agent.last_heartbeat_signed = True
    agent.expected_config_sha256 = t0["config_measurement"]["config_sha256"]
    t_sync = agent.get_q117b_q119_telemetry(stale_threshold_seconds=300)
    assert t_sync["drift"]["drift_state"] == "IN_SYNC"

    # Mismatched baseline -> DRIFTED
    agent.expected_config_sha256 = "0" * 64
    t_drift = agent.get_q117b_q119_telemetry(stale_threshold_seconds=300)
    assert t_drift["drift"]["drift_state"] == "DRIFTED"

    # Old heartbeat -> STALE
    agent.last_heartbeat = datetime.now(timezone.utc) - timedelta(seconds=600)
    t_stale = agent.get_q117b_q119_telemetry(stale_threshold_seconds=300)
    assert t_stale["drift"]["drift_state"] == "STALE"

    # Ensure full get_status() never leaks raw auth_token
    status_blob = json.dumps(agent.get_status(), default=str)
    assert sentinel_token not in status_blob


# ============================================================================
# 2. Backend (:3000) Read-Only Phase 1-4 Qualification Posture Tests
# ============================================================================

def test_qualification_posture_returns_real_catalogs_modules_and_no_bpf_touch():
    from backend.services.qualification_posture import collect_qualification_posture

    posture = asyncio.run(collect_qualification_posture())
    assert posture["kernel_bpf_touched"] is False

    # Pinned catalogs
    catalogs = posture["pinned_catalogs"]
    assert "mitre_attack" in catalogs
    assert "mitre_atlas" in catalogs
    assert "mitre_d3fend" in catalogs
    assert catalogs["mitre_atlas"]["verified"] is True
    assert catalogs["mitre_d3fend"]["verified"] is True

    # Phase 1-4 modules
    modules = posture["phase_modules"]
    by_name = {m["name"]: m for m in modules}
    for expected in (
        "in-toto DSSE Attestation",
        "Zeek Safe Log Reader",
        "Cedar PARC Policy Engine",
        "PortBudgetValidator",
        "ARDA TracingPolicy Dry-Run Compiler",
        "GUAC Supply-Chain Graph",
        "Presidio PII Scrubber",
        "RBA Storyline Correlator",
        "AI RMF FactSheet DSSE",
        "TAXII 2.1 Feed",
    ):
        assert expected in by_name
        assert by_name[expected]["ready"] is True

    assert by_name["ARDA TracingPolicy Dry-Run Compiler"]["userspace_dry_run_only"] is True
    assert by_name["ARDA TracingPolicy Dry-Run Compiler"]["kernel_bpf_touched"] is False

    # Q117B heartbeat auth
    assert posture["q117b_heartbeat_auth"]["enforced"] is True
    assert posture["q117b_heartbeat_auth"]["nonce_protection"] is True

    # Q118 V2I-011 verifier boundary (repo sources clean)
    q118 = posture["q118_verifier_boundary"]
    assert q118["repo_present"] is True
    assert q118["repo_clean"] is True
    assert q118["repo_violations"] == []

    # Q119 five-state drift schema keys present
    q119 = posture["q119_drift"]
    for key in (
        "total_agents",
        "in_sync_count",
        "drifted_count",
        "stale_count",
        "unknown_count",
        "never_reported_count",
        "stale_threshold_seconds",
    ):
        assert key in q119


# ============================================================================
# 3. Streamlined Integration Container Registry, Dependencies, Crash-Loop & 403 Hard-Locks
# ============================================================================

def _fake_inspect_entry(name: str, status: str = "running", running: bool = True, restarts: int = 0, health: str = "healthy"):
    started = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    return {
        "Name": "/" + name,
        "RestartCount": restarts,
        "State": {
            "Status": status,
            "Running": running,
            "StartedAt": started,
            "Health": {"Status": health},
        },
        "Config": {"Image": f"{name}:latest"},
    }


def test_container_registry_groups_and_dependency_resolution():
    from backend.services.integration_containers import (
        REGISTRY_BY_NAME,
        SAFETY_LOCKED_CONTAINERS,
        resolve_dependency_chain,
    )

    assert "seraph-falco" in SAFETY_LOCKED_CONTAINERS
    assert "seraph-suricata" in SAFETY_LOCKED_CONTAINERS
    assert REGISTRY_BY_NAME["seraph-cuckoo"].depends_on == ("seraph-elasticsearch",)
    assert resolve_dependency_chain("seraph-cuckoo-web") == [
        "seraph-elasticsearch",
        "seraph-cuckoo",
        "seraph-cuckoo-web",
    ]


def test_container_overview_crash_loop_and_dependency_readiness():
    from backend.services.integration_containers import get_integration_containers_overview

    fake_payload = [
        _fake_inspect_entry("seraph-backend", status="running", running=True, restarts=0),
        _fake_inspect_entry("seraph-elasticsearch", status="exited", running=False, restarts=0, health="none"),
        _fake_inspect_entry("seraph-cuckoo", status="restarting", running=True, restarts=14, health="unhealthy"),
        _fake_inspect_entry("seraph-falco", status="exited", running=False, restarts=0, health="none"),
        _fake_inspect_entry("seraph-suricata", status="exited", running=False, restarts=0, health="none"),
    ]

    def fake_runner(args, timeout=15):
        if args[0] == "info":
            return subprocess.CompletedProcess(["docker", *args], 0, stdout="27.3.1\n", stderr="")
        if args[0] == "inspect":
            return subprocess.CompletedProcess(["docker", *args], 1, stdout=json.dumps(fake_payload), stderr="")
        raise AssertionError(f"Unexpected docker call: {args}")

    overview = get_integration_containers_overview(runner=fake_runner)
    assert overview["docker_available"] is True
    by_name = {c["name"]: c for c in overview["containers"]}

    cuckoo = by_name["seraph-cuckoo"]
    assert cuckoo["crash_loop"] is True
    assert cuckoo["restart_count"] == 14
    assert cuckoo["dependencies_ready"] is False
    assert cuckoo["missing_dependencies"] == ["seraph-elasticsearch"]
    assert "seraph-elasticsearch" in cuckoo["dependency_summary"]

    assert by_name["seraph-falco"]["locked"] is True
    assert by_name["seraph-suricata"]["locked"] is True
    assert overview["summary"]["crash_looping"] >= 1
    assert overview["summary"]["safety_locked"] == 2


def test_container_overview_docker_unavailable_graceful_fallback():
    from backend.services.integration_containers import get_integration_containers_overview

    def broken_runner(args, timeout=15):
        raise FileNotFoundError("docker binary not found")

    overview = get_integration_containers_overview(runner=broken_runner)
    assert overview["docker_available"] is False
    assert "not installed" in (overview["docker_unavailable_reason"] or "").lower()
    assert len(overview["containers"]) > 0
    assert all(c["status"] == "docker_unavailable" for c in overview["containers"])


def test_start_with_dependencies_starts_stopped_deps_in_order():
    from backend.services.integration_containers import execute_container_action

    calls = []
    fake_payload = [
        _fake_inspect_entry("seraph-elasticsearch", status="exited", running=False),
        _fake_inspect_entry("seraph-cuckoo", status="exited", running=False),
        _fake_inspect_entry("seraph-cuckoo-web", status="exited", running=False),
    ]

    def fake_runner(args, timeout=15):
        calls.append(args)
        if args[0] == "info":
            return subprocess.CompletedProcess(["docker", *args], 0, stdout="27.3.1\n", stderr="")
        if args[0] == "inspect":
            return subprocess.CompletedProcess(["docker", *args], 0, stdout=json.dumps(fake_payload), stderr="")
        if args[0] == "start":
            return subprocess.CompletedProcess(["docker", *args], 0, stdout=args[1], stderr="")
        raise AssertionError(f"Unexpected docker call: {args}")

    res = execute_container_action("seraph-cuckoo-web", "start_with_dependencies", runner=fake_runner)
    assert res["ok"] is True
    start_calls = [c[1] for c in calls if c[0] == "start"]
    assert start_calls == ["seraph-elasticsearch", "seraph-cuckoo", "seraph-cuckoo-web"]


def _import_containers_router_with_stubs(monkeypatch):
    import importlib
    import sys
    import types

    # Stub backend.routers.dependencies & container_security so the FastAPI router
    # imports cleanly in unit-test environments without motor/pyjwt/docker-py installed.
    deps_mod = types.ModuleType("backend.routers.dependencies")
    deps_mod.get_current_user = lambda: {"username": "admin", "role": "admin"}
    deps_mod.check_permission = lambda perm: (lambda: {"username": "admin", "role": "admin"})
    deps_mod.get_db = lambda: None
    monkeypatch.setitem(sys.modules, "backend.routers.dependencies", deps_mod)

    cs_mod = types.ModuleType("container_security")
    cs_mod.container_security = SimpleNamespace(get_stats=lambda: {})
    cs_mod.ContainerSecurityManager = object
    monkeypatch.setitem(sys.modules, "container_security", cs_mod)

    sys.modules.pop("backend.routers.containers", None)
    return importlib.import_module("backend.routers.containers")


@pytest.mark.parametrize("locked_name", ["seraph-falco", "seraph-suricata"])
@pytest.mark.parametrize("action", ["start", "stop", "restart", "start_with_dependencies"])
def test_safety_locked_containers_refused_with_403_and_never_call_docker(locked_name, action, monkeypatch):
    from fastapi import HTTPException
    from backend.services.integration_containers import ContainerSafetyLockError, execute_container_action

    containers_router = _import_containers_router_with_stubs(monkeypatch)

    def forbidden_runner(args, timeout=15):
        raise AssertionError(f"Docker must NEVER be called for safety-locked container {locked_name}: {args}")

    with pytest.raises(ContainerSafetyLockError):
        execute_container_action(locked_name, action, runner=forbidden_runner)

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(
            containers_router.run_integration_container_action(
                locked_name,
                containers_router.ContainerActionRequest(action=action),
                current_user={"username": "admin", "role": "admin"},
            )
        )
    assert exc_info.value.status_code == 403
    assert "safety-locked" in str(exc_info.value.detail).lower()
