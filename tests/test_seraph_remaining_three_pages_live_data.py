"""Regression tests: /deception, /kernel-sensors and /osquery-fleet show live data only.

Covers the remaining three :3000 dashboard pages that still rendered hardcoded or
unlabelled demo numbers after PR #28.
"""
from __future__ import annotations

import sys
import types as _types
from pathlib import Path
from types import SimpleNamespace

import pytest

if "motor" not in sys.modules:
    try:
        import motor  # noqa: F401
    except ImportError:
        _motor = _types.ModuleType("motor")
        _motor_async = _types.ModuleType("motor.motor_asyncio")
        _motor_async.AsyncIOMotorClient = object
        sys.modules["motor"] = _motor
        sys.modules["motor.motor_asyncio"] = _motor_async

REPO_ROOT = Path(__file__).resolve().parent.parent
for p in (REPO_ROOT, REPO_ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

FRONTEND_PAGES = REPO_ROOT / "frontend" / "src" / "pages"


# ===========================================================================
# 1. /deception - Active Decoys live inventory
# ===========================================================================

class _FakeCursorList:
    def __init__(self, docs):
        self.docs = docs

    async def to_list(self, n):
        return list(self.docs)[:n]


class _FakeHoneypots:
    def __init__(self, docs):
        self.docs = docs

    def find(self, query=None, projection=None):
        return _FakeCursorList(self.docs)


@pytest.fixture
def deception_env(monkeypatch):
    from routers import deception
    from threat_response import AIDefenseEngine
    from honey_tokens import honey_token_manager
    from ransomware_protection import ransomware_protection

    monkeypatch.setattr(AIDefenseEngine, "deployed_decoys", {})
    monkeypatch.setattr(honey_token_manager, "tokens", {})
    monkeypatch.setattr(ransomware_protection.canary_manager, "canaries", {})
    db = SimpleNamespace(honeypots=_FakeHoneypots([]))
    monkeypatch.setattr(deception, "get_db", lambda: db)

    app = FastAPI()
    app.include_router(deception.router, prefix="/api/v1")
    app.dependency_overrides[deception.get_current_user] = lambda: {"id": "t", "role": "admin"}
    return SimpleNamespace(
        client=TestClient(app),
        engine=AIDefenseEngine,
        honey=honey_token_manager,
        canaries=ransomware_protection.canary_manager,
        db=db,
    )


def _by_key(payload):
    return {row["key"]: row for row in payload["decoys"]}


def test_deception_decoys_empty_inventory_reports_zero(deception_env):
    resp = deception_env.client.get("/api/v1/deception/decoys")
    assert resp.status_code == 200, resp.text[:300]
    data = resp.json()
    rows = _by_key(data)
    assert set(rows) == {"honey_credentials", "fake_endpoints", "canary_files", "dns_sinkholes"}
    for row in rows.values():
        assert row["count"] == 0
        assert row["triggered"] == 0
    assert data["total_decoys"] == 0
    assert data["total_hits"] == 0
    assert data["demo"] is False
    # The old hardcoded panel numbers must never be served.
    assert not any(row["count"] in (12, 8, 24, 4) for row in rows.values())


def test_deception_decoys_counts_real_sources(deception_env):
    from honey_tokens import HoneyToken, HoneyTokenType

    deception_env.engine.deployed_decoys["batch1"] = {
        "host_id": "h", "type": "credentials", "count": 2,
        "decoys": [
            {"type": "credentials", "triggered": True, "trigger_count": 3},
            {"type": "credentials", "triggered": False, "trigger_count": 0},
        ],
    }
    deception_env.engine.deployed_decoys["batch2"] = {
        "host_id": "h", "type": "endpoints", "count": 1,
        "decoys": [{"type": "endpoints", "triggered": False, "trigger_count": 0}],
    }

    def tok(tid, ttype, accesses, active=True):
        return HoneyToken(
            id=tid, name=tid, token_type=ttype, token_value="v", token_hash="h", description="", location="", created_by="t",
            created_at="2026-01-01T00:00:00Z", is_active=active, access_count=accesses,
        )

    deception_env.honey.tokens.update({
        "a": tok("a", HoneyTokenType.API_KEY, 2),
        "b": tok("b", HoneyTokenType.DNS_CANARY, 1),
        "c": tok("c", HoneyTokenType.PASSWORD, 5, active=False),
    })
    deception_env.canaries.canaries.update({
        "/c1": SimpleNamespace(status="active"),
        "/c2": SimpleNamespace(status="triggered"),
    })
    deception_env.db.honeypots.docs.extend([
        {"status": "active", "interactions": 4},
        {"status": "inactive", "interactions": 1},
    ])

    data = deception_env.client.get("/api/v1/deception/decoys").json()
    rows = _by_key(data)
    assert rows["honey_credentials"]["count"] == 3  # 2 deployed + 1 active api_key token
    assert rows["honey_credentials"]["triggered"] == 5  # 3 deploy hits + 2 token accesses
    assert rows["fake_endpoints"]["count"] == 2  # 1 deployed endpoint + 1 active honeypot
    assert rows["fake_endpoints"]["triggered"] == 5  # honeypot interactions
    assert rows["canary_files"]["count"] == 2
    assert rows["canary_files"]["triggered"] == 1
    assert rows["dns_sinkholes"]["count"] == 1  # dns_canary honey token
    assert rows["dns_sinkholes"]["triggered"] == 1
    assert data["total_decoys"] == 8


def test_deception_page_has_no_hardcoded_decoys_or_demo_fallback():
    src = (FRONTEND_PAGES / "DeceptionPage.jsx").read_text(encoding="utf-8")
    assert "loadDemoData" not in src
    assert "count: 12, triggered: 3" not in src
    assert "APT-Recon-2026-A" not in src
    assert "/v1/deception/decoys" in src


# ===========================================================================
# 2. /kernel-sensors - High Risk Syscalls from live telemetry
# ===========================================================================

class _FakeKernelManager:
    def __init__(self, by_type, events):
        self.by_type = by_type
        self.events = events

    def get_stats(self):
        return {
            "platform": "linux",
            "kernel_version": "test",
            "ebpf_available": False,
            "events_total": sum(self.by_type.values()),
            "events_by_type": dict(self.by_type),
            "events_dropped": 0,
            "errors": 0,
            "start_time": None,
            "sensors": {},
        }

    def get_recent_events(self, count=100, event_type=None):
        return list(self.events)[-count:]


@pytest.fixture
def kernel_client(monkeypatch):
    from routers import kernel_sensors
    holder = {}

    def factory():
        app = FastAPI()
        app.include_router(kernel_sensors.router)
        return TestClient(app)

    def use(manager):
        monkeypatch.setattr(kernel_sensors, "get_kernel_sensor_manager", lambda: manager)
        holder["client"] = factory()
        return holder["client"]

    return use


def test_kernel_high_risk_syscalls_zero_when_no_events(kernel_client):
    client = kernel_client(_FakeKernelManager({}, []))
    resp = client.get("/api/v1/kernel/sensors/stats")
    assert resp.status_code == 200, resp.text[:300]
    data = resp.json()
    assert data["events_total"] == 0
    assert data["high_risk_syscalls"] == {
        "ptrace": 0, "mprotect": 0, "execve": 0, "init_module": 0, "memfd_create": 0,
    }


def test_kernel_high_risk_syscalls_counted_from_live_telemetry(kernel_client):
    events = [
        SimpleNamespace(event_type="syscall_enter", data={"syscall": "memfd_create"}, comm="python3"),
        SimpleNamespace(event_type="syscall_exit", data={}, comm="memfd_create"),
        SimpleNamespace(event_type="syscall_enter", data={"syscall": "openat"}, comm="bash"),
        SimpleNamespace(event_type=SimpleNamespace(value="mem_ptrace"), data={}, comm="gdb"),
    ]
    by_type = {"mem_ptrace": 4, "mem_mprotect": 2, "process_exec": 9, "mod_load": 1, "file_open": 50}
    client = kernel_client(_FakeKernelManager(by_type, events))
    data = client.get("/api/v1/kernel/sensors/stats").json()
    assert data["high_risk_syscalls"] == {
        "ptrace": 4, "mprotect": 2, "execve": 9, "init_module": 1, "memfd_create": 2,
    }
    assert data["high_risk_syscalls_source"] == "kernel_sensor_telemetry"


def test_kernel_high_risk_syscalls_falls_back_to_buffer_scan(kernel_client):
    events = [
        {"event_type": "process_exec"},
        {"event_type": "process_exec"},
        {"event_type": "mem_mprotect"},
    ]
    client = kernel_client(_FakeKernelManager({}, events))
    data = client.get("/api/v1/kernel/sensors/stats").json()
    assert data["high_risk_syscalls"]["execve"] == 2
    assert data["high_risk_syscalls"]["mprotect"] == 1


def test_kernel_page_has_no_hardcoded_syscall_counts_or_demo_fallback():
    src = (FRONTEND_PAGES / "KernelSensorsPage.jsx").read_text(encoding="utf-8")
    assert "loadDemoData" not in src
    assert "count: 45" not in src
    assert "count: 12 }" not in src
    assert "high_risk_syscalls" in src


# ===========================================================================
# 3. /osquery-fleet - truthful Fleet status, demo opt-in only
# ===========================================================================

DEMO_HOSTNAMES = {"WS-ADMIN-01", "SRV-DB-01", "WS-DEV-05"}


def _fleet(monkeypatch, tmp_path, **env):
    import osquery_fleet as mod
    for key in ("FLEET_BASE_URL", "FLEET_API_TOKEN", "OSQUERY_DEMO_MODE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OSQUERY_RESULTS_LOG", str(tmp_path / "missing.results.log"))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return mod.OsqueryFleetIntegration()


def test_osquery_defaults_to_live_only_when_fleet_unconfigured(monkeypatch, tmp_path):
    fleet = _fleet(monkeypatch, tmp_path, FLEET_BASE_URL="http://fleet:8080")
    status = fleet.get_status()
    assert status["fleet"]["configured"] is False
    assert status["fleet"]["reachable"] is False
    assert status["demo_mode"] is False
    hosts = fleet.list_hosts()
    assert hosts["count"] == 0
    assert hosts["hosts"] == []
    assert hosts["demo_mode"] is False


@pytest.mark.parametrize("value", ["false", "0", "no", ""])
def test_osquery_demo_flag_false_never_simulates(monkeypatch, tmp_path, value):
    fleet = _fleet(monkeypatch, tmp_path, OSQUERY_DEMO_MODE=value)
    assert fleet.get_status()["demo_mode"] is False
    assert fleet.list_hosts()["hosts"] == []


def test_osquery_explicit_demo_is_labelled_and_not_configured(monkeypatch, tmp_path):
    fleet = _fleet(monkeypatch, tmp_path, FLEET_BASE_URL="http://fleet:8080", OSQUERY_DEMO_MODE="true")
    status = fleet.get_status()
    assert status["demo_mode"] is True
    assert status["fleet"]["configured"] is False
    assert status["fleet"]["reachable"] is False
    assert status["data_source"] == "demo"
    hosts = fleet.list_hosts()
    assert hosts["demo_mode"] is True
    assert {h["hostname"] for h in hosts["hosts"]} == DEMO_HOSTNAMES
    assert all(h.get("demo") is True for h in hosts["hosts"])


def test_osquery_live_results_log_hosts_used_when_unconfigured(monkeypatch, tmp_path):
    log = tmp_path / "osqueryd.results.log"
    log.write_text('{"hostIdentifier": "real-host-1", "name": "q", "calendarTime": "2026-12-23T10:00:00Z"}\n')
    import osquery_fleet as mod
    for key in ("FLEET_BASE_URL", "FLEET_API_TOKEN", "OSQUERY_DEMO_MODE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OSQUERY_RESULTS_LOG", str(log))
    fleet = mod.OsqueryFleetIntegration()
    hosts = fleet.list_hosts()
    assert [h["hostname"] for h in hosts["hosts"]] == ["real-host-1"]
    assert hosts["data_source"] == "osquery_results_log"


def test_osquery_configured_fleet_reports_real_reachability(monkeypatch, tmp_path):
    import osquery_fleet as mod
    fleet = _fleet(
        monkeypatch, tmp_path,
        FLEET_BASE_URL="http://fleet:8080", FLEET_API_TOKEN="unit-test-token", OSQUERY_DEMO_MODE="true",
    )
    monkeypatch.setattr(mod.requests, "get", lambda *a, **k: SimpleNamespace(status_code=200, json=lambda: {"hosts": [{"id": 7, "hostname": "live-fleet-host"}]}))
    status = fleet.get_status()
    assert status["fleet"]["configured"] is True
    assert status["fleet"]["reachable"] is True
    assert status["demo_mode"] is False  # real Fleet configured: demo data never served
    hosts = fleet.list_hosts()
    assert [h["hostname"] for h in hosts["hosts"]] == ["live-fleet-host"]
    assert hosts["demo_mode"] is False

    monkeypatch.setattr(mod.requests, "get", lambda *a, **k: SimpleNamespace(status_code=503, text="down", json=lambda: {}))
    status = fleet.get_status()
    assert status["fleet"]["configured"] is True
    assert status["fleet"]["reachable"] is False


def test_osquery_api_endpoints_live_only(monkeypatch, tmp_path):
    from routers import osquery as osquery_router
    from routers.dependencies import get_current_user
    fleet = _fleet(monkeypatch, tmp_path, FLEET_BASE_URL="http://fleet:8080")
    monkeypatch.setattr(osquery_router, "osquery_fleet", fleet)
    app = FastAPI()
    app.include_router(osquery_router.router, prefix="/api")
    app.dependency_overrides[get_current_user] = lambda: {"id": "t", "role": "admin"}
    client = TestClient(app)
    status = client.get("/api/osquery/status").json()
    assert status["fleet"]["configured"] is False and status["fleet"]["reachable"] is False
    hosts = client.get("/api/osquery/hosts?limit=25").json()
    assert hosts["count"] == 0


def test_osquery_demo_mode_defaults_off_in_repo_config():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "OSQUERY_DEMO_MODE=${OSQUERY_DEMO_MODE:-false}" in compose
    assert "OSQUERY_DEMO_MODE=${OSQUERY_DEMO_MODE:-true}" not in compose
    env = (REPO_ROOT / ".env").read_text(encoding="utf-8")
    assert "\nOSQUERY_DEMO_MODE=false\n" in env


def test_osquery_page_labels_demo_and_not_configured():
    src = (FRONTEND_PAGES / "OsqueryFleetPage.jsx").read_text(encoding="utf-8")
    assert "Not Configured" in src
    assert "DEMO MODE" in src
    assert "status?.demo_mode" in src
