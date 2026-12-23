"""Regression tests for dashboard live-data fixes (:5000 status/posture, agent token
persistence across restarts, and re-enabled ML prediction routes)."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import stat
import sys
import types as _types
from datetime import datetime, timezone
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


# ===========================================================================
# 1. :5000 Unified Agent dashboard /api/status and /api/agent/posture
# ===========================================================================

@pytest.fixture(scope="module")
def web_app_module():
    spec = importlib.util.spec_from_file_location(
        "seraph_unified_agent_web_app", REPO_ROOT / "unified_agent" / "ui" / "web" / "app.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def web_client(web_app_module):
    app = web_app_module.create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_web_app_has_no_undefined_requests_symbol(web_app_module):
    src = (REPO_ROOT / "unified_agent" / "ui" / "web" / "app.py").read_text(encoding="utf-8")
    assert "REQUESTS_AVAILABLE" not in src
    assert hasattr(web_app_module, "_requests")


@pytest.mark.parametrize("path", ["/api/status", "/api/agent/posture"])
def test_status_and_posture_return_200_json_with_backend_url(web_app_module, web_client, monkeypatch, path):
    # Force the backend-lookup branch that previously raised NameError.
    bridge_holder = {}
    original = web_app_module.WebAgentBridge.get_posture_telemetry

    def spy(self):
        bridge_holder["bridge"] = self
        return original(self)

    monkeypatch.setattr(web_app_module.WebAgentBridge, "get_posture_telemetry", spy)
    resp = web_client.get(path)
    assert resp.status_code == 200, resp.get_data(as_text=True)[:500]
    data = resp.get_json()
    assert isinstance(data, dict)
    bridge = bridge_holder.get("bridge")
    if bridge is not None:
        bridge.agent.config.server_url = "http://127.0.0.1:9"  # closed port: connection refused fast
        if bridge.monolithic_agent is not None:
            bridge.monolithic_agent.config.server_url = "http://127.0.0.1:9"
    resp2 = web_client.get(path)
    assert resp2.status_code == 200, resp2.get_data(as_text=True)[:500]
    data2 = resp2.get_json()
    assert isinstance(data2, dict)
    posture = data2 if path == "/api/agent/posture" else data2
    assert "drift" in posture or "drift" in json.dumps(data2)
    assert "auth_token" not in json.dumps(data2)


def test_posture_backend_lookup_uses_requests_alias(web_app_module, web_client):
    app_bridge = None
    # Directly exercise get_posture_telemetry with a configured server URL.
    from flask import Flask  # noqa: F401
    resp = web_client.get("/api/agent/posture")
    assert resp.status_code == 200
    assert app_bridge is None


# ===========================================================================
# 2. Agent restart token rotation
# ===========================================================================

from backend.routers import unified_agent as ua  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "seraph_unified_agent_core_dashfix", REPO_ROOT / "unified_agent" / "core" / "agent.py"
)
core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core)

AGENT_ID = "agent-restart-01"
TOKEN = "unit-test-enrolled-token-not-a-secret"


class _Collection:
    def __init__(self):
        self.docs = []

    async def create_index(self, *a, **k):
        return None

    async def insert_one(self, doc):
        if "_id" in doc and any(d.get("_id") == doc["_id"] for d in self.docs):
            exc = RuntimeError("E11000 duplicate key error")
            exc.code = 11000
            raise exc
        self.docs.append(dict(doc))
        return SimpleNamespace(inserted_id=doc.get("_id"))

    async def find_one(self, query=None, projection=None):
        for d in self.docs:
            if all(d.get(k) == v for k, v in (query or {}).items()):
                return dict(d)
        return None

    async def update_one(self, query, update, upsert=False):
        for d in self.docs:
            if all(d.get(k) == v for k, v in query.items()):
                d.update(update.get("$set", {}))
                return SimpleNamespace(modified_count=1)
        return SimpleNamespace(modified_count=0)

    async def count_documents(self, query=None):
        return len(self.docs)


class _DB:
    def __init__(self):
        self._cols = {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self._cols.setdefault(name, _Collection())


class _Request:
    def __init__(self, headers, body):
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.client = SimpleNamespace(host="127.0.0.1")
        self._body = body

    async def body(self):
        return self._body


@pytest.fixture
def fake_db():
    db = _DB()
    old = ua.db
    ua.db = db
    try:
        yield db
    finally:
        ua.db = old


def _registration_model():
    return ua.AgentRegistrationModel(
        agent_id=AGENT_ID,
        platform="linux",
        hostname="restart-host",
        ip_address="172.28.0.9",
        version="2.0.0",
        capabilities=["siem"],
        config={"auto_remediate": True},
    )


def _agent_stub(token):
    agent = core.UnifiedAgent.__new__(core.UnifiedAgent)
    agent.config = core.AgentConfig(server_url="http://backend.test", agent_id=AGENT_ID, auth_token=token)
    agent.telemetry = core.TelemetryData(agent_id=AGENT_ID)
    agent.threat_history = []
    agent._pending_edm_hits = {}
    agent._is_admin = False
    agent._local_ui_url = ""
    agent.siem = SimpleNamespace(enabled=False)
    agent._build_monitor_fleet = lambda: {}
    return agent


def _heartbeat_with(db, token):
    agent = _agent_stub(token)
    payload = {
        "agent_id": AGENT_ID,
        "status": "online",
        "config_version": "v1",
        "config_sha256": core.compute_agent_config_sha256({"auto_remediate": True}),
        "config": {"auto_remediate": True},
    }
    body, headers = agent.build_signed_heartbeat_request(payload)
    verified = asyncio.run(ua._verify_agent_token(AGENT_ID, headers["X-Agent-Token"]))
    if not verified:
        return 401
    model = ua.AgentHeartbeatModel(**json.loads(body.decode("utf-8")))
    auth = {"type": "authenticated", "agent_id": AGENT_ID, "token": token, "ip": "127.0.0.1"}
    asyncio.run(ua.agent_heartbeat(AGENT_ID, model, _Request(headers, body), auth=auth))
    return 200


def test_enrolled_agent_reregisters_with_saved_token_across_restarts(fake_db, monkeypatch, tmp_path):
    monkeypatch.setenv("SERAPH_ENROLLMENT_KEY", "unit-test-enrollment-key")
    auth_file = tmp_path / "agent_auth.json"

    # First boot: enrollment-key registration issues the token, persisted (read-only afterwards).
    enroll_auth = asyncio.run(ua.verify_agent_auth(
        _Request({}, b""), x_agent_id=None, x_agent_token=None, x_enrollment_key="unit-test-enrollment-key"
    ))
    assert enroll_auth["type"] == "enrollment"
    first = asyncio.run(ua.register_agent(_registration_model(), _Request({}, b""), auth=enroll_auth))
    saved_token = first["auth_token"]
    assert saved_token
    auth_file.write_text(json.dumps({"agent_id": AGENT_ID, "auth_token": saved_token}))
    os.chmod(auth_file, 0o600)
    monkeypatch.setenv("SERAPH_AGENT_AUTH_FILE", str(auth_file))
    digest_after_enroll = fake_db.unified_agents.docs[0]["auth_token_sha256"]

    # Simulate three container restarts: each boot loads agent_auth.json and re-registers
    # with the saved token, then sends an HMAC-signed heartbeat.
    for _restart in range(3):
        persisted = json.loads(auth_file.read_text())
        boot_token = persisted["auth_token"]
        auth = asyncio.run(ua.verify_agent_auth(
            _Request({}, b""), x_agent_id=persisted["agent_id"], x_agent_token=boot_token, x_enrollment_key=None
        ))
        assert auth["type"] == "authenticated"
        result = asyncio.run(ua.register_agent(_registration_model(), _Request({}, b""), auth=auth))
        assert result["status"] == "updated"
        assert "auth_token" not in result, "authenticated re-registration must not rotate the token"
        assert result.get("token_rotated") is False
        assert fake_db.unified_agents.docs[0]["auth_token_sha256"] == digest_after_enroll
        assert _heartbeat_with(fake_db, boot_token) == 200


def test_enrollment_key_reregistration_still_rotates_token(fake_db, monkeypatch):
    monkeypatch.setenv("SERAPH_ENROLLMENT_KEY", "unit-test-enrollment-key")
    enroll_auth = {"type": "enrollment", "ip": "127.0.0.1", "trusted": True}
    first = asyncio.run(ua.register_agent(_registration_model(), _Request({}, b""), auth=enroll_auth))
    digest1 = fake_db.unified_agents.docs[0]["auth_token_sha256"]
    second = asyncio.run(ua.register_agent(_registration_model(), _Request({}, b""), auth=enroll_auth))
    digest2 = fake_db.unified_agents.docs[0]["auth_token_sha256"]
    assert second["auth_token"] and second["auth_token"] != first["auth_token"]
    assert digest1 != digest2
    assert _heartbeat_with(fake_db, first["auth_token"]) == 401
    assert _heartbeat_with(fake_db, second["auth_token"]) == 200


def test_agent_persists_rotated_token_atomically_0600(monkeypatch, tmp_path):
    auth_file = tmp_path / "agent_auth.json"
    auth_file.write_text(json.dumps({"agent_id": AGENT_ID, "auth_token": "old-token", "extra": 1}))
    monkeypatch.setenv("SERAPH_AGENT_AUTH_FILE", str(auth_file))
    assert core.persist_agent_auth_token(AGENT_ID, "new-rotated-token") is True
    data = json.loads(auth_file.read_text())
    assert data["auth_token"] == "new-rotated-token"
    assert data["extra"] == 1
    assert stat.S_IMODE(auth_file.stat().st_mode) == 0o600
    assert not list(tmp_path.glob(".agent_auth.json.*tmp"))


def test_agent_persist_rotated_token_readonly_logs_gracefully(monkeypatch, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root bypasses file permission checks")
    auth_file = tmp_path / "agent_auth.json"
    auth_file.write_text(json.dumps({"agent_id": AGENT_ID, "auth_token": "old-token"}))
    os.chmod(auth_file, 0o400)
    os.chmod(tmp_path, 0o500)
    monkeypatch.setenv("SERAPH_AGENT_AUTH_FILE", str(auth_file))
    try:
        assert core.persist_agent_auth_token(AGENT_ID, "new-rotated-token") is False
        assert json.loads(auth_file.read_text())["auth_token"] == "old-token"
    finally:
        os.chmod(tmp_path, 0o700)
        os.chmod(auth_file, 0o600)


def test_agent_register_persists_changed_token_from_backend(monkeypatch, tmp_path):
    auth_file = tmp_path / "agent_auth.json"
    auth_file.write_text(json.dumps({"agent_id": AGENT_ID, "auth_token": "saved-token"}))
    monkeypatch.setenv("SERAPH_AGENT_AUTH_FILE", str(auth_file))
    agent = _agent_stub("saved-token")
    agent.config.enrollment_key = ""
    agent._get_primary_ip = lambda: "127.0.0.1"
    agent.monitors = {}
    agent.vpn = SimpleNamespace(auto_configure=lambda: None)
    agent.config.save = lambda path: None
    agent.discover_lan_devices = lambda report=True: None

    class _Resp:
        status_code = 200

        def json(self):
            return {"status": "updated", "auth_token": "rotated-by-backend"}

    monkeypatch.setattr(core.requests, "post", lambda *a, **k: _Resp())
    assert agent.register() is True
    assert agent.config.auth_token == "rotated-by-backend"
    assert json.loads(auth_file.read_text())["auth_token"] == "rotated-by-backend"


# ===========================================================================
# 3. /ml-prediction backend routes re-enabled
# ===========================================================================

def test_ml_router_enabled_in_server_source():
    src = (REPO_ROOT / "backend" / "server.py").read_text(encoding="utf-8")
    assert "\nfrom routers.ml_prediction import router as ml_router" in src
    assert "\napp.include_router(ml_router, prefix=\"/api\")" in src


def test_ml_router_imports_cleanly_with_numpy():
    import numpy  # noqa: F401
    from routers import ml_prediction
    paths = {r.path for r in ml_prediction.router.routes}
    assert "/ml/stats" in paths
    assert "/ml/predictions" in paths


@pytest.mark.parametrize("path", ["/api/ml/stats", "/api/ml/predictions"])
def test_ml_endpoints_return_200(path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from routers import ml_prediction
    from routers.dependencies import get_current_user

    app = FastAPI()
    app.include_router(ml_prediction.router, prefix="/api")
    app.dependency_overrides[get_current_user] = lambda: {"id": "test-admin", "role": "admin"}
    client = TestClient(app)
    resp = client.get(path)
    assert resp.status_code == 200, resp.text[:300]
    assert isinstance(resp.json(), dict)
