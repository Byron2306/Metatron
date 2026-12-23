"""Q117B native signed heartbeat interoperability + Q119 truthful five-state drift reporting."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import time
import types as _types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

# Lightweight stubs when running outside the Docker backend venv
if "motor" not in sys.modules:
    try:
        import motor  # noqa: F401
    except ImportError:
        _motor = _types.ModuleType("motor")
        _motor_async = _types.ModuleType("motor.motor_asyncio")
        _motor_async.AsyncIOMotorClient = object
        sys.modules["motor"] = _motor
        sys.modules["motor.motor_asyncio"] = _motor_async
if "bcrypt" not in sys.modules:
    try:
        import bcrypt  # noqa: F401
    except ImportError:
        _bcrypt = _types.ModuleType("bcrypt")
        _bcrypt.hashpw = lambda p, s: p
        _bcrypt.gensalt = lambda: b"salt"
        _bcrypt.checkpw = lambda p, h: p == h
        sys.modules["bcrypt"] = _bcrypt
if "jwt" not in sys.modules:
    try:
        import jwt  # noqa: F401
    except ImportError:
        _jwt = _types.ModuleType("jwt")
        _jwt.encode = lambda *a, **kw: "stub"
        _jwt.decode = lambda *a, **kw: {}
        _jwt.ExpiredSignatureError = Exception
        _jwt.InvalidTokenError = Exception
        sys.modules["jwt"] = _jwt

REPO_ROOT = Path(__file__).resolve().parent.parent
for p in (REPO_ROOT, REPO_ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from backend.routers import unified_agent as ua  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "seraph_unified_agent_core", REPO_ROOT / "unified_agent" / "core" / "agent.py"
)
core = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core)

AGENT_ID = "agent-q117b"
TOKEN = "unit-test-agent-token-not-a-secret"


# ---------------------------------------------------------------- fakes
class _Cursor:
    def __init__(self, docs):
        self._docs = docs

    async def to_list(self, length=None):
        return [dict(d) for d in (self._docs[:length] if length is not None else self._docs)]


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
                out = dict(d)
                if projection and projection.get("_id") == 0:
                    out.pop("_id", None)
                return out
        return None

    def find(self, query=None, projection=None):
        return _Cursor([d for d in self.docs if all(d.get(k) == v for k, v in (query or {}).items())])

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


def _agent_stub():
    """Build a UnifiedAgent without running its heavy constructor."""
    agent = core.UnifiedAgent.__new__(core.UnifiedAgent)
    agent.config = core.AgentConfig(server_url="http://backend.test", agent_id=AGENT_ID, auth_token=TOKEN)
    agent.telemetry = core.TelemetryData(agent_id=AGENT_ID)
    agent.threat_history = []
    agent._pending_edm_hits = {}
    agent._is_admin = False
    agent._local_ui_url = ""
    agent.siem = SimpleNamespace(enabled=False)
    agent._build_monitor_fleet = lambda: {}
    return agent


def _seed_agent(db, **extra):
    doc = {
        "agent_id": AGENT_ID,
        "hostname": "host-q117b",
        "auth_token_sha256": ua._agent_token_digest(TOKEN),
        "config": {"auto_remediate": True, "is_admin": False},
        "expected_config_version": "v1",
        "expected_config_sha256": None,
        "expected_config": {"auto_remediate": True, "is_admin": False},
        "drift_detected": False,
        "heartbeat_received": False,
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "last_heartbeat": datetime.now(timezone.utc).isoformat(),
    }
    doc.update(extra)
    db.unified_agents.docs.append(doc)
    return doc


def _auth():
    return {"type": "authenticated", "agent_id": AGENT_ID, "token": TOKEN, "ip": "127.0.0.1"}


def _signed_request_from_agent(payload=None):
    agent = _agent_stub()
    if payload is None:
        payload = {
            "agent_id": AGENT_ID,
            "status": "online",
            "config_version": "v1",
            "config_sha256": core.compute_agent_config_sha256({"auto_remediate": True, "is_admin": False}),
            "config": {"auto_remediate": True, "is_admin": False},
        }
    body, headers = agent.build_signed_heartbeat_request(payload)
    return body, headers


def _post(db, body, headers, model_body=None):
    payload = json.loads((model_body if model_body is not None else body).decode("utf-8"))
    model = ua.AgentHeartbeatModel(**payload)
    return asyncio.run(ua.agent_heartbeat(AGENT_ID, model, _Request(headers, body), auth=_auth()))


# ---------------------------------------------------------------- Q117B
def test_agent_signature_matches_backend_signer_exactly():
    body = core.serialize_heartbeat_body({"agent_id": AGENT_ID, "status": "online"})
    ts, nonce = "1798000000", "abcdefghijklmnop"
    assert core.compute_heartbeat_signature(AGENT_ID, ts, nonce, body, TOKEN) == \
        ua._sign_agent_heartbeat_payload(AGENT_ID, ts, nonce, body, TOKEN)


def test_signed_heartbeat_from_agent_is_accepted_and_updates_record(fake_db):
    _seed_agent(fake_db)
    body, headers = _signed_request_from_agent()
    assert headers["X-Agent-Id"] == AGENT_ID
    assert headers["X-Agent-Token"] == TOKEN
    for h in ("X-Agent-Signature", "X-Agent-Timestamp", "X-Agent-Nonce"):
        assert headers.get(h), h
    result = _post(fake_db, body, headers)
    assert result is not None
    rec = fake_db.unified_agents.docs[0]
    assert rec["heartbeat_received"] is True
    assert rec["heartbeat_count"] == 1
    assert rec["heartbeat_reported_at"]
    assert rec["config_measurement_reported"] is True
    assert rec["drift_comparison_verified"] is True
    assert rec["drift_detected"] is False


def test_agent_built_payload_carries_config_measurement():
    agent = _agent_stub()
    payload = agent.build_heartbeat_payload()
    assert payload["config_sha256"] == core.compute_agent_config_sha256(agent._registered_config_snapshot())
    assert isinstance(payload["config"], dict)
    body, headers = agent.build_signed_heartbeat_request(payload)
    assert body == core.serialize_heartbeat_body(payload)
    assert "X-Agent-Signature" in headers


def test_unsigned_heartbeat_rejected_401(fake_db):
    _seed_agent(fake_db)
    body, headers = _signed_request_from_agent()
    unsigned = {k: v for k, v in headers.items() if k not in core.HEARTBEAT_SIGNATURE_HEADERS}
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, body, unsigned)
    assert exc.value.status_code == 401
    assert fake_db.unified_agents.docs[0].get("heartbeat_received") is False


def test_tampered_body_rejected_401(fake_db):
    _seed_agent(fake_db)
    body, headers = _signed_request_from_agent()
    tampered = body.replace(b'"online"', b'"offline"')
    assert tampered != body
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, tampered, headers)
    assert exc.value.status_code == 401


def test_bad_signature_rejected_401(fake_db):
    _seed_agent(fake_db)
    body, headers = _signed_request_from_agent()
    bad = dict(headers)
    bad["X-Agent-Signature"] = "0" * 64
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, body, bad)
    assert exc.value.status_code == 401


def test_wrong_token_signature_rejected_401(fake_db):
    _seed_agent(fake_db)
    body, _ = _signed_request_from_agent()
    headers = core.build_signed_heartbeat_headers(AGENT_ID, "some-other-token", body, {"X-Agent-Id": AGENT_ID})
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, body, headers)
    assert exc.value.status_code == 401


def test_replayed_nonce_rejected_409(fake_db):
    _seed_agent(fake_db)
    body, headers = _signed_request_from_agent()
    _post(fake_db, body, headers)
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, body, headers)
    assert exc.value.status_code == 409


@pytest.mark.parametrize("offset", [-3600, 3600])
def test_stale_timestamp_rejected_401(fake_db, offset):
    _seed_agent(fake_db)
    body, _ = _signed_request_from_agent()
    ts = str(int(time.time()) + offset)
    headers = core.build_signed_heartbeat_headers(AGENT_ID, TOKEN, body, {}, timestamp=ts)
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, body, headers)
    assert exc.value.status_code == 401


def test_invalid_timestamp_rejected_401(fake_db):
    _seed_agent(fake_db)
    body, _ = _signed_request_from_agent()
    headers = core.build_signed_heartbeat_headers(AGENT_ID, TOKEN, body, {}, timestamp="not-a-time")
    with pytest.raises(HTTPException) as exc:
        _post(fake_db, body, headers)
    assert exc.value.status_code == 401


def test_agent_without_token_sends_no_signature_headers():
    headers = core.build_signed_heartbeat_headers(AGENT_ID, "", b"{}", {})
    assert "X-Agent-Signature" not in headers


# ---------------------------------------------------------------- Q119
def _iso(delta_seconds=0):
    return (datetime.now(timezone.utc) - timedelta(seconds=delta_seconds)).isoformat()


def _drift(db):
    return asyncio.run(ua.get_agents_config_drift())


def test_drift_five_states_are_truthful(fake_db):
    docs = fake_db.unified_agents.docs
    # IN_SYNC: fresh, measured, verified, drift False
    docs.append({"agent_id": "in-sync", "heartbeat_received": True, "heartbeat_reported_at": _iso(10),
                 "config_measurement_reported": True, "drift_comparison_verified": True, "drift_detected": False,
                 "reported_config_sha256": "a" * 64})
    # DRIFTED: fresh, drift True
    docs.append({"agent_id": "drifted", "heartbeat_received": True, "heartbeat_reported_at": _iso(10),
                 "config_measurement_reported": True, "drift_comparison_verified": True, "drift_detected": True,
                 "drift_fields": ["config_sha256"]})
    # STALE: old heartbeat even though old drift_detected was False
    docs.append({"agent_id": "stale", "heartbeat_received": True, "heartbeat_reported_at": _iso(3600),
                 "config_measurement_reported": True, "drift_comparison_verified": True, "drift_detected": False})
    # UNKNOWN: fresh heartbeat, no measurement
    docs.append({"agent_id": "unknown-nomeasure", "heartbeat_received": True, "heartbeat_reported_at": _iso(5),
                 "config_measurement_reported": False, "drift_comparison_verified": False, "drift_detected": None})
    # UNKNOWN: fresh, drift_detected missing entirely
    docs.append({"agent_id": "unknown-missing-flag", "heartbeat_received": True, "heartbeat_reported_at": _iso(5),
                 "config_measurement_reported": True, "drift_comparison_verified": True})
    # UNKNOWN: fresh, drift False but comparison not verified
    docs.append({"agent_id": "unknown-unverified", "heartbeat_received": True, "heartbeat_reported_at": _iso(5),
                 "config_measurement_reported": True, "drift_comparison_verified": False, "drift_detected": False})
    # NEVER_REPORTED: registered, registration wrote last_heartbeat + drift False, but no heartbeat
    docs.append({"agent_id": "never", "heartbeat_received": False, "last_heartbeat": _iso(1), "drift_detected": False})
    # NEVER_REPORTED: no timestamps at all
    docs.append({"agent_id": "never-2"})
    # Legacy live record like the reviewed receipt: drift_detected False, fresh last_heartbeat, no measurement record
    docs.append({"agent_id": "legacy", "last_heartbeat": _iso(5), "drift_detected": False})

    out = _drift(fake_db)
    states = {a["agent_id"]: a["drift_state"] for a in out["agents"]}
    assert states == {
        "in-sync": "IN_SYNC",
        "drifted": "DRIFTED",
        "stale": "STALE",
        "unknown-nomeasure": "UNKNOWN",
        "unknown-missing-flag": "UNKNOWN",
        "unknown-unverified": "UNKNOWN",
        "never": "NEVER_REPORTED",
        "never-2": "NEVER_REPORTED",
        "legacy": "UNKNOWN",
    }
    assert out["total_agents"] == 9
    assert out["in_sync_count"] == 1
    assert out["drifted_count"] == 1
    assert out["stale_count"] == 1
    assert out["unknown_count"] == 4
    assert out["never_reported_count"] == 2
    assert out["stale_threshold_seconds"] == 300
    assert out["status_breakdown"] == {"IN_SYNC": 1, "DRIFTED": 1, "STALE": 1, "UNKNOWN": 4, "NEVER_REPORTED": 2}
    assert [a["agent_id"] for a in out["drifted_agents"]] == ["drifted"]
    assert sum(out["status_breakdown"].values()) == out["total_agents"]


def test_missing_or_stale_fields_never_inflate_in_sync(fake_db):
    docs = fake_db.unified_agents.docs
    docs.append({"agent_id": "a", "drift_detected": False})  # no heartbeat at all
    docs.append({"agent_id": "b", "last_heartbeat": _iso(5)})  # fresh legacy, no drift flag
    docs.append({"agent_id": "c", "last_heartbeat": _iso(99999), "drift_detected": False})  # stale legacy
    docs.append({"agent_id": "d", "heartbeat_reported_at": "garbage", "drift_detected": False})
    out = _drift(fake_db)
    assert out["in_sync_count"] == 0
    states = {a["agent_id"]: a["drift_state"] for a in out["agents"]}
    assert states["a"] == "NEVER_REPORTED"
    assert states["b"] == "UNKNOWN"
    assert states["c"] == "STALE"
    assert states["d"] == "NEVER_REPORTED"


def test_stale_threshold_is_configurable(fake_db, monkeypatch):
    fake_db.unified_agents.docs.append({
        "agent_id": "x", "heartbeat_received": True, "heartbeat_reported_at": _iso(120),
        "config_measurement_reported": True, "drift_comparison_verified": True, "drift_detected": False})
    monkeypatch.setenv("SERAPH_DRIFT_STALE_SECONDS", "60")
    out = _drift(fake_db)
    assert out["stale_threshold_seconds"] == 60
    assert out["stale_count"] == 1 and out["in_sync_count"] == 0
    monkeypatch.setenv("SERAPH_DRIFT_STALE_SECONDS", "600")
    out = _drift(fake_db)
    assert out["in_sync_count"] == 1 and out["stale_count"] == 0


def test_drift_endpoint_never_returns_token_digest(fake_db):
    _seed_agent(fake_db)
    out = _drift(fake_db)
    assert all("auth_token_sha256" not in a for a in out["agents"])


def test_heartbeat_without_measurement_is_unknown_not_in_sync(fake_db):
    _seed_agent(fake_db)
    body, headers = _signed_request_from_agent({"agent_id": AGENT_ID, "status": "online"})
    _post(fake_db, body, headers)
    rec = fake_db.unified_agents.docs[0]
    assert rec["config_measurement_reported"] is False
    assert rec["drift_detected"] is None
    out = _drift(fake_db)
    assert out["agents"][0]["drift_state"] == "UNKNOWN"
    assert out["in_sync_count"] == 0


def test_heartbeat_with_changed_config_is_drifted(fake_db):
    _seed_agent(fake_db)
    changed = {"auto_remediate": False, "is_admin": False}
    body, headers = _signed_request_from_agent({
        "agent_id": AGENT_ID, "status": "online",
        "config_sha256": core.compute_agent_config_sha256(changed), "config": changed})
    _post(fake_db, body, headers)
    out = _drift(fake_db)
    assert out["agents"][0]["drift_state"] == "DRIFTED"
    assert out["drifted_count"] == 1


def test_registered_agent_before_any_heartbeat_is_never_reported(fake_db):
    _seed_agent(fake_db)
    out = _drift(fake_db)
    assert out["agents"][0]["drift_state"] == "NEVER_REPORTED"
    assert out["never_reported_count"] == 1 and out["in_sync_count"] == 0


def test_drift_response_does_not_leak_tokens(fake_db):
    _seed_agent(fake_db)
    assert TOKEN not in json.dumps(_drift(fake_db), default=str)
