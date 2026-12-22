"""Comprehensive conformance tests for the 15 Seraph hardening fixes and 6 reference patterns."""
import asyncio
import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

# Lightweight optional stubs when running isolated unit tests outside the Docker backend venv
import types as _types
if "motor" not in sys.modules:
    try:
        import motor  # noqa: F401
    except ImportError:
        _motor = _types.ModuleType("motor")
        _motor_async = _types.ModuleType("motor.motor_asyncio")
        _motor_async.AsyncIOMotorClient = object
        sys.modules["motor"] = _motor
        sys.modules["motor.motor_asyncio"] = _motor_async
if "aiohttp" not in sys.modules:
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        sys.modules["aiohttp"] = _types.ModuleType("aiohttp")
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
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))


class _FakeCursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, *args, **kwargs):
        return self

    async def to_list(self, length=None):
        return list(self._docs[:length]) if length is not None else list(self._docs)


class _FakeCollection:
    def __init__(self, unique_id=True):
        self.docs = []
        self.unique_id = unique_id

    async def create_index(self, *args, **kwargs):
        return None

    async def insert_one(self, doc):
        d = dict(doc)
        if self.unique_id and "_id" in d:
            for existing in self.docs:
                if existing.get("_id") == d["_id"]:
                    exc = RuntimeError("E11000 duplicate key error")
                    exc.code = 11000
                    raise exc
        self.docs.append(d)
        return SimpleNamespace(inserted_id=d.get("_id"))

    def _match(self, doc, query):
        for k, v in (query or {}).items():
            if k == "$or":
                if not any(self._match(doc, sub) for sub in v):
                    return False
            elif isinstance(v, dict) and "$in" in v:
                val = self._get_nested(doc, k)
                if val not in v["$in"]:
                    return False
            else:
                if self._get_nested(doc, k) != v:
                    return False
        return True

    @staticmethod
    def _get_nested(doc, dotted):
        cur = doc
        for part in dotted.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur

    async def find_one(self, query=None, projection=None):
        for d in self.docs:
            if self._match(d, query):
                out = dict(d)
                if projection and projection.get("_id") == 0:
                    out.pop("_id", None)
                return out
        return None

    def find(self, query=None, projection=None):
        matched = []
        for d in self.docs:
            if self._match(d, query):
                out = dict(d)
                if projection:
                    for k, v in projection.items():
                        if v == 0:
                            out.pop(k, None)
                matched.append(out)
        return _FakeCursor(matched)

    async def update_one(self, query, update, upsert=False):
        for d in self.docs:
            if self._match(d, query):
                if "$set" in update:
                    d.update(update["$set"])
                if "$addToSet" in update:
                    for k, v in update["$addToSet"].items():
                        d.setdefault(k, [])
                        if v not in d[k]:
                            d[k].append(v)
                return SimpleNamespace(modified_count=1)
        if upsert:
            new_doc = dict(query)
            if "$set" in update:
                new_doc.update(update["$set"])
            self.docs.append(new_doc)
            return SimpleNamespace(modified_count=1)
        return SimpleNamespace(modified_count=0)


class _FakeDB:
    def __init__(self):
        self._cols = {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        if name not in self._cols:
            self._cols[name] = _FakeCollection()
        return self._cols[name]


class _FakeRequest:
    def __init__(self, headers=None, client_host="127.0.0.1", body=b"{}"):
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.client = SimpleNamespace(host=client_host)
        self._body = body

    async def body(self):
        return self._body


# PART A #1 + PART B #6
def test_agent_hashed_token_legacy_reenrollment_and_drift():
    from backend.routers import unified_agent as ua

    fake_db = _FakeDB()
    old_db = ua.db
    ua.db = fake_db
    try:
        assert "dev-agent-secret-change-in-production" not in Path("backend/routers/unified_agent.py").read_text(encoding="utf-8")
        raw_token = ua._generate_agent_token("agent-1")
        digest = ua._agent_token_digest(raw_token)
        assert digest == hashlib.sha256(raw_token.encode()).hexdigest()

        asyncio.run(fake_db.unified_agents.insert_one({"agent_id": "legacy-1"}))
        with pytest.raises(HTTPException) as exc:
            asyncio.run(ua._verify_agent_token("legacy-1", "some-old-token"))
        assert exc.value.status_code == 401
        assert exc.value.detail["error"] == "legacy_agent_reenrollment_required"

        asyncio.run(fake_db.unified_agents.insert_one({
            "agent_id": "agent-1",
            "auth_token_sha256": digest,
        }))
        ok = asyncio.run(ua._verify_agent_token("agent-1", raw_token))
        assert ok is not None and ok["agent_id"] == "agent-1"
        assert asyncio.run(ua._verify_agent_token("agent-1", "wrong-token")) is None

        body = b"{\"agent_id\":\"agent-1\",\"status\":\"online\"}"
        ts = str(int(time.time()))
        nonce = "nonce_1234567890abcdef"
        sig = ua._sign_agent_heartbeat_payload("agent-1", ts, nonce, body, raw_token)
        req = _FakeRequest(
            headers={"X-Agent-Timestamp": ts, "X-Agent-Nonce": nonce, "X-Agent-Signature": sig},
            body=body,
        )
        asyncio.run(ua._verify_agent_heartbeat_signature(req, "agent-1", raw_token))
        with pytest.raises(HTTPException) as replay_exc:
            asyncio.run(ua._verify_agent_heartbeat_signature(req, "agent-1", raw_token))
        assert replay_exc.value.status_code == 409

        ws_closed = {}
        class _FakeWS:
            headers = {}
            query_params = {}
            async def close(self, code=1000, reason=""):
                ws_closed["code"] = code
                ws_closed["reason"] = reason
        asyncio.run(ua.websocket_agent_endpoint(_FakeWS(), "agent-1"))
        assert ws_closed["code"] == 4401

        drift = ua._evaluate_agent_config_drift(
            expected_version="v2",
            expected_sha256="aaa",
            expected_config={"interval": 30, "edr": True},
            reported_version="v1",
            reported_sha256="bbb",
            reported_config={"interval": 60, "edr": True},
        )
        assert drift["drift_detected"] is True
        assert "config_version" in drift["drift_fields"]
        assert "config_sha256" in drift["drift_fields"]
        assert "config.interval" in drift["drift_fields"]
    finally:
        ua.db = old_db


def test_desktop_agent_has_hmac_and_signed_cli_senders():
    desk_src = Path("unified_agent/ui/desktop/main.py").read_text(encoding="utf-8")
    core_src = Path("unified_agent/core/agent.py").read_text(encoding="utf-8")
    assert "\nimport hmac\n" in desk_src
    assert "X-Seraph-Sensor-Signature" in desk_src
    assert "X-Seraph-Sensor-Signature" in core_src


# PART A #2
def test_sensor_auth_signature_and_replay_protection(monkeypatch):
    from backend.services.sensor_auth import sign_sensor_headers, verify_sensor_request

    key = "k" * 40
    monkeypatch.setenv("SERAPH_SENSOR_KEYS", json.dumps({"sensor-hp-1": key}))
    db = _FakeDB()
    payload = {"honeypot_id": "sensor-hp-1", "source_ip": "198.51.100.10", "action": "login_attempt"}
    headers = sign_sensor_headers("sensor-hp-1", payload, key, config_version="oc-v2.4")
    req = _FakeRequest(headers=headers)

    meta = asyncio.run(verify_sensor_request(req, db, expected_sensor_id="sensor-hp-1", payload=payload))
    assert meta["sensor_id"] == "sensor-hp-1"
    assert meta["sensor_config_version"] == "oc-v2.4"

    with pytest.raises(HTTPException) as exc:
        asyncio.run(verify_sensor_request(req, db, expected_sensor_id="sensor-hp-1", payload=payload))
    assert exc.value.status_code == 409

    bad_req = _FakeRequest(headers=sign_sensor_headers("sensor-hp-1", payload, key))
    with pytest.raises(HTTPException) as bad_exc:
        asyncio.run(verify_sensor_request(bad_req, db, expected_sensor_id="sensor-hp-1", payload={**payload, "action": "tampered"}))
    assert bad_exc.value.status_code == 401


# PART A #3 & #4
def test_local_request_ignores_xff_and_private_ip():
    from backend.routers.dependencies import _is_local_request

    forged = _FakeRequest(headers={"x-forwarded-for": "127.0.0.1"}, client_host="203.0.113.9")
    assert _is_local_request(forged) is False
    private_peer = _FakeRequest(client_host="10.0.0.5")
    assert _is_local_request(private_peer) is False
    loopback = _FakeRequest(client_host="127.0.0.1")
    assert _is_local_request(loopback) is True


def test_auth_setup_uses_constant_time_and_password_check():
    src = Path("backend/routers/auth.py").read_text(encoding="utf-8")
    assert "hmac.compare_digest(x_setup_token, required_token)" in src
    assert 'verify_password(user_data.password, existing_user.get("password", ""))' in src


def test_gauntlet_magic_token_bypass_disabled_by_default(monkeypatch):
    from backend.services.runtime_environment import gauntlet_bypass_enabled

    monkeypatch.delenv("SERAPH_ALLOW_GAUNTLET_BYPASS", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "production")
    assert gauntlet_bypass_enabled() is False

    m_src = Path("backend/triune/metatron_ai.py").read_text(encoding="utf-8")
    assert "SOVEREIGN_GAUNTLET" not in m_src
    assert "CALIBRATION_GAUNTLET" not in m_src


# PART A #5 + PART B #1 & #2
def test_policy_engine_hardening_opa_and_opencanary_separation(monkeypatch):
    from backend.services.policy_engine import PolicyEngine, ApprovalTier

    pe = PolicyEngine()
    monkeypatch.delenv("SERAPH_OPA_URL", raising=False)

    assert pe.policy_version == "seraph-response-policy-v1.0.0"
    assert len(pe.policy_bundle_sha256) == 64

    assert pe.evaluate("op:a", "block_ip", ["1.2.3.4"], trust_state="trusted", evidence_confidence=1.5).permitted is False
    assert pe.evaluate("op:a", "block_ip", ["1.2.3.4"], trust_state="trusted", evidence_confidence=float("nan")).permitted is False
    assert pe.evaluate("op:a", "block_ip", [], trust_state="trusted", evidence_confidence=0.9).permitted is False
    assert pe.evaluate("op:a", "block_ip", ["   "], trust_state="trusted", evidence_confidence=0.9).permitted is False
    assert pe.evaluate("op:a", "block_ip", ["1.2.3.4"], trust_state="trusted", incident_mode="chaos").permitted is False

    d_norm = pe.evaluate("op:a", "block_ip", ["1.2.3.4"], trust_state="trusted", role="admin", evidence_confidence=0.9, incident_mode="normal")
    d_emerg = pe.evaluate("op:a", "block_ip", ["1.2.3.4"], trust_state="trusted", role="admin", evidence_confidence=0.9, incident_mode="emergency")
    assert d_norm.permitted is True
    assert d_emerg.permitted is True
    assert d_emerg.approval_tier == d_norm.approval_tier
    assert d_emerg.approval_tier in (ApprovalTier.REQUIRE_APPROVAL, ApprovalTier.TWO_PERSON)

    ok_self, msg_self = pe.approve(d_norm.decision_id, "op:a")
    assert ok_self is False and "own action" in msg_self.lower()

    d_exp = pe.evaluate("op:a", "block_ip", ["1.2.3.5"], trust_state="trusted", role="admin", evidence_confidence=0.9)
    pe.pending_approvals[d_exp.decision_id].timestamp = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    ok_exp, msg_exp = pe.approve(d_exp.decision_id, "op:b")
    assert ok_exp is False and "expired" in msg_exp.lower()

    d_dec_deny = pe.evaluate(
        "sensor:canary-1", "isolate_host", ["host-1"],
        trust_state="trusted", role="admin", evidence_confidence=0.95,
        signal_sources=["opencanary_honeypot"],
    )
    assert d_dec_deny.permitted is False
    assert "deception-only" in (d_dec_deny.denial_reason or "").lower()

    d_dec_corr = pe.evaluate(
        "sensor:canary-1", "isolate_host", ["host-1"],
        trust_state="trusted", role="admin", evidence_confidence=0.95,
        signal_sources=["opencanary_honeypot"], corroborated=True,
    )
    assert d_dec_corr.permitted is True
    assert d_dec_corr.approval_tier == ApprovalTier.TWO_PERSON

    d_opa_fail = pe.evaluate(
        "op:a", "block_ip", ["1.2.3.6"],
        trust_state="trusted", role="admin", evidence_confidence=0.9,
        opa_url="http://127.0.0.1:1/v1/data/seraph/allow",
    )
    assert d_opa_fail.permitted is False
    assert "fail-closed" in (d_opa_fail.denial_reason or "").lower()

    ok_no_db, _ = asyncio.run(pe.require_persisted_approval(None, d_norm.decision_id, "block_ip"))
    assert ok_no_db is False
    fake_db = _FakeDB()
    asyncio.run(pe.persist_decision(fake_db, d_norm))
    ok_app, _ = asyncio.run(pe.approve_persisted(fake_db, d_norm.decision_id, "op:reviewer"))
    assert ok_app is True
    ok_verified, _ = asyncio.run(pe.require_persisted_approval(fake_db, d_norm.decision_id, "block_ip"))
    assert ok_verified is True


# PART A #6, #7, #8, #9
def test_integration_defaults_deception_correlation_aatl_and_honeytokens():
    ri_src = Path("backend/routers/integrations.py").read_text(encoding="utf-8")
    im_src = Path("backend/integrations_manager.py").read_text(encoding="utf-8")
    assert 'os.getenv("INTEGRATIONS_ALLOW_PUBLIC_READ", "0")' in ri_src
    assert 'os.getenv("INTEGRATIONS_ALLOW_ANY_AUTH_USER", "0")' in ri_src
    assert "integration-runtime-direct" not in im_src

    dec_src = Path("backend/routers/deception.py").read_text(encoding="utf-8")
    assert "apply_ai_trust_degradation" not in dec_src

    tc_src = Path("backend/threat_correlation.py").read_text(encoding="utf-8")
    assert '"advisory_only": True' in tc_src

    from backend.services.aatl import AutonomousAgentThreatLayer
    aatl = AutonomousAgentThreatLayer()
    trusted, _ = aatl._is_trusted_ai_source({"source": "cursor", "data": {"process_name": "claude", "user_agent": "vscode"}})
    assert trusted is False

    from backend.honey_tokens import HoneyTokenManager
    htm = HoneyTokenManager()
    if htm.tokens:
        tid = next(iter(htm.tokens))
        redacted = htm.get_token(tid)
        assert redacted is not None
        assert redacted["token_value"] != htm.tokens[tid].token_value


# PART A #10 + PART B #3
def test_mitre_pin_stix_ref_validation_and_tvr_hmac_signing(monkeypatch, tmp_path):
    from backend.mitre_catalog import load_mitre_catalog_totals, validate_stix_bundle_references
    from backend.evidence_bundle import EvidenceBundleManager

    totals = load_mitre_catalog_totals()
    assert totals["attack_release"] == "enterprise-attack-v16.1-catalog691"
    assert totals["source_digest_valid"] is True
    assert totals["release_pinned"] is True

    bundle = {
        "type": "bundle",
        "objects": [
            {"id": "attack-pattern--1", "type": "attack-pattern", "name": "Active"},
            {"id": "attack-pattern--old", "type": "attack-pattern", "revoked": True},
            {"id": "relationship--bad", "type": "relationship", "source_ref": "attack-pattern--1", "target_ref": "attack-pattern--old"},
        ],
    }
    res = validate_stix_bundle_references(bundle)
    assert res["skipped_revoked_or_deprecated"] == 1
    assert res["valid"] is False
    assert any(d["missing_ref"] == "attack-pattern--old" for d in res["dangling_references"])

    monkeypatch.setenv("TVR_SIGNING_KEY", "s" * 40)
    monkeypatch.setenv("ENVIRONMENT", "production")
    ebm = EvidenceBundleManager(tmp_path)
    tvr_dir = ebm.write_tvr("T1059", {"validation_id": "TVR-T1059-test", "score": 5})
    assert ebm.verify_tvr_bundle(tvr_dir)["valid"] is True
    loaded = ebm.load_latest_tvr("T1059")
    assert loaded is not None and loaded["evidence_integrity"]["valid"] is True

    (tvr_dir / "tvr.json").write_text('{"tampered": true}', encoding="utf-8")
    assert ebm.verify_tvr_bundle(tvr_dir)["valid"] is False
    assert ebm.load_latest_tvr("T1059") is None


# PART B #4
def test_soar_typed_idempotent_connectors_and_secret_redaction():
    from backend.services.soar_connectors import (
        BlockIPInput,
        ConnectorSpec,
        SOARConnectorRegistry,
        ScopedSecretResolver,
    )

    calls = {"count": 0}

    async def flaky_block_ip(validated_input: BlockIPInput, secret=None):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError(f"transient error with {secret.reveal()}")
        return {"blocked": validated_input.target, "debug_leak": secret.reveal()}

    resolver = ScopedSecretResolver({"firewall_block:api_key": "SUPER_SECRET_TOKEN_XYZ"})
    reg = SOARConnectorRegistry(secret_resolver=resolver)
    reg.register(ConnectorSpec(
        name="firewall_block",
        input_schema=BlockIPInput,
        handler=flaky_block_ip,
        timeout_seconds=2.0,
        max_retries=2,
        retry_backoff_seconds=0.01,
        secret_key="api_key",
    ))

    bad = asyncio.run(reg.execute("firewall_block", {"target": "", "duration_minutes": -5}))
    assert bad.success is False and bad.status == "validation_failed"

    r1 = asyncio.run(reg.execute("firewall_block", {"target": "198.51.100.5", "duration_minutes": 30}, idempotency_key="step-1"))
    assert r1.success is True
    assert r1.attempts == 2
    assert r1.idempotent_replay is False
    assert "SUPER_SECRET_TOKEN_XYZ" not in json.dumps(r1.model_dump())

    r2 = asyncio.run(reg.execute("firewall_block", {"target": "198.51.100.5", "duration_minutes": 30}, idempotency_key="step-1"))
    assert r2.success is True
    assert r2.idempotent_replay is True
    assert calls["count"] == 2


# PART B #5
def test_sensor_health_lineage_and_large_zeek_log(tmp_path):
    from backend.services.sensor_health import (
        build_event_to_alert_lineage,
        get_sensor_health_summary,
        read_zeek_log_safe,
    )

    db = _FakeDB()
    now = datetime.now(timezone.utc)
    asyncio.run(db.canonical_observations.insert_one({
        "observation_id": "obs-1",
        "source": "opencanary_honeypot",
        "event_type": "honeypot.login_attempt",
        "observed_at": (now - timedelta(seconds=30)).isoformat(),
        "evidence_digest": "deadbeef",
        "provenance": {"sensor_id": "hp-fresh", "sensor_config_version": "oc-v3"},
    }))
    asyncio.run(db.canonical_observations.insert_one({
        "observation_id": "obs-2",
        "source": "suricata",
        "event_type": "suricata.alert",
        "observed_at": (now - timedelta(seconds=900)).isoformat(),
        "evidence_digest": "cafebabe",
        "provenance": {"sensor_id": "suri-stale", "sensor_config_version": "suri-v1"},
    }))
    asyncio.run(db.unified_alerts.insert_one({
        "alert_id": "alert-99",
        "severity": "high",
        "message": "Correlated intrusion",
        "source_observation_ids": ["obs-1", "obs-2"],
    }))

    health = asyncio.run(get_sensor_health_summary(db, stale_after_seconds=300, expected_sensors=["zeek-missing"], now=now))
    assert health["summary"] == {"healthy": 1, "stale": 1, "missing": 1}

    lineage = asyncio.run(build_event_to_alert_lineage(db, alert_id="alert-99"))
    assert lineage["source_observation_ids"] == ["obs-1", "obs-2"]
    assert len(lineage["lineage"]["observations"]) == 2
    assert lineage["lineage"]["alert"]["alert_id"] == "alert-99"

    zeek_log = tmp_path / "conn.log"
    row_line = "1700000000.0\tC1234567890abcdef\t10.0.0.5\t54321\t198.51.100.1\t443\ttcp\t" + ("x" * 120) + "\n"
    with zeek_log.open("w", encoding="utf-8") as fh:
        fh.write("#separator \\x09\n")
        fh.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tpad\n")
        for _ in range(35000):
            fh.write(row_line)
    assert zeek_log.stat().st_size > 5 * 1024 * 1024
    parsed = read_zeek_log_safe(zeek_log, max_tail_bytes=1 * 1024 * 1024, max_rows=25)
    assert len(parsed) == 25
    assert parsed[-1]["id.orig_h"] == "10.0.0.5"
    assert parsed[-1]["proto"] == "tcp"


# PART A #11, #12, #13, #14, #15
def test_vns_validation_and_dns_label_boundary():
    from backend.services.vns import VirtualNetworkSensor

    vns = VirtualNetworkSensor()
    vns.canary_domains.add("canary.internal")
    with pytest.raises(ValueError):
        vns.record_flow("not-an-ip", "10.0.0.2", 1234, 80, "TCP")
    with pytest.raises(ValueError):
        vns.record_flow("10.0.0.1", "10.0.0.2", 70000, 80, "TCP")

    q_false = vns.record_dns_query("10.0.0.1", "notcanary.internal")
    assert not any("Canary" in t for t in q_false.threat_indicators)
    q_true = vns.record_dns_query("10.0.0.1", "sub.canary.internal")
    assert any("Canary" in t for t in q_true.threat_indicators)


def test_clamav_scan_path_confinement(tmp_path):
    from backend.integrations_manager import _validate_clamav_scan_path

    root = tmp_path / "clamav_stage"
    root.mkdir()
    ok_file = root / "sample.bin"
    ok_file.write_bytes(b"hello")
    assert _validate_clamav_scan_path(str(ok_file), root) == ok_file.resolve()

    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"nope")
    with pytest.raises(ValueError):
        _validate_clamav_scan_path(str(outside), root)

    sym = root / "link.bin"
    sym.symlink_to(outside)
    with pytest.raises(ValueError):
        _validate_clamav_scan_path(str(sym), root)


def test_threat_intel_staleness_and_valid_until_expiry():
    from backend.threat_intel import ThreatIntelFeed, ThreatIndicator

    feed = ThreatIntelFeed("test_feed")
    now = datetime.now(timezone.utc)
    feed.last_updated = now
    feed.indicators["ip"].add("203.0.113.55")
    feed.indicator_details["203.0.113.55"] = ThreatIndicator(
        ioc_type="ip",
        value="203.0.113.55",
        threat_level="high",
        source="test_feed",
        valid_until=(now + timedelta(hours=2)).isoformat(),
    )
    assert feed.check("ip", "203.0.113.55", now=now) is not None

    feed.indicator_details["203.0.113.55"].valid_until = (now - timedelta(minutes=1)).isoformat()
    assert feed.check("ip", "203.0.113.55", now=now) is None

    feed.indicator_details["203.0.113.55"].valid_until = (now + timedelta(hours=48)).isoformat()
    feed.last_updated = now - timedelta(hours=48)
    assert feed.is_stale(now=now) is True
    assert feed.check("ip", "203.0.113.55", now=now) is None


def test_fail_closed_vpn_agent_deploy_quarantine_and_compose():
    from backend.services.agent_deployment import AgentDeploymentService

    ads = AgentDeploymentService(db=None, api_url="http://127.0.0.1:8001")
    assert ads.default_credentials == {}

    vpn_src = Path("backend/vpn_integration.py").read_text(encoding="utf-8")
    assert "refusing placeholder key generation" in vpn_src

    q_src = Path("backend/quarantine.py").read_text(encoding="utf-8")
    assert '"unavailable"' in q_src

    dc_src = Path("docker-compose.yml").read_text(encoding="utf-8")
    assert ("TRIVY_ENABLED=$" + "{TRIVY_ENABLED:-false}") in dc_src
    assert ("FALCO_ENABLED=$" + "{FALCO_ENABLED:-false}") in dc_src
    assert "tail -n +6 | xargs -r rm -rf" in dc_src
    assert "suricata -T" in dc_src
