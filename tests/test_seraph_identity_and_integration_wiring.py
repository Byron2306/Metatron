"""Regression tests: Identity zero-data bug and live integration wiring fixes.

Covers the backend bugs found by the 23 Dec 2026 live gauntlet:
identity enumeration, docker posture ObjectId 500, sensor health provenance 500,
Elasticsearch env fallback, YARA default rules path + network_threats.yar,
Trivy reachability, Suricata/Falco read-only alert wiring, Presence, WireGuard
peers, and Deception blocked-IP / decoy-triggered counters.
"""
from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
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


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


# ===========================================================================
# 1. Identity
# ===========================================================================

class _Cursor:
    def __init__(self, docs):
        self.docs = docs

    def sort(self, *a, **k):
        return self

    async def to_list(self, n):
        return list(self.docs)[:n]


class _Coll:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    @staticmethod
    def _match(doc, query):
        for key, cond in (query or {}).items():
            if key == "$or":
                if not any(_Coll._match(doc, c) for c in cond):
                    return False
            elif isinstance(cond, dict):
                val = doc.get(key)
                if "$in" in cond:
                    vals = val if isinstance(val, list) else [val]
                    if not any(v in cond["$in"] for v in vals):
                        return False
                if "$nin" in cond and val in cond["$nin"]:
                    return False
                if "$exists" in cond and (key in doc) != bool(cond["$exists"]):
                    return False
            elif doc.get(key) != cond:
                return False
        return True

    async def count_documents(self, query=None):
        return sum(1 for d in self.docs if self._match(d, query))

    async def find_one(self, query=None, projection=None, sort=None):
        docs = [d for d in self.docs if self._match(d, query)]
        if sort:
            key, direction = sort[0]
            docs.sort(key=lambda d: d.get(key) or "", reverse=direction < 0)
        if not docs:
            return None
        doc = dict(docs[0])
        if projection and projection.get("_id") == 0:
            doc.pop("_id", None)
        return doc

    def find(self, query=None, projection=None):
        return _Cursor([dict(d) for d in self.docs if self._match(d, query)])

    async def insert_one(self, doc):
        doc["_id"] = f"id{len(self.docs)}"
        self.docs.append(doc)
        return SimpleNamespace(inserted_id=doc["_id"])


class _DB:
    def __init__(self, **colls):
        self._c = {k: _Coll(v) for k, v in colls.items()}

    def __getitem__(self, name):
        return self._c.setdefault(name, _Coll())

    def __getattr__(self, name):
        return self._c.setdefault(name, _Coll())


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
byron:x:1000:1000::/home/byron:/bin/bash
ops:x:1001:27:ops:/home/ops:/bin/bash
svc:x:1002:1002::/srv:/bin/sh
"""
GROUP = """root:x:0:
sudo:x:27:byron
adm:x:4:svc
users:x:100:byron
"""


@pytest.fixture
def identity_env(monkeypatch, tmp_path):
    from routers import identity

    passwd = tmp_path / "passwd"
    group = tmp_path / "group"
    passwd.write_text(PASSWD)
    group.write_text(GROUP)
    real_read = identity._read_lines
    mapping = {"/etc/passwd": str(passwd), "/etc/group": str(group)}
    monkeypatch.setattr(identity, "_read_lines", lambda path: real_read(mapping.get(path, path)))

    db = _DB(users=[{"email": "a@x", "role": "admin"}, {"email": "b@x", "role": "viewer"}])
    monkeypatch.setattr(identity, "get_db", lambda: db)
    from routers import dependencies as deps
    app = FastAPI()
    app.include_router(identity.router)
    app.dependency_overrides[deps.get_current_user] = lambda: {"id": "test-admin", "email": "admin@local", "role": "admin"}
    return SimpleNamespace(client=TestClient(app), db=db, mod=identity)


def test_identity_module_imports_os():
    from routers import identity
    import os as _os
    assert getattr(identity, "os", None) is _os


def test_identity_local_accounts_enumerated_with_privileged(identity_env):
    accounts = identity_env.mod._list_local_accounts()
    names = {a["username"] for a in accounts}
    assert names == {"root", "daemon", "byron", "ops", "svc"}
    priv = {a["username"] for a in accounts if a["privileged"]}
    assert priv == {"root", "byron", "ops", "svc"}  # uid0, sudo member, sudo primary gid, adm member
    assert identity_env.mod._local_privileged_count(accounts) == 4


def test_identity_scan_returns_and_persists_real_counts(identity_env):
    resp = identity_env.client.post("/api/v1/identity/scan", json={"include_kerberos": True})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["local_users_enumerated"] == 5
    assert data["local_privileged_accounts"] == 4
    assert data["scan_id"].startswith("identity-")
    assert data["last_scan"] == data["timestamp"]
    assert data["persisted"] is True
    assert data["application_users"] == 2
    assert data["application_privileged_users"] == 1  # role admin counts as privileged
    stored = identity_env.db[identity_env.mod.IDENTITY_SCAN_COLLECTION].docs
    assert stored and stored[-1]["local_users_enumerated"] == 5

    stats = identity_env.client.get("/api/v1/identity/stats").json()
    assert stats["scan_id"] == data["scan_id"]
    assert stats["last_scan_at"] == data["timestamp"]
    assert stats["local_users_enumerated"] == 5
    assert stats["local_privileged_accounts"] == 4
    assert stats["total_users"] == 5
    assert stats["privileged_accounts"] == 4
    assert stats["last_scan"]["scan_id"] == data["scan_id"]
    assert "_id" not in stats["last_scan"]


def test_identity_stats_admin_role_privileged_without_scan(identity_env):
    stats = identity_env.client.get("/api/v1/identity/stats").json()
    assert stats["total_users"] == 2
    assert stats["privileged_accounts"] == 1
    assert stats["scan_id"] is None
    assert stats["ad_health"]["configured"] is False
    assert set(stats["ad_health"]["checks"].values()) == {"not_configured"}


def test_identity_enumeration_error_is_logged_not_silent(identity_env, monkeypatch, caplog):
    mod = identity_env.mod

    def boom(path):
        raise RuntimeError("passwd unreadable")

    monkeypatch.setattr(mod, "_read_lines", boom)
    with caplog.at_level("WARNING"):
        assert mod._list_local_accounts() == []
    assert any("local account enumeration failed" in r.message for r in caplog.records)


def test_identity_page_live_only_no_demo():
    src = (FRONTEND_PAGES / "IdentityProtectionPage.jsx").read_text()
    assert "loadDemoData" not in src
    assert "Scan complete (demo)" not in src
    assert "local_users_enumerated" in src
    assert "identity-last-scan" in src
    assert "ad_health" in src
    assert "Not Configured" in src


# ===========================================================================
# 2. Docker posture scan ObjectId serialization
# ===========================================================================

class _FakeObjectId:
    def __iter__(self):  # pragma: no cover - mimics bson failure mode
        raise TypeError("'ObjectId' object is not iterable")


def test_docker_posture_scan_result_has_no_objectid(monkeypatch):
    import container_security as cs

    mgr = cs.EnhancedContainerSecurityManager()

    async def fake_get_containers():
        return [{"container_id": "abc123", "name": "c1", "image": "img"}]

    async def fake_check(cid):
        return {"issues": [{"type": "privileged", "severity": "high", "description": "privileged"}], "risk_level": "high"}

    class _Events:
        async def insert_many(self, docs):
            for d in docs:  # motor/pymongo mutate inserted dicts with _id
                d["_id"] = _FakeObjectId()

    monkeypatch.setattr(mgr, "get_containers", fake_get_containers)
    monkeypatch.setattr(mgr, "check_container", fake_check)
    monkeypatch.setattr(cs.config, "docker_posture_enabled", True)
    monkeypatch.setattr(type(mgr), "_db", SimpleNamespace(container_runtime_events=_Events()), raising=False)

    result = _run(mgr.scan_docker_posture())
    assert result["issue_count"] == 1
    assert all("_id" not in e for e in result["events"])
    assert all("_id" not in e for e in result["issues"])
    json.dumps(result)


# ===========================================================================
# 3. Sensor health provenance as string
# ===========================================================================

def test_sensor_health_handles_string_provenance():
    from services.sensor_health import get_sensor_health_summary

    docs = [
        {"provenance": "falco", "observed_at": "2026-12-23T10:00:00+00:00", "source": "falco"},
        {"provenance": {"sensor_id": "zeek"}, "observed_at": "2026-12-23T10:00:00+00:00"},
        {"provenance": None, "subject": "weird", "payload": ["x"], "source": "suricata"},
    ]
    db = SimpleNamespace(canonical_observations=_Coll(docs))
    out = _run(get_sensor_health_summary(db))
    ids = {s["sensor_id"] for s in out["sensors"]}
    assert {"falco", "zeek", "suricata"} <= ids


def test_sensor_health_endpoint_returns_200(monkeypatch):
    from routers import integrations

    docs = [{"provenance": "string-provenance", "observed_at": "2026-12-23T10:00:00+00:00"}]
    monkeypatch.setattr(integrations, "get_db", lambda: SimpleNamespace(canonical_observations=_Coll(docs)))
    app = FastAPI()
    app.include_router(integrations.router, prefix="/api")
    app.dependency_overrides[integrations.get_current_user] = lambda: {"id": "t", "role": "admin"}
    resp = TestClient(app).get("/api/integrations/sensors/health")
    assert resp.status_code == 200, resp.text
    assert resp.json()["sensors"][0]["sensor_id"] == "string-provenance"


# ===========================================================================
# 4. Elasticsearch env fallback
# ===========================================================================

@pytest.fixture
def es_env(monkeypatch):
    from routers import settings

    db = _DB(notification_settings=[{}])
    monkeypatch.setattr(settings, "get_db", lambda: db)
    monkeypatch.setenv("ELASTICSEARCH_URL", "http://es-from-env:9200")
    probed = []

    async def fake_probe(url, api_key=None):
        probed.append(url)
        return {"cluster_name": "docker-cluster", "version": {"number": "8.11.0"}} if url == "http://es-from-env:9200" else None

    monkeypatch.setattr(settings, "_probe_elasticsearch", fake_probe)
    app = FastAPI()
    app.include_router(settings.router, prefix="/api")
    app.dependency_overrides[settings.get_current_user] = lambda: {"id": "t", "role": "admin", "email": "t@x"}
    return SimpleNamespace(client=TestClient(app), settings=settings, db=db, probed=probed, monkeypatch=monkeypatch)


def test_es_resolver_uses_env_when_settings_empty(es_env):
    url, key = _run(es_env.settings._resolve_elasticsearch_connection())
    assert url == "http://es-from-env:9200"


def test_es_resolver_prefers_saved_settings(es_env):
    es_env.db["notification_settings"].docs[:] = [{"elasticsearch_url": "http://saved:9200"}]
    url, key = _run(es_env.settings._resolve_elasticsearch_connection())
    assert url == "http://saved:9200"


def test_es_indices_and_search_use_env_fallback(es_env):
    # PR31: /indices and /search now use plain HTTP (httpx) with version-neutral JSON
    # headers instead of the elasticsearch-py 9.x client, which ES 8.x rejects.
    import httpx

    used = []

    def handler(request):
        used.append(str(request.url.host))
        assert request.headers["accept"] == "application/json"
        if request.url.path == "/_cat/indices":
            return httpx.Response(200, json=[{"index": "seraph-events", "docs.count": "3"}])
        if request.url.path.endswith("/_search"):
            return httpx.Response(200, json={"hits": {"total": {"value": 1}}})
        return httpx.Response(404, json={})

    real_client = httpx.AsyncClient

    def fake_client(*a, **k):
        k["transport"] = httpx.MockTransport(handler)
        return real_client(*a, **k)

    es_env.monkeypatch.setattr(httpx, "AsyncClient", fake_client)

    r1 = es_env.client.get("/api/settings/elasticsearch/indices")
    assert r1.status_code == 200, r1.text
    assert r1.json()["indices"][0]["index"] == "seraph-events"
    r2 = es_env.client.post("/api/settings/elasticsearch/search?index=seraph-events", json={"query": {"match_all": {}}})
    assert r2.status_code == 200, r2.text
    assert used == ["es-from-env", "es-from-env"]


def test_es_log_test_event_uses_env_fallback(es_env):
    import notifications

    seen = {}

    async def fake_log(**kwargs):
        seen["url"] = notifications.config.elasticsearch_url
        return True

    es_env.monkeypatch.setattr(notifications, "log_security_event", fake_log)
    r = es_env.client.post("/api/settings/elasticsearch/log-test-event")
    assert r.status_code == 200, r.text
    assert seen["url"] == "http://es-from-env:9200"


def test_es_returns_400_when_nothing_reachable(es_env):
    async def none_probe(url, api_key=None):
        return None

    es_env.monkeypatch.setattr(es_env.settings, "_probe_elasticsearch", none_probe)
    r = es_env.client.get("/api/settings/elasticsearch/indices")
    assert r.status_code == 400


# ===========================================================================
# 5. YARA
# ===========================================================================

def test_yara_rules_compile_cleanly():
    rules_dir = (REPO_ROOT / "yara_rules") if (REPO_ROOT / "yara_rules").is_dir() else (REPO_ROOT / "backend" / "yara_rules")
    yarac = shutil.which("yarac")
    yara_bin = shutil.which("yara")
    files = sorted(rules_dir.glob("*.yar"))
    assert files
    if yarac or yara_bin:
        for f in files:
            if yarac:
                proc = subprocess.run([yarac, str(f), "/dev/null"], capture_output=True, text=True)
            else:
                proc = subprocess.run([yara_bin, str(f), "/dev/null"], capture_output=True, text=True)
            assert proc.returncode == 0, f"{f.name}: {proc.stderr}"
    else:
        text = (rules_dir / "network_threats.yar").read_text()
        assert "$m3" in text.split("condition:")[2] or "or $m3" in text


def test_network_threats_m3_referenced():
    _ydir = (REPO_ROOT / "yara_rules") if (REPO_ROOT / "yara_rules").is_dir() else (REPO_ROOT / "backend" / "yara_rules")
    text = (_ydir / "network_threats.yar").read_text()
    assert "$m1 or $m2 or $m3" in text


def _yara_scan(monkeypatch, tmp_path, params):
    import integrations_manager as im

    calls = []

    async def fake_run(cmd, timeout=180):
        calls.append(list(cmd))
        return 0, "", ""

    monkeypatch.setattr(im, "_tool_binary", lambda name: "/usr/bin/yara" if name == "yara" else None)
    monkeypatch.setattr(im, "_run_subprocess", fake_run)

    async def fake_new_job(tool, payload):
        im._jobs["job-test"] = {"job_id": "job-test"}
        return "job-test"

    async def fake_persist(job_id, status=None, result=None):
        im._jobs[job_id] = {"job_id": job_id, "status": status, "result": result}

    monkeypatch.setattr(im, "_new_running_job", fake_new_job)
    monkeypatch.setattr(im, "_persist_job", fake_persist)
    monkeypatch.setattr(im, "assert_governance_context", lambda *a, **k: None)
    job = _run(im.run_yara(governance_context={"t": 1}, params=params))
    return job, calls


def test_yara_default_scan_uses_rule_files_not_cwd(monkeypatch, tmp_path):
    job, calls = _yara_scan(monkeypatch, tmp_path, {"action": "scan", "target_path": "/tmp/x"})
    result = job["result"]
    assert result["rules_path"] not in {".", "./", str(Path.cwd())}
    assert calls, "yara was not invoked"
    for cmd in calls:
        rule_arg = Path(cmd[2])
        assert rule_arg.is_file(), f"yara invoked with non-file rules path {rule_arg}"
        assert rule_arg.suffix in {".yar", ".yara"}
    scanned = {Path(c[2]).name for c in calls}
    assert "network_threats.yar" in scanned


def test_yara_explicit_dot_rules_path_is_ignored(monkeypatch, tmp_path):
    job, calls = _yara_scan(monkeypatch, tmp_path, {"action": "scan", "rules_path": ".", "target_path": "/tmp/x"})
    assert all(Path(c[2]).is_file() for c in calls)


def test_yara_status_reports_real_rules_dir(monkeypatch, tmp_path):
    job, calls = _yara_scan(monkeypatch, tmp_path, {"action": "status"})
    rp = job["result"]["result"]["rules_path"]
    assert rp not in {".", "./"}
    assert Path(rp).is_dir()


# ===========================================================================
# 6. Trivy reachability
# ===========================================================================

def test_trivy_reachable_via_compose_service_healthz(monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import container_security as cs

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/healthz" else 404)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.delenv("TRIVY_URL", raising=False)
        monkeypatch.setenv("TRIVY_SERVER_URL", f"http://127.0.0.1:{port}")
        assert cs.EnhancedContainerSecurityManager._trivy_server_reachable() is True
    finally:
        srv.shutdown()


def test_trivy_unreachable_when_no_server(monkeypatch):
    import socket
    import container_security as cs

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.delenv("TRIVY_URL", raising=False)
    monkeypatch.setenv("TRIVY_SERVER_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setattr(cs.EnhancedContainerSecurityManager, "_trivy_server_candidates",
                        classmethod(lambda cls: [("http", "127.0.0.1", port)]))
    assert cs.EnhancedContainerSecurityManager._trivy_server_reachable() is False


def test_trivy_candidates_include_compose_service(monkeypatch):
    import container_security as cs
    monkeypatch.delenv("TRIVY_SERVER_URL", raising=False)
    monkeypatch.delenv("TRIVY_URL", raising=False)
    hosts = [h for _, h, _ in cs.EnhancedContainerSecurityManager._trivy_server_candidates()]
    assert "seraph-trivy" in hosts


# ===========================================================================
# 7. Suricata + Falco read-only alert wiring
# ===========================================================================

FALCO_LINES = [
    {"output": "alert one", "priority": "Warning", "rule": "r1"},
    {"output": "alert two", "priority": "Critical", "rule": "r2"},
    {"output": "alert three", "priority": "Notice", "rule": "r3"},
]


def test_falco_reads_alert_file_without_monitoring(tmp_path):
    import container_security as cs

    f = tmp_path / "falco_alerts.json"
    f.write_text("\n".join(json.dumps(x) for x in FALCO_LINES) + "\nnot json\n")
    fi = cs.FalcoIntegration.__new__(cs.FalcoIntegration)
    fi.alerts = []
    assert fi.alerts_file_readable(f) is True
    assert len(fi.read_alerts_from_file(path=f)) == 3
    assert fi.alerts_file_readable(tmp_path / "missing.json") is False


@pytest.fixture
def runtime_env(monkeypatch, tmp_path):
    from routers import containers
    import container_security as cs

    falco_file = tmp_path / "falco_alerts.json"
    falco_file.write_text("\n".join(json.dumps(x) for x in FALCO_LINES) + "\n")
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join([
        json.dumps({"event_type": "alert", "alert": {"signature": "a"}}),
        json.dumps({"event_type": "flow"}),
        json.dumps({"event_type": "alert", "alert": {"signature": "b"}}),
        json.dumps({"event_type": "dns"}),
    ]) + "\n")
    monkeypatch.setattr(cs, "FALCO_ALERTS_PATH", falco_file)
    monkeypatch.setenv("SURICATA_EVE_PATH", str(eve))
    monkeypatch.setattr(containers, "_docker_container_status", lambda name: {"name": name, "status": "running", "running": True, "available": True})

    class _CountColl:
        async def count_documents(self, q=None):
            return 0

    db = SimpleNamespace(container_runtime_events=_CountColl())
    monkeypatch.setattr(containers, "get_db", lambda: db)
    app = FastAPI()
    app.include_router(containers.router, prefix="/api")
    app.dependency_overrides[containers.get_current_user] = lambda: {"id": "t", "role": "admin"}
    return SimpleNamespace(client=TestClient(app), cs=cs)


def test_runtime_status_reports_live_falco_and_suricata_alerts(runtime_env):
    r = runtime_env.client.get("/api/containers/runtime-status")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["falco"]["event_count"] == 3
    assert data["falco"]["file_alert_count"] == 3
    assert data["falco"]["alerts_file_readable"] is True
    assert data["suricata"]["event_count"] == 2
    assert data["suricata"]["eve_alert_count"] == 2


def test_falco_monitoring_is_read_only_file_tail():
    src = (REPO_ROOT / "backend" / "container_security.py").read_text()
    assert "if config.falco_enabled or self.falco.alerts_file_readable():" in src


# ===========================================================================
# 8. Presence, WireGuard, Deception
# ===========================================================================

def test_presence_health_proxies_live_service(monkeypatch):
    from routers import foundation
    import httpx

    class _Resp:
        status_code = 200

        def json(self):
            return {"status": "ok", "service": "presence"}

    seen = []

    class _Client:
        def __init__(self, timeout=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url):
            seen.append(url)
            return _Resp()

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    app = FastAPI()
    app.include_router(foundation.router, prefix="/api")
    app.dependency_overrides[foundation.get_current_user] = lambda: {"id": "t", "role": "admin"}
    c = TestClient(app)
    r = c.get("/api/foundation/presence/health")
    assert r.status_code == 200, r.text
    assert r.json()["service"] == "seraph-presence"
    assert seen and seen[0].endswith("/api/health")
    r2 = c.get("/api/foundation/presence/server-health")
    assert r2.status_code == 200, r2.text
    assert r2.json()["service"] == "seraph-presence"


def test_presence_health_unreachable_is_not_501(monkeypatch):
    from routers import foundation
    import httpx

    class _Client:
        def __init__(self, timeout=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url):
            raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    monkeypatch.setattr(foundation, "presence_health", None)
    app = FastAPI()
    app.include_router(foundation.router, prefix="/api")
    app.dependency_overrides[foundation.get_current_user] = lambda: {"id": "t", "role": "admin"}
    r = TestClient(app).get("/api/foundation/presence/health")
    assert r.status_code == 200
    assert r.json()["status"] == "unreachable"


def test_wireguard_external_peers_from_live_wg(monkeypatch):
    import vpn_integration as vi

    monkeypatch.setattr(vi.config, "vpn_managed_externally", True)
    monkeypatch.setattr(vi.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout="peerkeyA=\npeerkeyB=\n"))
    server = vi.WireGuardServer() if hasattr(vi, "WireGuardServer") else None
    assert server is not None
    status = _run(server.get_status())
    assert status["status"] == "managed_externally"
    assert status["peers_count"] == 2
    assert status["peers_source"] == "wg_show_live"


def test_wireguard_external_peers_from_server_config(monkeypatch, tmp_path):
    import vpn_integration as vi

    monkeypatch.setattr(vi.config, "vpn_managed_externally", True)
    monkeypatch.setattr(vi.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout=""))
    conf = tmp_path / "server-wg0.conf"
    conf.write_text("[Interface]\nListenPort = 51820\n\n[Peer]\nAllowedIPs = 10.0.0.2/32\n\n[Peer]\nAllowedIPs = 10.0.0.3/32\n")
    monkeypatch.setattr(vi, "VPN_CONFIG_DIR", tmp_path)
    monkeypatch.setattr(vi, "WIREGUARD_READABLE_DIR", tmp_path / "wireguard-configs")
    server = vi.WireGuardServer()
    status = _run(server.get_status())
    assert status["peers_count"] == 2
    assert status["peers_source"].startswith("server_config")
    assert "PrivateKey" not in json.dumps(status)


def test_deception_events_mark_decoy_interactions():
    from routers import deception

    engine = deception.deception_engine
    _run(engine.record_decoy_interaction(ip="192.0.2.10", decoy_type="honey_credentials", decoy_id="unit-test-decoy"))
    from routers import dependencies as deps
    app = FastAPI()
    app.include_router(deception.router, prefix="/api/v1")
    app.dependency_overrides[deps.get_current_user] = lambda: {"id": "test-admin", "email": "admin@local", "role": "admin"}
    c = TestClient(app)
    events = c.get("/api/v1/deception/events?limit=100").json()["events"]
    hits = [e for e in events if e["ip"] == "192.0.2.10"]
    assert hits and all(e["decoy_triggered"] for e in hits)
    status = c.get("/api/v1/deception/status").json()
    assert status["decoy_interactions_total"] >= 1
    assert "blocklist_size" in status


def test_deception_page_blocked_ips_uses_blocklist_and_decoys_triggered_counts_hits():
    src = (FRONTEND_PAGES / "DeceptionPage.jsx").read_text()
    assert "blocked_ips: Number(statusData?.blocklist_size ?? 0)" in src
    assert "e.route === 'trap_sink' || e.escalation_level === 'hard_ban'" not in src
    assert "decoysData?.total_hits" in src
    assert "decoy_interactions_total" in src
