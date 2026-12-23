"""Regression tests for the three PR #30 follow-up items (23 Dec 2026 live verification).

1. Elasticsearch: /indices and /search must work against ES 8.x even though the
   backend image ships elasticsearch-py 9.x (compatible-with=9 rejected by ES 8),
   and /indices must serialise the real index list (not {}).
2. WireGuard: /api/vpn/peers must include live wg0 peers (non-secret fields) when the
   backend registry is empty, and the /vpn Connected Peers card must use the live count.
3. YARA: default rules resolution must prefer the rules bundled with the deployed
   backend and skip/report rule files that fail to compile.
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


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class _Coll:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    async def find_one(self, *a, **k):
        return dict(self.docs[0]) if self.docs else None


class _DB:
    def __init__(self, **colls):
        self._c = {k: _Coll(v) for k, v in colls.items()}

    def __getattr__(self, name):
        return self._c.setdefault(name, _Coll())

    def __getitem__(self, name):
        return getattr(self, name)


# ===========================================================================
# 1. Elasticsearch v8 compatibility
# ===========================================================================

ES8_INDICES = [
    {"health": "yellow", "status": "open", "index": f"idx-{i}", "docs.count": str(i)} for i in range(19)
]


@pytest.fixture
def es_env(monkeypatch):
    import httpx
    from routers import settings

    db = _DB(notification_settings=[{}])
    monkeypatch.setattr(settings, "get_db", lambda: db)
    monkeypatch.setenv("ELASTICSEARCH_URL", "http://seraph-elasticsearch:9200")

    async def fake_probe(url, api_key=None):
        return {"cluster_name": "docker-cluster", "version": {"number": "8.11.0"}}

    monkeypatch.setattr(settings, "_probe_elasticsearch", fake_probe)

    state = SimpleNamespace(requests=[], mode="es8")

    def handler(request: httpx.Request):
        state.requests.append(request)
        accept = request.headers.get("accept", "")
        ctype = request.headers.get("content-type", "")
        # Emulate ES 8.11: reject compatible-with=9 media types.
        if state.mode == "es8" and ("compatible-with=9" in accept or "compatible-with=9" in ctype):
            return httpx.Response(400, json={"error": {"type": "media_type_header_exception"}})
        if request.url.path == "/_cat/indices":
            return httpx.Response(200, json=ES8_INDICES)
        if request.url.path.endswith("/_search"):
            body = json.loads(request.content or b"{}")
            return httpx.Response(200, json={
                "took": 1,
                "hits": {"total": {"value": 42, "relation": "eq"}, "hits": [{"_index": "idx-1", "_source": body}]},
            })
        return httpx.Response(404, json={"error": "not found"})

    state.handler = handler
    real_client = httpx.AsyncClient

    def fake_client(*a, **k):
        k["transport"] = httpx.MockTransport(lambda req: state.handler(req))
        return real_client(*a, **k)

    monkeypatch.setattr(httpx, "AsyncClient", fake_client)

    # If anything still used elasticsearch-py, make it fail loudly like ES 8 does.
    class _RejectingES:
        def __init__(self, *a, **k):
            raise AssertionError("elasticsearch-py client must not be used for indices/search")

    fake_es = _types.ModuleType("elasticsearch")
    fake_es.AsyncElasticsearch = _RejectingES
    monkeypatch.setitem(sys.modules, "elasticsearch", fake_es)

    app = FastAPI()
    app.include_router(settings.router, prefix="/api")
    app.dependency_overrides[settings.get_current_user] = lambda: {"id": "t", "role": "admin", "email": "t@x"}
    state.client = TestClient(app)
    state.settings = settings
    return state


def test_es_indices_returns_real_list_against_es8(es_env):
    r = es_env.client.get("/api/settings/elasticsearch/indices")
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body["indices"], list)
    assert len(body["indices"]) == 19
    assert body["count"] == 19
    assert body["indices"][0]["index"] == "idx-0"


def test_es_search_succeeds_against_es8(es_env):
    r = es_env.client.post("/api/settings/elasticsearch/search?index=_all", json={"query": {"match_all": {}}, "size": 1})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["hits"]["total"]["value"] == 42
    assert body["hits"]["hits"][0]["_source"]["size"] == 1


def test_es_requests_use_version_neutral_json_headers(es_env):
    es_env.client.get("/api/settings/elasticsearch/indices")
    es_env.client.post("/api/settings/elasticsearch/search?index=idx-1", json={"query": {"match_all": {}}})
    assert len(es_env.requests) == 2
    for req in es_env.requests:
        assert req.headers["accept"] == "application/json"
        assert "compatible-with" not in req.headers["accept"]
        assert req.url.host == "seraph-elasticsearch"
    assert es_env.requests[0].url.path == "/_cat/indices"
    assert es_env.requests[1].url.path == "/idx-1/_search"


def test_es_indices_and_search_also_work_on_es9(es_env):
    es_env.mode = "es9"
    assert es_env.client.get("/api/settings/elasticsearch/indices").json()["count"] == 19
    assert es_env.client.post("/api/settings/elasticsearch/search?index=idx-*", json={}).status_code == 200


def test_es_api_key_forwarded(es_env, monkeypatch):
    async def resolve():
        return "http://seraph-elasticsearch:9200", "abc123"

    monkeypatch.setattr(es_env.settings, "_resolve_elasticsearch_connection", resolve)
    es_env.client.get("/api/settings/elasticsearch/indices")
    assert es_env.requests[-1].headers["authorization"] == "ApiKey abc123"


def test_es_search_rejects_unsafe_index_expression(es_env):
    r = es_env.client.post("/api/settings/elasticsearch/search?index=../_cluster", json={})
    assert r.status_code == 400
    r = es_env.client.post("/api/settings/elasticsearch/search?index=a/b", json={})
    assert r.status_code == 400
    assert es_env.requests == []


def test_es_search_upstream_error_is_502_with_detail(es_env):
    import httpx

    def bad(request):
        return httpx.Response(400, json={"error": {"type": "parsing_exception"}})

    es_env.handler = bad
    r = es_env.client.post("/api/settings/elasticsearch/search?index=idx-1", json={"bad": 1})
    assert r.status_code == 502
    assert "parsing_exception" in r.json()["detail"]


def test_es_endpoints_do_not_import_elasticsearch_client():
    src = (REPO_ROOT / "backend" / "routers" / "settings.py").read_text()
    assert "AsyncElasticsearch" not in src


# ===========================================================================
# 2. WireGuard live peers
# ===========================================================================

IFACE_PRIV = "IFACEPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA="
PSK = "PRESHAREDSECRETBBBBBBBBBBBBBBBBBBBBBBBBBBB="


def _dump(n=10):
    lines = [f"{IFACE_PRIV}\tSERVERPUBKEY=\t51820\toff"]
    for i in range(n):
        lines.append(f"peerpub{i}=\t{PSK}\t(none)\t10.200.200.{i + 2}/32\t0\t{i * 10}\t{i * 5}\toff")
    return "\n".join(lines) + "\n"


@pytest.fixture
def wg_env(monkeypatch):
    import vpn_integration as vi
    from routers import vpn as vpn_router

    monkeypatch.setattr(vi.config, "vpn_managed_externally", True)
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if cmd[-1] == "dump":
            return SimpleNamespace(returncode=0, stdout=_dump(10), stderr="")
        if cmd[-1] == "peers":
            return SimpleNamespace(returncode=0, stdout="".join(f"peerpub{i}=\n" for i in range(10)), stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(vi.subprocess, "run", fake_run)
    monkeypatch.setattr(vi.vpn_manager.server, "peers", {})
    return SimpleNamespace(vi=vi, router=vpn_router, calls=calls, monkeypatch=monkeypatch)


def _client(router_mod, auth):
    app = FastAPI()
    app.include_router(router_mod.router, prefix="/api")
    app.dependency_overrides[router_mod.get_vpn_identity] = lambda: auth
    return TestClient(app)


def test_wg_dump_parser_returns_only_non_secret_fields(wg_env):
    peers = wg_env.vi.WireGuardServer._parse_wg_dump_peers(_dump(10))
    assert len(peers) == 10
    p = peers[0]
    assert p["public_key"] == "peerpub0="
    assert p["allowed_ips"] == "10.200.200.2/32"
    assert p["endpoint"] is None
    assert p["latest_handshake"] == 0
    assert p["transfer_rx"] == 0 and p["transfer_tx"] == 0
    blob = json.dumps(peers)
    assert IFACE_PRIV not in blob
    assert PSK not in blob
    assert all(x["read_only"] and x["source"] == "wg_show_live" for x in peers)


def test_vpn_peers_endpoint_returns_live_peers_when_registry_empty(wg_env):
    client = _client(wg_env.router, {"id": "u", "role": "admin"})
    r = client.get("/api/vpn/peers")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 10
    assert body["registry_count"] == 0
    assert body["live_count"] == 10
    assert body["peers_source"] == "registry+wg_show_live"
    assert len({p["peer_id"] for p in body["peers"]}) == 10


def test_vpn_peers_count_matches_status_peers_count(wg_env):
    client = _client(wg_env.router, {"id": "u", "role": "admin"})
    status = client.get("/api/vpn/status").json()
    peers = client.get("/api/vpn/peers").json()
    assert status["server"]["peers_count"] == 10
    assert peers["count"] == status["server"]["peers_count"]


def test_vpn_peers_response_has_no_private_or_preshared_keys(wg_env):
    wg_env.monkeypatch.setattr(wg_env.vi.vpn_manager.server, "peers", {
        "agent-1": wg_env.vi.WireGuardPeer(
            peer_id="agent-1", name="agent-1", public_key="regpub=", private_key="REGPRIVATE=",
            preshared_key="REGPSK=", allowed_ips="10.200.200.50/32",
        )
    })
    client = _client(wg_env.router, {"id": "u", "role": "admin"})
    body = client.get("/api/vpn/peers").json()
    blob = json.dumps(body)
    for secret in ("REGPRIVATE=", "REGPSK=", IFACE_PRIV, PSK, "private_key", "preshared_key"):
        assert secret not in blob
    assert body["count"] == 11  # 1 registry + 10 live
    assert body["registry_count"] == 1


def test_vpn_peers_dedupes_live_peer_already_in_registry(wg_env):
    wg_env.monkeypatch.setattr(wg_env.vi.vpn_manager.server, "peers", {
        "agent-1": wg_env.vi.WireGuardPeer(
            peer_id="agent-1", name="agent-1", public_key="peerpub3=", private_key="x", allowed_ips="10.200.200.5/32",
        )
    })
    body = _client(wg_env.router, {"id": "u", "role": "admin"}).get("/api/vpn/peers").json()
    assert body["count"] == 10
    assert [p["peer_id"] for p in body["peers"]].count("agent-1") == 1


def test_vpn_peers_agent_does_not_see_live_interface_peers(wg_env):
    client = _client(wg_env.router, {"type": "authenticated", "agent_id": "agent-1"})
    body = client.get("/api/vpn/peers").json()
    assert body["count"] == 0
    assert body["peers"] == []


def test_vpn_peers_no_live_wg_returns_registry_only(wg_env):
    wg_env.monkeypatch.setattr(wg_env.vi.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr=""))
    body = _client(wg_env.router, {"id": "u", "role": "admin"}).get("/api/vpn/peers").json()
    assert body["count"] == 0
    assert body["peers_source"] == "backend_registry"


def test_vpn_page_connected_peers_card_uses_live_status_count():
    src = (REPO_ROOT / "frontend" / "src" / "pages" / "VPNPage.jsx").read_text()
    assert "status?.server?.peers_count" in src
    assert 'data-testid="vpn-connected-peers">{connectedPeerCount}' in src
    assert "{peers.length}</p>" not in src


# ===========================================================================
# 3. YARA rules resolution
# ===========================================================================

BROKEN_RULE = 'rule broken {\n  strings:\n    $m1 = "a"\n  condition:\n    $m1 or $m3\n}\n'
GOOD_RULE = 'rule good {\n  strings:\n    $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"\n  condition:\n    $e\n}\n'


def _have_yara():
    return bool(shutil.which("yarac") or shutil.which("yara"))


@pytest.fixture
def yara_env(monkeypatch, tmp_path):
    import integrations_manager as im

    bundled = tmp_path / "backend" / "yara_rules"
    bundled.mkdir(parents=True)
    (bundled / "network_threats.yar").write_text(GOOD_RULE)
    stale_mount = tmp_path / "app_yara_rules"
    stale_mount.mkdir()
    (stale_mount / "network_threats.yar").write_text(BROKEN_RULE)

    monkeypatch.delenv("YARA_RULES_DIR", raising=False)
    monkeypatch.setattr(im, "_yara_candidate_rule_dirs", lambda requested="": (
        ([Path(requested)] if requested and requested not in {".", "./"} else []) + [bundled, stale_mount]
    ))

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
    return SimpleNamespace(im=im, bundled=bundled, stale=stale_mount, calls=calls, monkeypatch=monkeypatch)


def _scan(env, params):
    return _run(env.im.run_yara(governance_context={"t": 1}, params=params))


def test_yara_bundled_rules_exist_and_match_repo_rules():
    bundled = REPO_ROOT / "backend" / "yara_rules"
    files = sorted(f.name for f in bundled.glob("*.yar"))
    assert files == ["linux_threats.yar", "malware_generic.yar", "network_threats.yar", "persistence.yar"]
    assert "$m1 or $m2 or $m3" in (bundled / "network_threats.yar").read_text()
    repo_rules = REPO_ROOT / "yara_rules"
    if repo_rules.is_dir():
        for f in files:
            assert (bundled / f).read_bytes() == (repo_rules / f).read_bytes()
    if _have_yara():
        for f in bundled.glob("*.yar"):
            tool = shutil.which("yarac") or shutil.which("yara")
            proc = subprocess.run([tool, str(f), "/dev/null"], capture_output=True, text=True)
            assert proc.returncode == 0, f"{f.name}: {proc.stderr}"


def test_yara_candidate_order_prefers_backend_bundled_rules(monkeypatch):
    import integrations_manager as im

    monkeypatch.delenv("YARA_RULES_DIR", raising=False)
    dirs = [str(d) for d in im._yara_candidate_rule_dirs("")]
    backend_bundled = str(Path(im.__file__).resolve().parent / "yara_rules")
    assert backend_bundled in dirs
    assert dirs.index(backend_bundled) < dirs.index("/app/yara_rules")
    explicit = [str(d) for d in im._yara_candidate_rule_dirs("/custom/rules")]
    assert explicit[0] == "/custom/rules"


def test_yara_default_scan_prefers_bundled_rules_over_stale_mount(yara_env):
    job = _scan(yara_env, {"action": "scan", "target_path": "/tmp/x"})
    res = job["result"]
    assert res["rules_path"] == str(yara_env.bundled)
    assert res["success"] is True
    assert res["stderr"] == ""
    assert [Path(c[2]).parent for c in yara_env.calls] == [yara_env.bundled]


def test_yara_broken_rule_file_is_skipped_and_reported(yara_env):
    if not _have_yara():
        pytest.skip("yara/yarac not installed")
    # Only the stale dir exists, and it has one broken + one good rule.
    (yara_env.stale / "good.yar").write_text(GOOD_RULE)
    yara_env.monkeypatch.setattr(yara_env.im, "_yara_candidate_rule_dirs", lambda requested="": [yara_env.stale])
    job = _scan(yara_env, {"action": "scan", "target_path": "/tmp/x"})
    res = job["result"]
    assert res["success"] is True
    scanned = {Path(c[2]).name for c in yara_env.calls}
    assert scanned == {"good.yar"}
    assert [Path(i["file"]).name for i in res["invalid_rule_files"]] == ["network_threats.yar"]


def test_yara_dir_with_only_broken_rules_falls_through_to_next(yara_env):
    if not _have_yara():
        pytest.skip("yara/yarac not installed")
    broken_first = yara_env.stale
    yara_env.monkeypatch.setattr(
        yara_env.im, "_yara_candidate_rule_dirs", lambda requested="": [broken_first, yara_env.bundled]
    )
    job = _scan(yara_env, {"action": "scan", "target_path": "/tmp/x"})
    res = job["result"]
    assert res["rules_path"] == str(yara_env.bundled)
    assert res["skipped_rule_dirs"] and res["skipped_rule_dirs"][0]["path"] == str(broken_first)


def test_yara_status_reports_bundled_rules_and_invalid_files(yara_env):
    job = _scan(yara_env, {"action": "status"})
    res = job["result"]["result"]
    assert res["rules_path"] == str(yara_env.bundled)
    assert res["valid_rule_files"] == [str(yara_env.bundled / "network_threats.yar")]
    assert res["invalid_rule_files"] == []
