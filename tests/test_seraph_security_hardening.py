"""Comprehensive security hardening tests for PR #32 (Seraph full audit remediation)."""
from __future__ import annotations

import asyncio
import errno
import importlib
import io
import os
import re
import stat
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


# ---------------------------------------------------------------------------
# 1. :5000 Unified Agent UI Hardening
# ---------------------------------------------------------------------------

_CACHED_UI_MOD = None


def _load_ui_app_module():
    global _CACHED_UI_MOD
    if _CACHED_UI_MOD is not None:
        return _CACHED_UI_MOD
    ui_web_dir = REPO_ROOT / "unified_agent" / "ui" / "web"
    if str(ui_web_dir) not in sys.path:
        sys.path.insert(0, str(ui_web_dir))
    import importlib.util
    spec = importlib.util.spec_from_file_location("seraph_ui_web_app_pr32", ui_web_dir / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _CACHED_UI_MOD = mod
    return mod


@pytest.fixture()
def hardened_ui_client(monkeypatch, tmp_path):
    mod = _load_ui_app_module()
    monkeypatch.setenv("SERAPH_UI_TOKEN", "test-pr32-ui-secret-token-0123456789")
    monkeypatch.setenv("SERAPH_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SERAPH_LOCAL_ENROLL_ENABLED", raising=False)
    monkeypatch.delenv("SERAPH_UI_CORS_ORIGINS", raising=False)

    # Stub WebAgentBridge so create_app() does not touch live system processes/sockets
    class _DummyBridge:
        def get_system_status(self):
            return {"status": "running", "agent_id": "test-agent"}
        def get_processes(self):
            return [{"pid": 1, "name": "init"}]
        def get_connections(self):
            return []
        def get_settings(self):
            return {"mode": "hardened"}
        def kill_process(self, pid):
            return {"killed": pid}
        def block_ip(self, ip, reason=""):
            return {"blocked": ip}

    monkeypatch.setattr(mod, "WebAgentBridge", _DummyBridge)
    app = mod.create_app()
    app.config["TESTING"] = True
    return app.test_client(), app, mod


def test_ui_default_host_is_localhost():
    src = (REPO_ROOT / "unified_agent" / "ui" / "web" / "app.py").read_text(encoding="utf-8")
    assert 'default=os.environ.get("SERAPH_UI_HOST", "127.0.0.1")' in src
    launcher = (REPO_ROOT / "unified_agent" / "run_local_dashboard.sh").read_text(encoding="utf-8")
    assert "--host 0.0.0.0" not in launcher
    assert "SERAPH_UI_HOST:-127.0.0.1" in launcher
    dockerfile = (REPO_ROOT / "unified_agent" / "ui" / "web" / "Dockerfile").read_text(encoding="utf-8")
    assert '"0.0.0.0"' not in dockerfile


def test_ui_unauthenticated_api_requests_rejected_401(hardened_ui_client):
    client, _app, _mod = hardened_ui_client
    # Minimal health probe remains public
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.get_json()["status"] == "ok"

    # Sensitive & destructive endpoints MUST reject unauthenticated requests
    for method, path, payload in [
        ("GET", "/api/status", None),
        ("GET", "/api/processes", None),
        ("GET", "/api/connections", None),
        ("GET", "/api/enroll/devices", None),
        ("POST", "/api/processes/999999/kill", {}),
        ("POST", "/api/block-ip", {"ip": "1.2.3.4"}),
        ("POST", "/api/vpn/kill-switch", {"enabled": True}),
    ]:
        fn = getattr(client, method.lower())
        resp = fn(path, json=payload) if payload is not None else fn(path)
        assert resp.status_code == 401, f"{method} {path} expected 401, got {resp.status_code}"

    # Wrong token is also rejected
    bad = client.get("/api/status", headers={"Authorization": "Bearer wrong-token"})
    assert bad.status_code == 401


def test_ui_valid_token_accepted_bearer_and_header(hardened_ui_client):
    client, _app, _mod = hardened_ui_client
    tok = "test-pr32-ui-secret-token-0123456789"
    r1 = client.get("/api/status", headers={"Authorization": f"Bearer {tok}"})
    assert r1.status_code == 200
    r2 = client.get("/api/status", headers={"X-Seraph-UI-Token": tok})
    assert r2.status_code == 200


def test_ui_cors_rejects_wildcard_and_untrusted_origin(hardened_ui_client):
    client, _app, mod = hardened_ui_client
    tok = "test-pr32-ui-secret-token-0123456789"

    # Evil origin must NOT receive Access-Control-Allow-Origin: * or reflection
    evil = client.get("/api/health", headers={"Origin": "https://evil.example"})
    acao = evil.headers.get("Access-Control-Allow-Origin", "")
    assert acao != "*"
    assert acao != "https://evil.example"

    # Explicit localhost origin is allowed
    good = client.get(
        "/api/status",
        headers={"Origin": "http://127.0.0.1:5000", "Authorization": f"Bearer {tok}"},
    )
    assert good.status_code == 200
    assert good.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:5000"

    # Even if env tries to inject wildcard, _resolve_ui_cors_origins strips it
    orig_env = os.environ.get("SERAPH_UI_CORS_ORIGINS")
    try:
        os.environ["SERAPH_UI_CORS_ORIGINS"] = "*,http://127.0.0.1:5000"
        origins = mod._resolve_ui_cors_origins()
        assert "*" not in origins
        assert "http://127.0.0.1:5000" in origins
    finally:
        if orig_env is None:
            os.environ.pop("SERAPH_UI_CORS_ORIGINS", None)
        else:
            os.environ["SERAPH_UI_CORS_ORIGINS"] = orig_env


def test_ui_security_headers_and_enroll_default_false(hardened_ui_client):
    client, _app, _mod = hardened_ui_client
    resp = client.get("/api/health")
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    csp = resp.headers.get("Content-Security-Policy", "")
    assert "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp

    # /enroll defaults to SERAPH_LOCAL_ENROLL_ENABLED=false -> 302 redirect
    enr = client.get("/enroll")
    assert enr.status_code == 302


def test_ui_ephemeral_token_generated_with_0600_perms(monkeypatch, tmp_path):
    mod = _load_ui_app_module()
    monkeypatch.delenv("SERAPH_UI_TOKEN", raising=False)
    monkeypatch.setenv("SERAPH_STATE_DIR", str(tmp_path))
    token = mod._resolve_ui_token()
    assert len(token) >= 32
    token_file = tmp_path / "ui_token"
    assert token_file.exists()
    mode = stat.S_IMODE(token_file.stat().st_mode)
    assert mode == 0o600
    assert token_file.read_text(encoding="utf-8").strip() == token


# ---------------------------------------------------------------------------
# 2. Backend RBAC, Auth, CORS, OpenAPI Docs & Security Headers
# ---------------------------------------------------------------------------

def test_rbac_and_remote_admin_defaults_fail_closed(monkeypatch):
    from routers import dependencies as deps
    monkeypatch.delenv("SERAPH_OPEN_RBAC", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("SERAPH_STRICT_SECURITY", raising=False)

    assert deps._open_rbac_enabled() is False
    viewer = {"id": "v1", "email": "v@local", "role": "viewer"}
    admin = {"id": "a1", "email": "a@local", "role": "admin"}
    assert deps.has_permission(viewer, "read") is True
    assert deps.has_permission(viewer, "write") is False
    assert deps.has_permission(admin, "write") is True
    assert deps.has_permission(admin, "admin") is True
    assert deps.has_permission(admin, "manage_users") is True

    src = (BACKEND_DIR / "routers" / "dependencies.py").read_text(encoding="utf-8")
    assert 'os.environ.get("REMOTE_ADMIN_ONLY", "true")' in src


def test_stale_cors_ip_removed_everywhere():
    for rel in [
        "backend/server.py",
        "backend/routers/swarm.py",
        "docker-compose.yml",
    ]:
        content = (REPO_ROOT / rel).read_text(encoding="utf-8")
        # Ignore comments referencing example request.base_url if any, check actual strings
        non_comment = "\n".join(
            line for line in content.splitlines()
            if not line.lstrip().startswith("#")
        )
        assert "165.22.41.184" not in non_comment, f"Stale IP 165.22.41.184 found in {rel}"


def test_backend_docs_disabled_and_security_headers_present():
    os.environ.setdefault("MONGO_URL", "mongodb://127.0.0.1:27017")
    os.environ.setdefault("DB_NAME", "seraph_test_pr32")
    os.environ.pop("SERAPH_EXPOSE_DOCS", None)
    import server as srv
    client = TestClient(srv.app)

    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    assert "Permissions-Policy" in r.headers
    assert "Strict-Transport-Security" not in r.headers

    r_https = client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert "max-age=31536000" in r_https.headers.get("Strict-Transport-Security", "")


def test_backend_previously_open_routes_require_auth():
    os.environ.setdefault("MONGO_URL", "mongodb://127.0.0.1:27017")
    os.environ.setdefault("DB_NAME", "seraph_test_pr32")
    import server as srv
    client = TestClient(srv.app)

    protected = [
        ("GET", "/api/v1/identity/stats", None),
        ("POST", "/api/v1/identity/scan", {"scope": "all"}),
        ("GET", "/api/deception/status", None),
        ("POST", "/api/deception/blocklist/add", {"ip": "203.0.113.10"}),
        ("POST", "/api/deception/blocklist/remove", {"ip": "203.0.113.10"}),
        ("POST", "/api/deception/allowlist/add", {"ip": "203.0.113.11"}),
        ("GET", "/api/v1/cspm/stats", None),
        ("POST", "/api/v1/cspm/demo-seed", {}),
        ("POST", "/api/v1/cspm/providers", {"provider": "aws"}),
        ("POST", "/api/dashboard/seed", {}),
        ("GET", "/api/unified/agents/drift", None),
        ("GET", "/api/swarm/vpn/server-config", None),
        ("POST", "/api/swarm/vpn/register-agent", {"agent_id": "a1"}),
        ("GET", "/api/v1/attack-paths/stats", None),
        ("GET", "/api/v1/kernel/sensors", None),
        ("GET", "/api/metatron/state", None),
        ("GET", "/api/containers/integrations/summary", None),
        ("GET", "/api/extension/download", None),
        ("GET", "/api/tenants/tiers", None),
        ("GET", "/api/reports/health", None),
    ]
    for method, path, body in protected:
        fn = getattr(client, method.lower())
        resp = fn(path, json=body) if body is not None else fn(path)
        assert resp.status_code in (401, 403), (
            f"{method} {path} should require auth, got {resp.status_code}"
        )


def test_backend_viewer_denied_write_admin_allowed(monkeypatch):
    os.environ.setdefault("MONGO_URL", "mongodb://127.0.0.1:27017")
    os.environ.setdefault("DB_NAME", "seraph_test_pr32")
    monkeypatch.delenv("SERAPH_OPEN_RBAC", raising=False)
    import server as srv
    from routers import dependencies as deps

    viewer_user = {"id": "viewer-1", "email": "viewer@local", "role": "viewer"}
    admin_user = {"id": "admin-1", "email": "admin@local", "role": "admin"}

    try:
        # Viewer gets 403 on write-guarded endpoints
        srv.app.dependency_overrides[deps.get_current_user] = lambda: viewer_user
        client = TestClient(srv.app)
        for method, path, body in [
            ("POST", "/api/deception/blocklist/add", {"ip": "203.0.113.10"}),
            ("POST", "/api/v1/cspm/demo-seed", {}),
            ("POST", "/api/dashboard/seed", {}),
            ("POST", "/api/swarm/vpn/register-agent", {"agent_id": "test-a1"}),
        ]:
            resp = getattr(client, method.lower())(path, json=body)
            assert resp.status_code == 403, f"viewer {method} {path} expected 403, got {resp.status_code}"

        # Admin passes auth & RBAC on read endpoints
        srv.app.dependency_overrides[deps.get_current_user] = lambda: admin_user
        r_cfg = client.get("/api/swarm/vpn/server-config")
        assert r_cfg.status_code == 200
        r_dec = client.get("/api/deception/status")
        assert r_dec.status_code == 200
    finally:
        srv.app.dependency_overrides.clear()


def test_nginx_conf_has_csp_and_referrer_policy():
    ng = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in ng
    assert "Referrer-Policy" in ng
    assert "Permissions-Policy" in ng


# ---------------------------------------------------------------------------
# 3. Three Backend Path / Read-Only Mount Bugs
# ---------------------------------------------------------------------------

def test_formation_manifest_resolves_from_backend_cwd(monkeypatch):
    from backend.services.formation_manifest import FormationManifestService
    monkeypatch.chdir(BACKEND_DIR)
    svc = FormationManifestService()
    manifest = asyncio.run(svc.load_canonical_manifest())
    assert manifest is not None
    assert manifest.manifest_id != "veto-manifest"


def test_peer_registry_falls_back_on_readonly_fs(monkeypatch, tmp_path):
    from backend.services.peer_registry import PeerRegistryService

    fallback_dir = tmp_path / "writable_state"
    monkeypatch.setenv("SERAPH_STATE_DIR", str(fallback_dir))

    ro_path = "/nonexistent-ro-mount/config/peer_registry.json"
    svc = PeerRegistryService(registry_path=ro_path)

    real_makedirs = os.makedirs
    def fake_makedirs(path, exist_ok=False):
        if str(path).startswith("/nonexistent-ro-mount"):
            raise OSError(errno.EROFS, "Read-only file system", str(path))
        return real_makedirs(path, exist_ok=exist_ok)

    monkeypatch.setattr(os, "makedirs", fake_makedirs)
    svc._save_registry()

    expected = fallback_dir / "peer_registry.json"
    assert expected.exists()
    assert svc.registry_path == str(expected)


def test_extension_download_streams_in_memory_without_writing_to_source(monkeypatch, tmp_path):
    from routers import extension as ext_mod
    from routers import dependencies as deps

    src_dir = tmp_path / "ro_downloads" / "seraph-extension"
    src_dir.mkdir(parents=True)
    (src_dir / "manifest.json").write_text('{"name":"seraph-test","manifest_version":3}', encoding="utf-8")

    # Point candidates to non-existent paths on a read-only parent
    monkeypatch.setattr(ext_mod, "_extension_candidates", lambda: [tmp_path / "ro_downloads" / "seraph-extension.zip"])
    monkeypatch.setattr(ext_mod, "_extension_source_dirs", lambda: [src_dir])

    app = FastAPI()
    app.include_router(ext_mod.router, prefix="/api")
    app.dependency_overrides[deps.get_current_user] = lambda: {"id": "a1", "role": "admin"}
    client = TestClient(app)

    resp = client.get("/api/extension/download")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/zip"
    # Verify ZIP was streamed in-memory without writing to ro_downloads
    assert not (tmp_path / "ro_downloads" / "seraph-extension.zip").exists()
    with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
        assert "manifest.json" in zf.namelist()


# ---------------------------------------------------------------------------
# 4. /secure-boot Demo Toast Removed
# ---------------------------------------------------------------------------

def test_secure_boot_page_has_no_demo_scan_toast():
    src = (REPO_ROOT / "frontend" / "src" / "pages" / "SecureBootPage.jsx").read_text(encoding="utf-8")
    assert "Scan complete (demo)" not in src
    assert "showing demo data" not in src
    assert "total_components: 12" not in src


# ---------------------------------------------------------------------------
# 5. Docker Compose Hardening
# ---------------------------------------------------------------------------

def test_docker_compose_localhost_bindings_and_secure_defaults():
    dc = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # No bare wildcard port bindings for ES, Kibana, Trivy, Cuckoo
    for bare in ['"9201:9200"', '"5601:5601"', '"4954:4954"', '"8090:1337"', '"2042:2042"', '"8080:8080"']:
        assert bare not in dc, f"Bare wildcard port {bare} still in docker-compose.yml"

    assert "127.0.0.1}:9201:9200" in dc
    assert "127.0.0.1}:5601:5601" in dc
    assert "127.0.0.1}:4954:4954" in dc
    assert "127.0.0.1}:8090:1337" in dc
    assert "127.0.0.1}:2042:2042" in dc
    assert "127.0.0.1}:8080:8080" in dc

    assert "SERAPH_OPEN_RBAC:-false" in dc
    assert "REMOTE_ADMIN_ONLY:-true" in dc
    assert "SERAPH_LOCAL_ENROLL_ENABLED:-false" in dc
    assert "SERAPH_UI_HOST:-127.0.0.1" in dc
    assert "docker-socket-proxy:" in dc
