"""PR #35 regression tests for live security tool probes (Arkime Viewer, Velociraptor, Fleet, osquery, BloodHound, SpiderFoot)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import security_tools_probe as probe


def test_unconfigured_tools_report_not_configured(monkeypatch, tmp_path):
    for key in (
        "ARKIME_VIEWER_URL",
        "ARKIME_ADMIN_USER",
        "ARKIME_ADMIN_PASSWORD",
        "VELOCIRAPTOR_GUI_URL",
        "VELOCIRAPTOR_ADMIN_USER",
        "VELOCIRAPTOR_ADMIN_PASSWORD",
        "FLEET_BASE_URL",
        "FLEET_API_TOKEN",
        "BLOODHOUND_URL",
        "BLOODHOUND_ADMIN_USER",
        "BLOODHOUND_ADMIN_PASSWORD",
        "SPIDERFOOT_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OSQUERY_RESULTS_LOG", str(tmp_path / "missing.log"))

    res = probe.probe_all_security_tools()
    for tool_name, info in res.items():
        assert info["status"] == "not_configured", f"{tool_name} should be not_configured"
        assert info["active_protection"] is False


def test_arkime_viewer_probe_active_and_zero_secrets_leaked(monkeypatch):
    secret_pw = "super-secret-arkime-pw-12345"
    monkeypatch.setenv("ARKIME_VIEWER_URL", "http://seraph-arkime-viewer:8005")
    monkeypatch.setenv("ARKIME_ADMIN_USER", "seraph-admin")
    monkeypatch.setenv("ARKIME_ADMIN_PASSWORD", secret_pw)

    with patch("security_tools_probe._http_request", return_value=(200, {"recordsTotal": 222200, "data": []})):
        out = probe.probe_arkime_viewer()

    assert out["status"] == "active"
    assert out["active_protection"] is True
    assert out["sessions_total"] == 222200
    assert secret_pw not in json.dumps(out)


def test_arkime_viewer_probe_degraded_on_http_error(monkeypatch):
    monkeypatch.setenv("ARKIME_VIEWER_URL", "http://seraph-arkime-viewer:8005")
    with patch("security_tools_probe._http_request", return_value=(503, {})):
        out = probe.probe_arkime_viewer()
    assert out["status"] == "degraded"
    assert out["active_protection"] is False
    assert out["http_status"] == 503


def test_velociraptor_probe_active_and_zero_secrets_leaked(monkeypatch, tmp_path):
    secret_pw = "super-secret-velo-pw-99999"
    api_cfg = tmp_path / "api_client.yaml"
    api_cfg.write_text("api_connection_string: seraph-velociraptor:8003\n", encoding="utf-8")
    monkeypatch.setenv("VELOCIRAPTOR_GUI_URL", "https://seraph-velociraptor:8889")
    monkeypatch.setenv("VELOCIRAPTOR_ADMIN_USER", "seraph-admin")
    monkeypatch.setenv("VELOCIRAPTOR_ADMIN_PASSWORD", secret_pw)
    monkeypatch.setenv("VELOCIRAPTOR_API_CONFIG", str(api_cfg))

    with patch("security_tools_probe._http_request", return_value=(200, {})):
        out = probe.probe_velociraptor()

    assert out["status"] == "active"
    assert out["active_protection"] is True
    assert out["api_client_configured"] is True
    assert secret_pw not in json.dumps(out)


def test_fleet_probe_active_and_zero_secrets_leaked(monkeypatch):
    secret_tok = "super-secret-fleet-jwt-token"
    monkeypatch.setenv("FLEET_BASE_URL", "http://seraph-fleet:8080")
    monkeypatch.setenv("FLEET_API_TOKEN", secret_tok)

    def fake_req(method, url, **kwargs):
        if url.endswith("/api/v1/fleet/me"):
            return (200, {"user": {"email": "seraph-admin@seraph.local"}})
        if url.endswith("/api/v1/fleet/hosts"):
            return (200, {"hosts": [{"id": 1}]})
        return (404, {})

    with patch("security_tools_probe._http_request", side_effect=fake_req):
        out = probe.probe_fleet()

    assert out["status"] == "active"
    assert out["admin_email"] == "seraph-admin@seraph.local"
    assert out["enrolled_hosts"] == 1
    assert secret_tok not in json.dumps(out)


def test_osquery_probe_and_fleet_integration_read_snapshots_log(monkeypatch, tmp_path):
    res_log = tmp_path / "osqueryd.results.log"
    snap_log = tmp_path / "osqueryd.snapshots.log"
    res_log.write_text("", encoding="utf-8")
    snap_log.write_text(
        json.dumps({"name": "seraph_listening_ports", "hostIdentifier": "lenovo-01", "snapshot": [{"port": "8001"}]}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OSQUERY_RESULTS_LOG", str(res_log))
    monkeypatch.setenv("FLEET_BASE_URL", "http://seraph-fleet:8080")
    monkeypatch.setenv("FLEET_API_TOKEN", "tok-123")

    out = probe.probe_osquery()
    assert out["status"] == "active"
    assert out["snapshots_log_exists"] is True
    assert out["recent_records"] == 1
    assert out["hosts_count"] == 1

    try:
        from osquery_fleet import OsqueryFleetIntegration
    except ImportError:
        return

    osq = OsqueryFleetIntegration()
    parsed = osq._parse_results_log(limit=10)
    assert len(parsed) == 1
    assert parsed[0]["name"] == "seraph_listening_ports"

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"user": {"email": "admin@local"}}
    with patch("osquery_fleet.requests.get", return_value=mock_resp) as mock_get:
        st = osq.get_status()
        assert st["fleet"]["reachable"] is True
        called_url = mock_get.call_args[0][0]
        assert called_url.endswith("/api/v1/fleet/me")


def test_bloodhound_probe_active_and_zero_secrets_leaked(monkeypatch):
    secret_pw = "super-secret-bh-pw-77777"
    monkeypatch.setenv("BLOODHOUND_URL", "http://seraph-bloodhound:8080")
    monkeypatch.setenv("BLOODHOUND_ADMIN_USER", "admin")
    monkeypatch.setenv("BLOODHOUND_ADMIN_PASSWORD", secret_pw)

    def fake_req(method, url, **kwargs):
        if url.endswith("/api/v2/login"):
            return (200, {"data": {"session_token": "bh-jwt"}})
        if url.endswith("/api/v2/available-domains"):
            return (200, {"data": []})
        return (404, {})

    with patch("security_tools_probe._http_request", side_effect=fake_req):
        out = probe.probe_bloodhound()

    assert out["status"] == "active"
    assert out["authenticated"] is True
    assert out["domains_count"] == 0
    assert out["ad_data_ingested"] is False
    assert secret_pw not in json.dumps(out)
    assert "bh-jwt" not in json.dumps(out)


def test_spiderfoot_probe_active(monkeypatch):
    monkeypatch.setenv("SPIDERFOOT_URL", "http://seraph-spiderfoot:5001")
    with patch("security_tools_probe._http_request", return_value=(200, {})):
        out = probe.probe_spiderfoot()
    assert out["status"] == "active"
    assert out["reachable"] is True

