"""Live, non-destructive health and telemetry probes for optional SERAPH security tools.

Every probe performs a real check against the configured local service or log file
and never hardcodes "active" status or returns secrets/credentials in its output.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

try:
    import requests
    from requests.auth import HTTPBasicAuth, HTTPDigestAuth
except ImportError:  # pragma: no cover - minimal stdlib-only venv fallback
    requests = None  # type: ignore[assignment]
    HTTPBasicAuth = None  # type: ignore[assignment]
    HTTPDigestAuth = None  # type: ignore[assignment]


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _http_request(
    method: str,
    url: str,
    *,
    params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    auth_mode: Optional[str] = None,
    auth_creds: Optional[Tuple[str, str]] = None,
    verify_tls: bool = True,
    timeout: float = 4.0,
) -> Tuple[int, Dict[str, Any]]:
    if requests is not None:
        auth = None
        if auth_creds and auth_mode == "digest" and HTTPDigestAuth is not None:
            auth = HTTPDigestAuth(auth_creds[0], auth_creds[1])
        elif auth_creds and auth_mode == "basic" and HTTPBasicAuth is not None:
            auth = HTTPBasicAuth(auth_creds[0], auth_creds[1])
        resp = requests.request(
            method,
            url,
            params=params,
            headers=headers,
            json=json_body,
            auth=auth,
            verify=verify_tls,
            timeout=timeout,
        )
        data: Dict[str, Any] = {}
        if resp.content:
            try:
                parsed = resp.json()
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = {}
        return resp.status_code, data

    full_url = url
    if params:
        full_url = f"{url}?{urllib.parse.urlencode(params)}"
    req_headers = dict(headers or {})
    body_bytes = None
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(full_url, data=body_bytes, headers=req_headers, method=method)
    ctx = None if verify_tls else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {}


def probe_arkime_viewer(timeout: float = 4.0) -> Dict[str, Any]:
    base_url = _env("ARKIME_VIEWER_URL").rstrip("/")
    user = _env("ARKIME_ADMIN_USER")
    password = _env("ARKIME_ADMIN_PASSWORD")
    if not base_url:
        return {
            "status": "not_configured",
            "active_protection": False,
            "reachable": False,
            "reason": "ARKIME_VIEWER_URL not configured.",
        }
    try:
        creds = (user, password) if (user and password) else None
        status_code, payload = _http_request(
            "GET",
            f"{base_url}/api/sessions",
            params={"length": 1, "date": -1},
            auth_mode="digest" if creds else None,
            auth_creds=creds,
            timeout=timeout,
        )
        if status_code == 200:
            total = int(payload.get("recordsTotal") or 0)
            return {
                "status": "active",
                "active_protection": True,
                "reachable": True,
                "authenticated": bool(creds),
                "viewer_url": base_url,
                "sessions_total": total,
            }
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": True,
            "http_status": status_code,
            "reason": f"Arkime Viewer returned HTTP {status_code}",
        }
    except Exception as exc:
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": False,
            "reason": f"Arkime Viewer probe failed: {type(exc).__name__}",
        }


def query_arkime_sessions(length: int = 10, expression: str = "", timeout: float = 6.0) -> Dict[str, Any]:
    base_url = _env("ARKIME_VIEWER_URL").rstrip("/")
    user = _env("ARKIME_ADMIN_USER")
    password = _env("ARKIME_ADMIN_PASSWORD")
    if not base_url or not user or not password:
        return {"ok": False, "error": "Arkime Viewer credentials or URL not configured", "sessions": [], "recordsTotal": 0}
    params: Dict[str, Any] = {"length": max(1, min(int(length), 100)), "date": -1}
    if expression:
        params["expression"] = expression
    status_code, data = _http_request(
        "GET",
        f"{base_url}/api/sessions",
        params=params,
        auth_mode="digest",
        auth_creds=(user, password),
        timeout=timeout,
    )
    if status_code != 200:
        return {"ok": False, "http_status": status_code, "sessions": [], "recordsTotal": 0}
    return {
        "ok": True,
        "recordsTotal": int(data.get("recordsTotal") or 0),
        "recordsFiltered": int(data.get("recordsFiltered") or 0),
        "sessions": data.get("data") or [],
    }


def probe_velociraptor(timeout: float = 4.0) -> Dict[str, Any]:
    gui_url = _env("VELOCIRAPTOR_GUI_URL").rstrip("/")
    user = _env("VELOCIRAPTOR_ADMIN_USER")
    password = _env("VELOCIRAPTOR_ADMIN_PASSWORD")
    api_cfg = _env("VELOCIRAPTOR_API_CONFIG")
    if not gui_url:
        return {
            "status": "not_configured",
            "active_protection": False,
            "reachable": False,
            "reason": "VELOCIRAPTOR_GUI_URL not configured.",
        }
    try:
        creds = (user, password) if (user and password) else None
        status_code, _ = _http_request(
            "GET",
            f"{gui_url}/app/index.html",
            auth_mode="basic" if creds else None,
            auth_creds=creds,
            verify_tls=False,
            timeout=timeout,
        )
        if status_code == 200:
            return {
                "status": "active",
                "active_protection": True,
                "reachable": True,
                "authenticated": bool(creds),
                "gui_url": gui_url,
                "api_client_configured": bool(api_cfg and Path(api_cfg).exists()),
            }
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": True,
            "http_status": status_code,
            "reason": f"Velociraptor GUI returned HTTP {status_code}",
        }
    except Exception as exc:
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": False,
            "reason": f"Velociraptor probe failed: {type(exc).__name__}",
        }


def probe_fleet(timeout: float = 4.0) -> Dict[str, Any]:
    base_url = _env("FLEET_BASE_URL").rstrip("/")
    token = _env("FLEET_API_TOKEN")
    if not base_url or not token:
        return {
            "status": "not_configured",
            "active_protection": False,
            "reachable": False,
            "reason": "FLEET_BASE_URL or FLEET_API_TOKEN not configured.",
        }
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    try:
        status_code, me = _http_request("GET", f"{base_url}/api/v1/fleet/me", headers=headers, timeout=timeout)
        if status_code == 200:
            user_email = (me.get("user") or {}).get("email")
            hosts_count = 0
            try:
                hst, hdata = _http_request("GET", f"{base_url}/api/v1/fleet/hosts", headers=headers, timeout=timeout)
                if hst == 200:
                    hosts_count = len(hdata.get("hosts") or [])
            except Exception:
                pass
            return {
                "status": "active",
                "active_protection": True,
                "reachable": True,
                "authenticated": True,
                "base_url": base_url,
                "admin_email": user_email,
                "enrolled_hosts": hosts_count,
            }
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": True,
            "http_status": status_code,
            "reason": f"Fleet API returned HTTP {status_code}",
        }
    except Exception as exc:
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": False,
            "reason": f"Fleet probe failed: {type(exc).__name__}",
        }


def probe_osquery() -> Dict[str, Any]:
    env_log = _env("OSQUERY_RESULTS_LOG")
    results_path = Path(env_log or "/var/log/osquery/osqueryd.results.log")
    snapshots_path = results_path.parent / "osqueryd.snapshots.log"
    search_list = [results_path, snapshots_path]
    if not env_log or env_log.startswith("/var/lib/seraph-ai/"):
        search_list.extend([Path("/var/log/osquery/osqueryd.results.log"), Path("/var/log/osquery/osqueryd.snapshots.log")])
    seen = set()
    candidate_paths = []
    for p in search_list:
        sp = str(p)
        if sp not in seen and p.exists():
            seen.add(sp)
            candidate_paths.append(p)
    if not candidate_paths:
        return {
            "status": "not_configured",
            "active_protection": False,
            "results_log_exists": False,
            "snapshots_log_exists": False,
            "recent_records": 0,
            "reason": "No osquery results or snapshots log found.",
        }

    records = 0
    hosts = set()
    queries = set()
    for path in candidate_paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        rec = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    records += 1
                    hid = rec.get("hostIdentifier") or rec.get("host_identifier")
                    if hid:
                        hosts.add(hid)
                    qn = rec.get("name") or rec.get("query_name")
                    if qn:
                        queries.add(qn)
        except Exception:
            continue

    active = records > 0
    return {
        "status": "active" if active else "degraded",
        "active_protection": active,
        "results_log_exists": any(p.name == "osqueryd.results.log" for p in candidate_paths),
        "snapshots_log_exists": any(p.name == "osqueryd.snapshots.log" for p in candidate_paths),
        "recent_records": records,
        "hosts_count": len(hosts),
        "scheduled_queries_seen": sorted(queries)[:20],
    }


_BLOODHOUND_JWT_CACHE: Dict[str, str] = {}


def probe_bloodhound(timeout: float = 5.0) -> Dict[str, Any]:
    base_url = _env("BLOODHOUND_URL").rstrip("/")
    user = _env("BLOODHOUND_ADMIN_USER")
    password = _env("BLOODHOUND_ADMIN_PASSWORD")
    if not base_url:
        return {
            "status": "not_configured",
            "active_protection": False,
            "reachable": False,
            "reason": "BLOODHOUND_URL not configured.",
        }
    try:
        if user and password:
            cache_key = f"{base_url}|{user}"
            jwt = _BLOODHOUND_JWT_CACHE.get(cache_key, "")
            if jwt:
                dst, ddata = _http_request(
                    "GET",
                    f"{base_url}/api/v2/available-domains",
                    headers={"Authorization": f"Bearer {jwt}"},
                    timeout=timeout,
                )
                if dst == 200:
                    domains = ddata.get("data") or []
                    return {
                        "status": "active",
                        "active_protection": True,
                        "reachable": True,
                        "authenticated": True,
                        "base_url": base_url,
                        "domains_count": len(domains),
                        "ad_data_ingested": len(domains) > 0,
                    }
                _BLOODHOUND_JWT_CACHE.pop(cache_key, None)

            lst, ldata = _http_request(
                "POST",
                f"{base_url}/api/v2/login",
                json_body={"login_method": "secret", "username": user, "secret": password},
                timeout=timeout,
            )
            if lst == 200:
                jwt = (ldata.get("data") or {}).get("session_token", "")
                if jwt:
                    _BLOODHOUND_JWT_CACHE[cache_key] = jwt
                dst, ddata = _http_request(
                    "GET",
                    f"{base_url}/api/v2/available-domains",
                    headers={"Authorization": f"Bearer {jwt}"},
                    timeout=timeout,
                )
                domains = (ddata.get("data") or []) if dst == 200 else []
                return {
                    "status": "active",
                    "active_protection": True,
                    "reachable": True,
                    "authenticated": True,
                    "base_url": base_url,
                    "domains_count": len(domains),
                    "ad_data_ingested": len(domains) > 0,
                }
            return {
                "status": "degraded",
                "active_protection": False,
                "reachable": True,
                "http_status": lst,
                "reason": f"BloodHound login returned HTTP {lst}",
            }
        st, _ = _http_request("GET", f"{base_url}/ui/", timeout=timeout)
        return {
            "status": "degraded" if st != 200 else "optional_idle",
            "active_protection": False,
            "reachable": st == 200,
            "authenticated": False,
            "reason": "BloodHound reachable but credentials not configured.",
        }
    except Exception as exc:
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": False,
            "reason": f"BloodHound probe failed: {type(exc).__name__}",
        }


def probe_spiderfoot(timeout: float = 3.0) -> Dict[str, Any]:
    base_url = _env("SPIDERFOOT_URL").rstrip("/")
    if not base_url:
        return {
            "status": "not_configured",
            "active_protection": False,
            "reachable": False,
            "reason": "SPIDERFOOT_URL not configured.",
        }
    try:
        st, _ = _http_request("GET", f"{base_url}/", timeout=timeout)
        if st == 200:
            return {
                "status": "active",
                "active_protection": True,
                "reachable": True,
                "base_url": base_url,
            }
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": True,
            "http_status": st,
        }
    except Exception as exc:
        return {
            "status": "degraded",
            "active_protection": False,
            "reachable": False,
            "reason": f"SpiderFoot probe failed: {type(exc).__name__}",
        }


def probe_all_security_tools() -> Dict[str, Dict[str, Any]]:
    return {
        "arkime_viewer": probe_arkime_viewer(),
        "velociraptor": probe_velociraptor(),
        "fleet": probe_fleet(),
        "osquery": probe_osquery(),
        "bloodhound": probe_bloodhound(),
        "spiderfoot": probe_spiderfoot(),
    }

