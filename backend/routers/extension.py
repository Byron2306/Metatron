"""
Browser Extension API Router
Handles communication with the Seraph AI Browser Defender extension:
- Dynamic threat-intel & operator blocklist sync (/api/extension/blocklist)
- Real phishing / homograph / suspicious-domain heuristics (/api/extension/check-domain)
- Alert ingestion into MongoDB alerts via unified telemetry pipeline (/api/extension/report-alerts)
- In-memory ZIP streaming for extension download (/api/extension/download)
"""

import io
import ipaddress
import logging
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from .dependencies import check_permission, get_current_user, get_db

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/extension",
    tags=["Browser Extension"],
    dependencies=[Depends(get_current_user)],
)

# Curated baseline malicious/phishing/C2 test & known-bad domains seeded into MongoDB on startup
BASELINE_MALICIOUS_DOMAINS: Dict[str, str] = {
    "malware-test.com": "baseline:malware_test_domain",
    "phishing-example.org": "baseline:phishing_test_domain",
    "evil-download.net": "baseline:malware_delivery",
    "credential-steal.xyz": "baseline:credential_harvesting",
    "cryptominer.io": "baseline:browser_cryptominer",
    "ransomware-delivery.com": "baseline:ransomware_dropper",
    "paypal-verify-login.tk": "baseline:brand_impersonation_phishing",
    "microsoft-365-auth.ml": "baseline:credential_phishing",
    "login-secure-update.gq": "baseline:credential_phishing",
    "wallet-restore-seed.cf": "baseline:crypto_drainer",
    "eicar-test-c2.invalid": "baseline:c2_beacon_test",
    "cobalt-beacon-test.invalid": "baseline:c2_beacon_test",
}

# Operator-managed dynamic blocklist (augmented by MongoDB blocked_domains, threat_intel & alerts)
MALICIOUS_DOMAINS: Dict[str, str] = dict(BASELINE_MALICIOUS_DOMAINS)


async def seed_baseline_blocklist(db) -> int:
    """Idempotently seed curated baseline malicious domains into MongoDB blocked_domains if absent."""
    if db is None:
        return 0
    seeded = 0
    now_iso = datetime.now(timezone.utc).isoformat()
    for dom, reason in BASELINE_MALICIOUS_DOMAINS.items():
        try:
            res = await db.blocked_domains.update_one(
                {"domain": dom},
                {
                    "$setOnInsert": {
                        "domain": dom,
                        "reason": reason,
                        "active": True,
                        "source": "seraph_baseline",
                        "created_at": now_iso,
                    }
                },
                upsert=True,
            )
            if getattr(res, "upserted_id", None) is not None:
                seeded += 1
        except Exception:
            continue
    return seeded

HIGH_ABUSE_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".onion", ".bit"}
PHISHING_BRAND_KEYWORDS = (
    "paypal",
    "microsoft",
    "office365",
    "google",
    "apple",
    "icloud",
    "github",
    "amazon",
    "binance",
    "coinbase",
    "metamask",
    "banking",
)
CREDENTIAL_KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "wallet", "auth")
SUSPICIOUS_HOST_PATTERNS = ("dyndns.", "no-ip.", "ngrok.io", "ngrok-free.app", "serveo.net")

extension_alerts: List[Dict[str, Any]] = []
blocked_domains: Dict[str, int] = {}


class DomainCheckRequest(BaseModel):
    domain: str
    url: Optional[str] = None


class DomainCheckResponse(BaseModel):
    domain: str
    is_malicious: bool
    reason: Optional[str] = None
    risk_score: int = 0
    indicators: List[str] = []


class AlertReport(BaseModel):
    alerts: List[Dict[str, Any]]


class AlertReportResponse(BaseModel):
    received: int
    processed: int


def evaluate_domain_risk(domain: str, url: Optional[str] = None) -> Dict[str, Any]:
    """Evaluate a domain/URL using dynamic blocklist and real phishing heuristics."""
    d = str(domain or "").strip().lower().rstrip(".")
    u = str(url or "").strip().lower()
    indicators: List[str] = []
    score = 0

    if not d:
        return {"is_malicious": False, "reason": None, "risk_score": 0, "indicators": []}

    # Skip local loopback / SERAPH host
    if d in {"localhost", "127.0.0.1", "::1"} or d.endswith(".local") or d.endswith(".ts.net"):
        return {"is_malicious": False, "reason": None, "risk_score": 0, "indicators": []}

    if d in MALICIOUS_DOMAINS:
        return {
            "is_malicious": True,
            "reason": MALICIOUS_DOMAINS[d],
            "risk_score": 100,
            "indicators": ["operator_blocklist"],
        }

    # Punycode / IDN homograph check
    if "xn--" in d:
        indicators.append("punycode_homograph")
        score += 65

    # IP-literal host with credential/login path
    try:
        ip_obj = ipaddress.ip_address(d.strip("[]"))
        if not ip_obj.is_loopback and not ip_obj.is_link_local:
            if any(kw in u for kw in CREDENTIAL_KEYWORDS):
                indicators.append("ip_literal_credential_url")
                score += 80
            else:
                indicators.append("raw_public_ip_navigation")
                score += 25
    except ValueError:
        pass

    # High-abuse TLD
    for tld in HIGH_ABUSE_TLDS:
        if d.endswith(tld):
            indicators.append(f"high_abuse_tld:{tld}")
            score += 60
            break

    # Dynamic DNS / tunneling host
    for pat in SUSPICIOUS_HOST_PATTERNS:
        if pat in d:
            indicators.append(f"suspicious_host_pattern:{pat}")
            score += 55
            break

    # Brand impersonation in subdomain or lookalike (e.g. paypal-secure-login.evil.com)
    parts = [p for p in d.split(".") if p]
    if len(parts) >= 2:
        reg_domain = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2])
        for brand in PHISHING_BRAND_KEYWORDS:
            # Brand appears in subdomain or hyphenated non-official domain
            if brand in subdomain and brand not in reg_domain:
                indicators.append(f"brand_impersonation_subdomain:{brand}")
                score += 70
                break
            if brand in parts[-2] and parts[-2] != brand and any(kw in d for kw in CREDENTIAL_KEYWORDS):
                indicators.append(f"brand_credential_lure:{brand}")
                score += 75
                break

        if len(parts) >= 5 and any(kw in d for kw in CREDENTIAL_KEYWORDS):
            indicators.append("excessive_subdomain_depth")
            score += 45

    score = min(100, score)
    is_mal = score >= 65
    reason = "; ".join(indicators) if is_mal else None
    return {
        "is_malicious": is_mal,
        "reason": reason,
        "risk_score": score,
        "indicators": indicators,
    }


@router.get("/blocklist")
async def get_blocklist():
    """Return dynamic domain blocklist synced from MongoDB threat intel and operator entries."""
    domains: Dict[str, str] = dict(MALICIOUS_DOMAINS)
    db = get_db()
    if db is not None:
        try:
            docs = await db.blocked_domains.find({"active": {"$ne": False}}, {"_id": 0}).to_list(2000)
            for doc in docs:
                dom = str(doc.get("domain") or "").strip().lower()
                if dom:
                    domains[dom] = str(doc.get("reason") or "blocked_domain")
        except Exception:
            pass
        try:
            ti_docs = await db.threat_intel.find(
                {"type": {"$in": ["domain", "hostname", "url"]}},
                {"_id": 0, "value": 1, "indicator": 1, "reason": 1, "source": 1},
            ).to_list(2000)
            for doc in ti_docs:
                dom = str(doc.get("value") or doc.get("indicator") or "").strip().lower()
                if dom and "." in dom and "/" not in dom:
                    domains.setdefault(dom, f"threat_intel:{doc.get('source', 'feed')}")
        except Exception:
            pass
        try:
            alert_docs = await db.alerts.find(
                {"severity": {"$in": ["critical", "high"]}, "domain": {"$exists": True, "$ne": ""}},
                {"_id": 0, "domain": 1, "title": 1},
            ).to_list(500)
            for doc in alert_docs:
                dom = str(doc.get("domain") or "").strip().lower()
                if dom and "." in dom and "/" not in dom:
                    domains.setdefault(dom, f"alert:{doc.get('title', 'high_severity_alert')}")
        except Exception:
            pass

    return {
        "domains": [{"domain": k, "reason": v} for k, v in sorted(domains.items())],
        "count": len(domains),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/check-domain", response_model=DomainCheckResponse)
async def check_domain(request: DomainCheckRequest):
    """Check a domain/URL against MongoDB threat intel, operator blocklist, and phishing heuristics."""
    domain = request.domain.lower().strip().rstrip(".")
    db = get_db()
    if db is not None:
        try:
            doc = await db.blocked_domains.find_one({"domain": domain, "active": {"$ne": False}}, {"_id": 0})
            if doc:
                return DomainCheckResponse(
                    domain=domain,
                    is_malicious=True,
                    reason=str(doc.get("reason") or "Blocked by SERAPH threat intelligence"),
                    risk_score=100,
                    indicators=["mongodb_blocklist"],
                )
        except Exception:
            pass

    res = evaluate_domain_risk(domain, request.url)
    return DomainCheckResponse(
        domain=domain,
        is_malicious=bool(res["is_malicious"]),
        reason=res["reason"],
        risk_score=int(res["risk_score"]),
        indicators=list(res["indicators"]),
    )


@router.post("/report-alerts", response_model=AlertReportResponse)
async def report_alerts(report: AlertReport):
    """Receive alert reports from browser extensions and persist into unified MongoDB alerts."""
    global extension_alerts
    db = get_db()
    processed = 0

    for alert in report.alerts:
        now_iso = datetime.now(timezone.utc).isoformat()
        alert["received_at"] = now_iso
        alert["source"] = "browser_extension"
        extension_alerts.append(alert)
        processed += 1

        domain = str(alert.get("domain") or "unknown").lower()
        if alert.get("type") in {"blocked_navigation", "phishing_blocked", "malware_blocked"}:
            blocked_domains[domain] = blocked_domains.get(domain, 0) + 1

        try:
            try:
                from telemetry_pipeline import telemetry_pipeline
            except ImportError:
                from backend.telemetry_pipeline import telemetry_pipeline

            if db is not None and telemetry_pipeline._db is None:
                telemetry_pipeline.set_database(db)

            await telemetry_pipeline.ingest_normalized_alert(
                {
                    "source": "browser_extension",
                    "title": f"Browser Shield: {alert.get('type', 'threat')} ({domain})",
                    "rule_name": str(alert.get("type") or "browser_threat"),
                    "message": str(alert.get("reason") or alert.get("url") or f"Blocked browser threat on {domain}"),
                    "severity": str(alert.get("severity") or "high").lower(),
                    "host_id": "lenovo-browser",
                    "domain": domain,
                    "mitre_technique": "T1566" if "phish" in str(alert.get("type", "")).lower() else "T1189",
                    "mitre_tactic": "Initial Access",
                    "timestamp": now_iso,
                },
                evaluate_sigma=False,
                correlate=True,
            )
        except Exception as exc:
            logger.debug("Browser alert pipeline ingest skipped: %s", exc)

    if len(extension_alerts) > 10000:
        extension_alerts = extension_alerts[-10000:]

    logger.info("Received %s alerts from browser extension", processed)
    return AlertReportResponse(received=len(report.alerts), processed=processed)


@router.get("/alerts")
async def get_extension_alerts(limit: int = 100):
    return {
        "alerts": extension_alerts[-limit:],
        "total": len(extension_alerts),
        "blocked_domains": blocked_domains,
    }


@router.get("/stats")
async def get_extension_stats():
    return {
        "total_alerts": len(extension_alerts),
        "blocked_domains_count": len(blocked_domains),
        "top_blocked_domains": sorted(blocked_domains.items(), key=lambda x: x[1], reverse=True)[:10],
        "alert_types": _count_alert_types(),
    }


def _count_alert_types() -> Dict[str, int]:
    type_counts: Dict[str, int] = {}
    for alert in extension_alerts:
        alert_type = alert.get("type", "unknown")
        type_counts[alert_type] = type_counts.get(alert_type, 0) + 1
    return type_counts


def _extension_candidates() -> list[Path]:
    return [
        Path("/app/frontend/public/downloads/seraph-extension.zip"),
        Path("/app/backend/frontend/public/downloads/seraph-extension.zip"),
        Path("/workspace/frontend/public/downloads/seraph-extension.zip"),
        Path.cwd() / "frontend/public/downloads/seraph-extension.zip",
    ]


def _extension_source_dirs() -> list[Path]:
    repo_root = Path(__file__).resolve().parent.parent.parent
    return [
        repo_root / "frontend/public/downloads/seraph-extension",
        Path("/app/frontend/public/downloads/seraph-extension"),
        Path("/app/backend/frontend/public/downloads/seraph-extension"),
        Path("/workspace/frontend/public/downloads/seraph-extension"),
        Path.cwd() / "frontend/public/downloads/seraph-extension",
    ]


def _build_zip_bytes(src_dir: Path) -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for file_path in sorted(src_dir.rglob("*")):
            if file_path.is_file():
                archive.write(file_path, file_path.relative_to(src_dir))
    buf.seek(0)
    return buf


@router.get("/download")
async def download_extension():
    """Download the browser extension zip file (streams fresh in-memory ZIP from source folder)."""
    src_dir = next((d for d in _extension_source_dirs() if d.exists() and d.is_dir()), None)
    if src_dir is not None:
        buf = _build_zip_bytes(src_dir)
        return StreamingResponse(
            buf,
            media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="seraph-extension.zip"'},
        )

    for candidate in _extension_candidates():
        if candidate.exists():
            return FileResponse(
                path=str(candidate),
                filename="seraph-extension.zip",
                media_type="application/zip",
            )

    raise HTTPException(
        status_code=404,
        detail="Extension package not found. Expected source folder under frontend/public/downloads/seraph-extension.",
    )


@router.post("/add-malicious-domain", dependencies=[Depends(check_permission("write"))])
async def add_malicious_domain(domain: str, reason: str):
    clean = domain.lower().strip().rstrip(".")
    MALICIOUS_DOMAINS[clean] = reason
    db = get_db()
    if db is not None:
        await db.blocked_domains.update_one(
            {"domain": clean},
            {"$set": {"domain": clean, "reason": reason, "active": True, "updated_at": datetime.now(timezone.utc).isoformat()}},
            upsert=True,
        )
    return {"status": "added", "domain": clean}


@router.delete("/remove-malicious-domain", dependencies=[Depends(check_permission("write"))])
async def remove_malicious_domain(domain: str):
    clean = domain.lower().strip().rstrip(".")
    removed = False
    if clean in MALICIOUS_DOMAINS:
        del MALICIOUS_DOMAINS[clean]
        removed = True
    db = get_db()
    if db is not None:
        res = await db.blocked_domains.delete_one({"domain": clean})
        if res.deleted_count > 0:
            removed = True
    if not removed:
        raise HTTPException(status_code=404, detail="Domain not found")
    return {"status": "removed", "domain": clean}
