"""Unified Live Telemetry & Alert Pipeline for SERAPH.

Continuously ingests and normalizes telemetry from:
- Suricata (eve.json)
- Falco (falco_alerts.json)
- Zeek (conn.log, dns.log, notice.log)
- Unified Agent telemetry
- Deception, Ransomware Canaries, FIM, Automated YARA, and Linux Identity monitors

Applies built-in noise suppression, rolling fingerprint deduplication,
live Linux/network Sigma rule evaluation, MongoDB persistence (alerts, threats,
incidents), incident correlation, and Elasticsearch security-events indexing.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Known-benign domains and suffixes exempt from DGA alerts
BENIGN_DOMAIN_SUFFIXES: Tuple[str, ...] = (
    ".hf.space",
    ".huggingface.co",
    ".firefox.com",
    ".mozilla.com",
    ".mozilla.org",
    ".mozilla.net",
    ".google.com",
    ".googleapis.com",
    ".gstatic.com",
    ".googleusercontent.com",
    ".cloudflare.com",
    ".cloudflare-dns.com",
    ".github.com",
    ".githubusercontent.com",
    ".githubassets.com",
    ".ubuntu.com",
    ".debian.org",
    ".docker.io",
    ".docker.com",
    ".amazonaws.com",
    ".microsoft.com",
    ".windows.com",
    ".apple.com",
    ".icloud.com",
    ".pypi.org",
    ".pythonhosted.org",
    ".npmjs.org",
    ".letsencrypt.org",
    ".akamaiedge.net",
    ".akadns.net",
    ".fastly.net",
    ".cloudfront.net",
    ".tailscale.com",
    ".ts.net",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".arpa",
    ".localhost",
)

BENIGN_EXACT_DOMAINS = {
    "localhost",
    "detectportal.firefox.com",
    "connectivity-check.ubuntu.com",
    "nmcheck.gnome.org",
}

SURICATA_DECODER_NOISE_PATTERNS = (
    "suricata http unable to match response to request",
    "suricata stream",
    "suricata tcp",
    "suricata applayer",
    "suricata http",
    "suricata tls",
    "suricata dns",
    "suricata icmpv4",
    "suricata icmpv6",
    "suricata ipv4",
    "suricata ipv6",
    "suricata ethernet",
)

_VOWELS = frozenset("aeiou")
_HEX_RE = re.compile(r"^[0-9a-f]+$")


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_internal_bridge_ip(ip_str: Optional[str]) -> bool:
    """Return True for loopback, link-local, or Docker bridge private ranges."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in ipaddress.ip_network("172.16.0.0/12"):
            return True
    return False


def is_benign_domain(domain: str) -> bool:
    """Return True if domain matches a known-benign exact domain or suffix."""
    d = str(domain or "").strip().lower().rstrip(".")
    if not d:
        return True
    if d in BENIGN_EXACT_DOMAINS:
        return True
    for suffix in BENIGN_DOMAIN_SUFFIXES:
        bare = suffix.lstrip(".")
        if d == bare or d.endswith(suffix):
            return True
    return False


def is_dga_domain(domain: str) -> Tuple[bool, Dict[str, Any]]:
    """Detect likely DGA domains using entropy, consonant/vowel ratio, length, and allowlist.

    Returns (is_dga, metrics_dict).
    """
    d = str(domain or "").strip().lower().rstrip(".")
    if not d or "." not in d or is_benign_domain(d):
        return False, {"domain": d, "reason": "allowlisted_or_invalid"}

    parts = [p for p in d.split(".") if p]
    if len(parts) < 2:
        return False, {"domain": d, "reason": "single_label"}

    tld = parts[-1]
    candidate_labels = parts[:-1]
    sld = candidate_labels[-1]
    label = sld if len(sld) >= len(candidate_labels[0]) else candidate_labels[0]

    if len(label) < 11:
        return False, {"domain": d, "label": label, "length": len(label), "reason": "too_short"}

    if label.count("-") >= 2:
        return False, {"domain": d, "label": label, "reason": "hyphenated_slug"}

    clean = label.replace("-", "")
    if not clean:
        return False, {"domain": d, "label": label, "reason": "empty"}

    entropy = shannon_entropy(clean)
    alpha = [c for c in clean if c.isalpha()]
    digits = [c for c in clean if c.isdigit()]
    vowels = [c for c in alpha if c in _VOWELS]
    consonants = [c for c in alpha if c not in _VOWELS]

    consonant_ratio = (len(consonants) / len(alpha)) if alpha else 1.0
    vowel_ratio = (len(vowels) / len(alpha)) if alpha else 0.0
    digit_ratio = len(digits) / len(clean)

    max_cons_run = 0
    cur_run = 0
    for c in clean:
        if c.isalpha() and c not in _VOWELS:
            cur_run += 1
            if cur_run > max_cons_run:
                max_cons_run = cur_run
        else:
            cur_run = 0

    metrics = {
        "domain": d,
        "label": label,
        "tld": tld,
        "length": len(label),
        "entropy": round(entropy, 3),
        "consonant_ratio": round(consonant_ratio, 3),
        "vowel_ratio": round(vowel_ratio, 3),
        "digit_ratio": round(digit_ratio, 3),
        "max_consonant_run": max_cons_run,
    }

    high_entropy = entropy >= 3.55
    unnatural_chars = (
        consonant_ratio >= 0.78
        or vowel_ratio <= 0.15
        or max_cons_run >= 5
        or (digit_ratio >= 0.25 and entropy >= 3.7)
    )
    if high_entropy and unnatural_chars and not _HEX_RE.match(clean):
        metrics["reason"] = "high_entropy_dga"
        return True, metrics

    if len(clean) >= 16 and entropy >= 3.95 and (vowel_ratio <= 0.22 or digit_ratio >= 0.30):
        metrics["reason"] = "extreme_entropy_dga"
        return True, metrics

    metrics["reason"] = "benign_distribution"
    return False, metrics


class NoiseFilter:
    """Built-in high-precision noise suppression for Falco, Suricata, and Zeek."""

    @staticmethod
    def should_suppress_falco(event: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        rule = str(event.get("rule") or event.get("rule_name") or "").lower()
        output = str(event.get("output") or event.get("message") or "").lower()
        fields = event.get("output_fields") or {}
        proc_name = str(
            fields.get("proc.name")
            or event.get("proc_name")
            or event.get("process_name")
            or ""
        ).lower()
        cmdline = str(
            fields.get("proc.cmdline")
            or event.get("cmdline")
            or ""
        ).lower()
        fd_name = str(
            fields.get("fd.name")
            or event.get("file_path")
            or ""
        ).lower()
        container_name = str(
            fields.get("container.name")
            or event.get("container_name")
            or ""
        ).lower()

        is_pg_isready = (
            proc_name == "pg_isready"
            or "pg_isready" in cmdline
            or "pg_isready" in output
        )
        touches_shadow = "/etc/shadow" in fd_name or "/etc/shadow" in output or "sensitive file" in rule
        if is_pg_isready and (touches_shadow or "postgres" in container_name or "bloodhound" in container_name):
            return True, "suppressed_falco_pg_isready_shadow_healthcheck"

        # Suppress pytest temporary file / test runner noise
        if (
            "pytest-of-" in fd_name
            or "/tmp/pytest-" in fd_name
            or "pytest-of-" in output
            or "/tmp/pytest-" in output
            or proc_name in {"pytest", "py.test"}
        ):
            return True, "suppressed_falco_pytest_temp_noise"

        # Suppress benign packet-socket creation by SERAPH's own network sensors
        if "packet socket created" in rule:
            sensor_procs = {"capture", "arp-scan", "suricata", "zeek", "tcpdump", "arkime"}
            sensor_containers = {"seraph-arkime-capture", "seraph-suricata", "seraph-zeek", "seraph-unified-agent"}
            if proc_name in sensor_procs or container_name in sensor_containers or any(sp in output for sp in ("capture ", "arp-scan")):
                return True, "suppressed_falco_benign_sensor_packet_socket"

        return False, None

    @staticmethod
    def should_suppress_suricata(event: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        alert = event.get("alert") if isinstance(event.get("alert"), dict) else event
        signature = str(alert.get("signature") or event.get("signature") or "").strip()
        sig_lower = signature.lower()
        sig_id = int(alert.get("signature_id") or event.get("signature_id") or 0)
        try:
            severity = int(alert.get("severity") or event.get("severity") or 3)
        except (TypeError, ValueError):
            severity = 3

        dest_port = int(event.get("dest_port") or alert.get("dest_port") or 0)
        src_port = int(event.get("src_port") or alert.get("src_port") or 0)

        if (dest_port == 27017 or src_port == 27017) and (
            sig_id == 2100498 or "id check returned root" in sig_lower
        ):
            return True, "suppressed_suricata_mongodb_27017_root_id_fp"

        if sig_id == 2221034 or "unrecognized authorization method" in sig_lower:
            return True, "suppressed_suricata_es_auth_decoder_2221034"

        src_ip = str(event.get("src_ip") or alert.get("src_ip") or "")
        dst_ip = str(event.get("dest_ip") or alert.get("dest_ip") or "")
        if (sig_id == 2006380 or "outgoing basic auth" in sig_lower) and (
            is_internal_bridge_ip(src_ip) and is_internal_bridge_ip(dst_ip)
        ):
            return True, "suppressed_suricata_internal_bridge_basic_auth"

        if severity >= 3:
            if any(pat in sig_lower for pat in SURICATA_DECODER_NOISE_PATTERNS):
                return True, "suppressed_suricata_sev3_decoder_noise"
            if "unable to match response to request" in sig_lower:
                return True, "suppressed_suricata_http_decoder_noise"

        return False, None

    @staticmethod
    def should_suppress_zeek_beacon(src_ip: str, dst_ip: str) -> Tuple[bool, Optional[str]]:
        if is_internal_bridge_ip(src_ip) and is_internal_bridge_ip(dst_ip):
            return True, "suppressed_zeek_internal_bridge_beacon"
        return False, None


def _severity_from_falco(priority: str) -> str:
    p = str(priority or "").lower()
    if p in {"emergency", "alert", "critical"}:
        return "critical"
    if p in {"error", "high"}:
        return "high"
    if p in {"warning", "warn", "notice", "medium"}:
        return "medium"
    return "low"


def _severity_from_suricata(sev: Any, alert: Optional[Dict[str, Any]] = None) -> str:
    if isinstance(alert, dict):
        sig = str(alert.get("signature") or "").strip().upper()
        meta = alert.get("metadata") if isinstance(alert.get("metadata"), dict) else {}
        sig_sevs = [str(v).lower() for v in (meta.get("signature_severity") or [])]
        if sig.startswith("ET INFO") or sig.startswith("SURICATA ") or "informational" in sig_sevs:
            return "low"
        if "minor" in sig_sevs:
            return "medium"
    try:
        s = int(sev)
    except (TypeError, ValueError):
        return "medium"
    if s <= 1:
        return "critical"
    if s == 2:
        return "high"
    if s == 3:
        return "medium"
    return "low"


def _mitre_for_event(source: str, title: str, tags: Optional[List[str]] = None) -> Tuple[Optional[str], Optional[str]]:
    text = f"{title} {' '.join(tags or [])}".lower()
    for tag in tags or []:
        m = re.search(r"(T\d{4}(?:\.\d{3})?)", str(tag), re.IGNORECASE)
        if m:
            return m.group(1).upper(), None

    if "shadow" in text or "credential" in text or "sudoers" in text or "authorized_keys" in text:
        return "T1003", "Credential Access"
    if "reverse shell" in text or "shell" in text or "bash" in text or "exec" in text:
        return "T1059", "Execution"
    if "dga" in text or "beacon" in text or "c2" in text or "command and control" in text:
        return "T1071", "Command and Control"
    if "dns tunnel" in text or "exfil" in text:
        return "T1048", "Exfiltration"
    if "basic auth" in text or "unencrypted" in text or "cleartext" in text:
        return "T1552", "Credential Access"
    if (
        "canary" in text
        or "ransomware" in text
        or re.search(r"\bencrypt(?:ed|ing|ion|or)?\b", text)
    ):
        return "T1486", "Impact"
    if "decoy" in text or "honeypot" in text or "scan" in text:
        return "T1046", "Discovery"
    if "yara" in text or "malware" in text or "eicar" in text or "webshell" in text:
        return "T1204", "Execution"
    if "brute" in text or "failed password" in text or "auth failure" in text:
        return "T1110", "Credential Access"
    if "uid 0" in text or "privilege" in text:
        return "T1078", "Privilege Escalation"
    if "fim" in text or "integrity" in text:
        return "T1565", "Impact"
    return None, None


class TelemetryPipeline:
    """Unified background telemetry ingestion, suppression, dedup, Sigma, and correlation pipeline."""

    def __init__(
        self,
        db=None,
        dedup_window_seconds: int = 300,
        poll_interval_seconds: float = 15.0,
        enable_es_indexing: bool = True,
    ) -> None:
        self._db = db
        self.dedup_window_seconds = dedup_window_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self.enable_es_indexing = enable_es_indexing
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._file_offsets: Dict[str, int] = {}
        self._dedup_cache: Dict[str, Tuple[float, str]] = {}
        self.stats: Dict[str, int] = {
            "events_ingested": 0,
            "events_suppressed": 0,
            "alerts_created": 0,
            "alerts_deduplicated": 0,
            "threats_created": 0,
            "sigma_matches": 0,
            "incidents_updated": 0,
            "es_indexed": 0,
            "errors": 0,
        }
        self.last_error: Optional[str] = None
        self.last_error_at: Optional[str] = None
        self.last_persisted_at: Optional[str] = None
        self.consecutive_errors: int = 0

    def set_database(self, db) -> None:
        self._db = db

    def _fingerprint(self, alert: Dict[str, Any]) -> str:
        key_parts = [
            str(alert.get("source") or ""),
            str(alert.get("rule_name") or alert.get("title") or ""),
            str(alert.get("source_ip") or ""),
            str(alert.get("dest_ip") or ""),
            str(alert.get("host_id") or alert.get("agent_id") or ""),
            str(alert.get("process_name") or ""),
            str(alert.get("file_path") or ""),
        ]
        raw = "|".join(p.lower().strip() for p in key_parts)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _prune_dedup_cache(self, now: float) -> None:
        cutoff = now - self.dedup_window_seconds
        stale = [fp for fp, (ts, _) in self._dedup_cache.items() if ts < cutoff]
        for fp in stale:
            self._dedup_cache.pop(fp, None)

    def normalize_falco_event(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        suppressed, _reason = NoiseFilter.should_suppress_falco(raw)
        if suppressed:
            self.stats["events_suppressed"] += 1
            return None

        fields = raw.get("output_fields") or {}
        rule = str(raw.get("rule") or "Falco Alert")
        output = str(raw.get("output") or "")
        severity = _severity_from_falco(str(raw.get("priority") or "warning"))
        tags = raw.get("tags") if isinstance(raw.get("tags"), list) else []
        technique, tactic = _mitre_for_event("falco", rule, tags)

        return {
            "source": "falco",
            "title": rule,
            "rule_name": rule,
            "message": output[:1000],
            "severity": severity,
            "host_id": str(raw.get("hostname") or fields.get("container.name") or "lenovo-host"),
            "process_name": str(fields.get("proc.name") or ""),
            "pid": fields.get("proc.pid"),
            "cmdline": str(fields.get("proc.cmdline") or ""),
            "file_path": str(fields.get("fd.name") or ""),
            "source_ip": str(fields.get("fd.cip") or ""),
            "dest_ip": str(fields.get("fd.sip") or ""),
            "mitre_technique": technique,
            "mitre_tactic": tactic,
            "timestamp": str(raw.get("time") or datetime.now(timezone.utc).isoformat()),
            "raw": raw,
        }

    def normalize_suricata_event(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if raw.get("event_type") and raw.get("event_type") != "alert":
            return None
        suppressed, _reason = NoiseFilter.should_suppress_suricata(raw)
        if suppressed:
            self.stats["events_suppressed"] += 1
            return None

        alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else raw
        sig = str(alert.get("signature") or "Suricata Alert")
        severity = _severity_from_suricata(alert.get("severity"), alert)
        technique, tactic = _mitre_for_event("suricata", sig, [str(alert.get("category") or "")])

        return {
            "source": "suricata",
            "title": sig,
            "rule_name": sig,
            "message": f"{sig} ({raw.get('src_ip', '?')}:{raw.get('src_port', '')} -> {raw.get('dest_ip', '?')}:{raw.get('dest_port', '')})",
            "severity": severity,
            "host_id": str(raw.get("host") or "lenovo-host"),
            "source_ip": str(raw.get("src_ip") or ""),
            "dest_ip": str(raw.get("dest_ip") or ""),
            "dest_port": raw.get("dest_port"),
            "proto": str(raw.get("proto") or ""),
            "signature_id": alert.get("signature_id"),
            "mitre_technique": technique,
            "mitre_tactic": tactic,
            "timestamp": str(raw.get("timestamp") or datetime.now(timezone.utc).isoformat()),
            "raw": raw,
        }

    def normalize_zeek_dns_event(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        query = str(raw.get("query") or "").strip()
        if not query:
            return None
        dga, metrics = is_dga_domain(query)
        if not dga:
            self.stats["events_suppressed"] += 1
            return None

        src_ip = str(raw.get("id.orig_h") or raw.get("src_ip") or "")
        dst_ip = str(raw.get("id.resp_h") or raw.get("dest_ip") or "")
        return {
            "source": "zeek_dns",
            "title": f"Suspected DGA Domain Query: {query}",
            "rule_name": "zeek_dga_detection",
            "message": f"High-entropy DGA domain {query} (entropy={metrics.get('entropy')}, cons_ratio={metrics.get('consonant_ratio')})",
            "severity": "high",
            "host_id": src_ip or "lenovo-host",
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "domain": query,
            "mitre_technique": "T1568.002",
            "mitre_tactic": "Command and Control",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metrics": metrics,
        }

    def _run_live_sigma(self, normalized: Dict[str, Any]) -> List[Dict[str, Any]]:
        try:
            try:
                from sigma_engine import sigma_engine
            except ImportError:
                from backend.sigma_engine import sigma_engine

            if not getattr(sigma_engine, "rules", None):
                try:
                    sigma_engine.load_rules()
                except Exception:
                    pass
            sigma_event = {
                "Image": normalized.get("process_name") or "",
                "CommandLine": normalized.get("cmdline") or normalized.get("message") or "",
                "TargetFilename": normalized.get("file_path") or "",
                "SourceIp": normalized.get("source_ip") or "",
                "DestinationIp": normalized.get("dest_ip") or "",
                "DestinationPort": normalized.get("dest_port") or "",
                "QueryName": normalized.get("domain") or "",
                "process_name": normalized.get("process_name") or "",
                "cmdline": normalized.get("cmdline") or "",
                "file_path": normalized.get("file_path") or "",
                "rule": normalized.get("rule_name") or normalized.get("title") or "",
                "message": normalized.get("message") or "",
                "source": normalized.get("source") or "",
            }
            res = sigma_engine.evaluate_live_event(sigma_event, max_matches=5)
            return res.get("matches") or []
        except Exception as exc:
            logger.debug("Live Sigma evaluation skipped: %s", exc)
            return []

    async def _index_to_elasticsearch(self, doc: Dict[str, Any]) -> bool:
        if not self.enable_es_indexing:
            return False
        es_url = os.environ.get("ELASTICSEARCH_URL", "").strip().rstrip("/")
        if not es_url:
            return False
        try:
            import urllib.request

            index_name = os.environ.get("SERAPH_ES_SECURITY_INDEX", "security-events")
            url = f"{es_url}/{index_name}/_doc"
            payload = {k: v for k, v in doc.items() if k not in {"_id", "raw"}}
            payload["@timestamp"] = payload.get("timestamp") or datetime.now(timezone.utc).isoformat()
            data = json.dumps(payload, default=str).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            api_key = os.environ.get("ELASTICSEARCH_API_KEY", "").strip()
            if api_key:
                headers["Authorization"] = f"ApiKey {api_key}"
            else:
                es_user = os.environ.get("ELASTICSEARCH_USERNAME", "").strip()
                es_pass = os.environ.get("ELASTICSEARCH_PASSWORD", "").strip()
                if es_user and es_pass:
                    import base64
                    token = base64.b64encode(f"{es_user}:{es_pass}".encode("utf-8")).decode("ascii")
                    headers["Authorization"] = f"Basic {token}"

            def _post() -> bool:
                req = urllib.request.Request(url, data=data, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=3) as resp:
                    return 200 <= resp.status < 300

            ok = await asyncio.to_thread(_post)
            if ok:
                self.stats["es_indexed"] += 1
            return ok
        except Exception:
            return False

    async def ingest_normalized_alert(
        self,
        normalized: Dict[str, Any],
        *,
        evaluate_sigma: bool = True,
        correlate: bool = True,
    ) -> Dict[str, Any]:
        now = time.time()
        self._prune_dedup_cache(now)
        self.stats["events_ingested"] += 1

        if not normalized.get("mitre_technique"):
            tech, tactic = _mitre_for_event(
                str(normalized.get("source") or ""),
                str(normalized.get("title") or normalized.get("rule_name") or ""),
            )
            if tech:
                normalized["mitre_technique"] = tech
            if tactic and not normalized.get("mitre_tactic"):
                normalized["mitre_tactic"] = tactic

        sigma_matches: List[Dict[str, Any]] = []
        if evaluate_sigma and normalized.get("source") != "sigma":
            sigma_matches = self._run_live_sigma(normalized)
            if sigma_matches:
                self.stats["sigma_matches"] += len(sigma_matches)
                normalized["sigma_matches"] = [m.get("title") for m in sigma_matches]
                if not normalized.get("mitre_technique"):
                    for m in sigma_matches:
                        techs = m.get("attack_techniques") or []
                        if techs:
                            normalized["mitre_technique"] = techs[0]
                            break

        fp = self._fingerprint(normalized)
        now_iso = datetime.now(timezone.utc).isoformat()

        if fp in self._dedup_cache:
            _prev_ts, existing_id = self._dedup_cache[fp]
            self._dedup_cache[fp] = (now, existing_id)
            self.stats["alerts_deduplicated"] += 1
            if self._db is not None:
                await self._db.alerts.update_one(
                    {"id": existing_id},
                    {"$inc": {"hit_count": 1}, "$set": {"last_seen": now_iso}},
                )
            return {
                "status": "deduplicated",
                "alert_id": existing_id,
                "fingerprint": fp,
                "sigma_matches": sigma_matches,
            }

        alert_id = str(normalized.get("id") or f"alert_{uuid.uuid4().hex[:12]}")
        self._dedup_cache[fp] = (now, alert_id)

        alert_doc = {
            "id": alert_id,
            "fingerprint": fp,
            "type": str(normalized.get("type") or normalized.get("category") or normalized.get("source") or "security_alert"),
            "source": normalized.get("source", "telemetry"),
            "title": normalized.get("title", "Security Alert"),
            "rule_name": normalized.get("rule_name") or normalized.get("title", "Security Alert"),
            "message": normalized.get("message", ""),
            "severity": str(normalized.get("severity", "medium")).lower(),
            "status": "open",
            "host_id": normalized.get("host_id") or normalized.get("agent_id") or "lenovo-host",
            "agent_id": normalized.get("agent_id") or normalized.get("host_id") or "",
            "source_ip": normalized.get("source_ip", ""),
            "dest_ip": normalized.get("dest_ip", ""),
            "dest_port": normalized.get("dest_port"),
            "process_name": normalized.get("process_name", ""),
            "pid": normalized.get("pid"),
            "cmdline": normalized.get("cmdline", ""),
            "file_path": normalized.get("file_path", ""),
            "domain": normalized.get("domain", ""),
            "mitre_technique": normalized.get("mitre_technique"),
            "mitre_tactic": normalized.get("mitre_tactic"),
            "sigma_matches": normalized.get("sigma_matches", []),
            "hit_count": 1,
            "first_seen": now_iso,
            "last_seen": now_iso,
            "created_at": now_iso,
            "timestamp": normalized.get("timestamp") or now_iso,
        }

        if self._db is not None:
            try:
                await self._db.alerts.insert_one(dict(alert_doc))
                self.stats["alerts_created"] += 1
                self.last_persisted_at = now_iso
                self.consecutive_errors = 0
            except Exception as exc:
                self.stats["errors"] += 1
                self.consecutive_errors += 1
                self.last_error = str(exc)
                self.last_error_at = datetime.now(timezone.utc).isoformat()
                raise

            if alert_doc["severity"] in {"high", "critical"}:
                threat_doc = {
                    "id": f"threat_{uuid.uuid4().hex[:12]}",
                    "alert_id": alert_id,
                    "name": alert_doc["title"],
                    "description": alert_doc["message"],
                    "type": alert_doc["source"],
                    "severity": alert_doc["severity"],
                    "status": "active",
                    "source_ip": alert_doc["source_ip"],
                    "target_ip": alert_doc["dest_ip"],
                    "host_id": alert_doc["host_id"],
                    "mitre_technique": alert_doc["mitre_technique"],
                    "mitre_tactic": alert_doc["mitre_tactic"],
                    "indicators": [
                        v for v in (alert_doc["source_ip"], alert_doc["dest_ip"], alert_doc["domain"]) if v
                    ],
                    "created_at": now_iso,
                    "timestamp": now_iso,
                }
                await self._db.threats.insert_one(threat_doc)
                self.stats["threats_created"] += 1

            if correlate:
                try:
                    try:
                        from threat_correlation import correlation_engine
                    except ImportError:
                        from backend.threat_correlation import correlation_engine

                    incidents = await correlation_engine.correlate_alerts_to_incidents(self._db)
                    self.stats["incidents_updated"] += len(incidents)
                except Exception as exc:
                    logger.debug("Incident correlation skipped: %s", exc)
        else:
            self.stats["alerts_created"] += 1

        if alert_doc["severity"] in {"medium", "high", "critical"}:
            await self._index_to_elasticsearch(alert_doc)

        return {
            "status": "created",
            "alert_id": alert_id,
            "fingerprint": fp,
            "alert": alert_doc,
            "sigma_matches": sigma_matches,
        }

    def _read_new_lines(self, path: Path, max_lines: int = 500) -> List[str]:
        if not path.exists() or not path.is_file():
            return []
        key = str(path)
        size = path.stat().st_size
        offset = self._file_offsets.get(key, 0)
        if offset > size:
            offset = 0
        if key not in self._file_offsets and size > 262144:
            offset = size - 262144
        lines: List[str] = []
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            fh.seek(offset)
            for _ in range(max_lines):
                line = fh.readline()
                if not line:
                    break
                lines.append(line.strip())
            self._file_offsets[key] = fh.tell()
        return lines

    async def poll_once(self) -> Dict[str, Any]:
        ingested = 0
        suppressed_before = self.stats["events_suppressed"]

        suricata_path = Path(os.environ.get("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"))
        for line in self._read_new_lines(suricata_path):
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            norm = self.normalize_suricata_event(raw)
            if norm:
                await self.ingest_normalized_alert(norm, correlate=False)
                ingested += 1

        falco_path = Path(os.environ.get("FALCO_ALERTS_PATH", "/var/log/falco/falco_alerts.json"))
        for line in self._read_new_lines(falco_path):
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            norm = self.normalize_falco_event(raw)
            if norm:
                await self.ingest_normalized_alert(norm, correlate=False)
                ingested += 1

        zeek_dns_path = Path(os.environ.get("ZEEK_DNS_LOG_PATH", "/var/log/zeek/dns.log"))
        for line in self._read_new_lines(zeek_dns_path):
            if not line or line.startswith("#"):
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            norm = self.normalize_zeek_dns_event(raw)
            if norm:
                await self.ingest_normalized_alert(norm, correlate=False)
                ingested += 1

        if ingested > 0 and self._db is not None:
            try:
                try:
                    from threat_correlation import correlation_engine
                except ImportError:
                    from backend.threat_correlation import correlation_engine

                incidents = await correlation_engine.correlate_alerts_to_incidents(self._db)
                self.stats["incidents_updated"] += len(incidents)
            except Exception as exc:
                logger.debug("Batch incident correlation skipped: %s", exc)

        return {
            "ingested": ingested,
            "suppressed": self.stats["events_suppressed"] - suppressed_before,
            "stats": dict(self.stats),
        }

    async def _loop(self) -> None:
        while self._running:
            try:
                await self.poll_once()
                if self.consecutive_errors > 0 and self.last_persisted_at:
                    self.consecutive_errors = 0
            except Exception as exc:
                self.stats["errors"] += 1
                self.consecutive_errors += 1
                self.last_error = str(exc)
                self.last_error_at = datetime.now(timezone.utc).isoformat()
                logger.warning("TelemetryPipeline poll error: %s", exc)
            await asyncio.sleep(self.poll_interval_seconds)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        try:
            loop = asyncio.get_running_loop()
            self._task = loop.create_task(self._loop())
        except RuntimeError:
            self._running = False

    async def stop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def get_status(self) -> Dict[str, Any]:
        degraded = self.consecutive_errors > 0
        if not self._running:
            status = "degraded" if degraded else "stopped"
        elif degraded:
            status = "degraded"
        else:
            status = "active"
        return {
            "running": self._running,
            "healthy": self._running and not degraded,
            "status": status,
            "dedup_window_seconds": self.dedup_window_seconds,
            "poll_interval_seconds": self.poll_interval_seconds,
            "active_dedup_fingerprints": len(self._dedup_cache),
            "error_count": int(self.stats.get("errors", 0)),
            "consecutive_errors": self.consecutive_errors,
            "last_error": self.last_error,
            "last_error_at": self.last_error_at,
            "last_persisted_at": self.last_persisted_at,
            "stats": dict(self.stats),
        }


telemetry_pipeline = TelemetryPipeline()
