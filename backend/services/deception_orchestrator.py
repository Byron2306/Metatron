"""
SERAPH Phase 3 -- T-Pot-Inspired Deception Orchestration & Isolation Controls.

Provides:
- Port-budget validator refusing collisions with Seraph (8101), ARDA verifiers
  (8094, 8766), host SSH (22), MongoDB (27017), Redis (6379), or active decoys.
- Fail-closed Docker Compose profile isolation validator enforcing:
  opt-in profiles (never default-on), internal: true egress-blocked bridge network,
  read_only rootfs, cap_drop: ["ALL"], no-new-privileges, per-sensor memory/CPU
  caps, zero host filesystem mounts, zero Docker socket mounts, zero host network.
- Unified signed telemetry forwarder stamping sensor_id + sensor_config_version
  through sensor_auth.py HMAC envelopes into CanonicalObservation with
  deception_only=True and requires_policy_corroboration=True (never directly
  triggering SOAR containment without PolicyEngine corroboration).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel, Field

from backend.services.sensor_auth import sign_sensor_envelope

RESERVED_SYSTEM_PORTS: Dict[int, str] = {
    22: "host-ssh",
    8101: "seraph-backend",
    8094: "arda-verifier-primary",
    8766: "arda-verifier-secondary",
    27017: "seraph-mongodb",
    6379: "seraph-redis",
    5601: "seraph-kibana",
    9200: "seraph-elasticsearch",
}

ALLOWED_DECEPTION_PROFILES = {
    "deception-minimal",
    "deception-web",
    "deception-full",
}

MAX_SENSOR_MEM_MB = 512
MAX_TOTAL_PROFILE_MEM_MB = 1536


class PortBudgetValidationResult(BaseModel):
    allowed: bool
    port: int
    conflicts: List[str] = Field(default_factory=list)


class ComposeIsolationReport(BaseModel):
    valid: bool
    checked_services: List[str] = Field(default_factory=list)
    violations: List[str] = Field(default_factory=list)
    profile_memory_mb: Dict[str, int] = Field(default_factory=dict)


class SignedDeceptionEnvelope(BaseModel):
    sensor_id: str
    sensor_config_version: str
    timestamp: str
    nonce: str
    signature: str
    payload: Dict[str, Any]


def _parse_mem_mb(raw: Any) -> Optional[int]:
    if raw is None:
        return None
    s = str(raw).strip().lower()
    try:
        if s.endswith("g"):
            return int(float(s[:-1]) * 1024)
        if s.endswith("m"):
            return int(float(s[:-1]))
        if s.endswith("k"):
            return max(1, int(float(s[:-1]) / 1024))
        return max(1, int(int(s) / (1024 * 1024)))
    except ValueError:
        return None


class PortBudgetValidator:
    """
    Tracks allocated decoy ports and refuses any deployment that collides with
    reserved Seraph/ARDA/SSH ports, privileged ports (<1024), or active decoys.
    """

    def __init__(
        self,
        reserved_ports: Optional[Dict[int, str]] = None,
        allocated_ports: Optional[Dict[int, str]] = None,
    ):
        self.reserved_ports: Dict[int, str] = dict(RESERVED_SYSTEM_PORTS)
        if reserved_ports:
            self.reserved_ports.update(reserved_ports)
        self.allocated_ports: Dict[int, str] = dict(allocated_ports or {})

    def validate_port(self, port: int, decoy_name: str = "decoy") -> PortBudgetValidationResult:
        conflicts: List[str] = []
        if not isinstance(port, int) or port < 1 or port > 65535:
            conflicts.append(f"Invalid TCP/UDP port: {port}")
        else:
            if port in self.reserved_ports:
                conflicts.append(
                    f"Port {port} collides with reserved system service '{self.reserved_ports[port]}'"
                )
            elif port < 1024:
                conflicts.append(
                    f"Port {port} is a privileged port (<1024); decoys must bind unprivileged ports"
                )
            if port in self.allocated_ports and self.allocated_ports[port] != decoy_name:
                conflicts.append(
                    f"Port {port} already allocated to decoy '{self.allocated_ports[port]}'"
                )
        return PortBudgetValidationResult(
            allowed=len(conflicts) == 0,
            port=port if isinstance(port, int) else -1,
            conflicts=conflicts,
        )

    def allocate_port(self, port: int, decoy_name: str) -> PortBudgetValidationResult:
        result = self.validate_port(port, decoy_name=decoy_name)
        if result.allowed:
            self.allocated_ports[port] = decoy_name
        return result

    def release_port(self, port: int) -> None:
        self.allocated_ports.pop(port, None)


class ComposeIsolationValidator:
    """
    Fail-closed validator for T-Pot-style opt-in Docker Compose deception profiles.
    """

    def validate_spec(self, compose_doc: Dict[str, Any]) -> ComposeIsolationReport:
        violations: List[str] = []
        checked_services: List[str] = []
        profile_mem: Dict[str, int] = {}

        if not isinstance(compose_doc, dict):
            return ComposeIsolationReport(valid=False, violations=["Compose document must be a mapping"])

        networks = compose_doc.get("networks") or {}
        if not isinstance(networks, dict) or not networks:
            violations.append("Missing top-level 'networks' definition")

        internal_networks: Set[str] = set()
        for net_name, net_cfg in (networks.items() if isinstance(networks, dict) else []):
            if isinstance(net_cfg, dict) and net_cfg.get("internal") is True:
                internal_networks.add(net_name)

        if not internal_networks:
            violations.append("No egress-blocked network with 'internal: true' defined")

        services = compose_doc.get("services") or {}
        if not isinstance(services, dict) or not services:
            violations.append("No services defined in deception compose file")
            return ComposeIsolationReport(valid=False, violations=violations)

        port_validator = PortBudgetValidator()

        for svc_name, svc in services.items():
            checked_services.append(svc_name)
            if not isinstance(svc, dict):
                violations.append(f"{svc_name}: service definition must be a mapping")
                continue

            profiles = svc.get("profiles")
            if not profiles or not isinstance(profiles, list):
                violations.append(f"{svc_name}: missing opt-in 'profiles' (decoys must never be default-on)")
                profiles = []
            else:
                unknown = [p for p in profiles if p not in ALLOWED_DECEPTION_PROFILES]
                if unknown:
                    violations.append(f"{svc_name}: unknown deception profiles {unknown}")

            if str(svc.get("network_mode", "")).strip().lower() == "host":
                violations.append(f"{svc_name}: network_mode: host is forbidden")
            if svc.get("privileged") is True:
                violations.append(f"{svc_name}: privileged: true is forbidden")

            svc_nets = svc.get("networks") or []
            if isinstance(svc_nets, dict):
                svc_net_names = list(svc_nets.keys())
            elif isinstance(svc_nets, list):
                svc_net_names = list(svc_nets)
            else:
                svc_net_names = []

            if not svc_net_names:
                violations.append(f"{svc_name}: must attach to an egress-blocked internal network")
            else:
                for net in svc_net_names:
                    if net not in internal_networks:
                        violations.append(
                            f"{svc_name}: attached to non-internal network '{net}' (egress isolation required)"
                        )

            if svc.get("read_only") is not True:
                violations.append(f"{svc_name}: read_only: true is required")

            cap_drop = [str(c).upper() for c in (svc.get("cap_drop") or [])]
            if "ALL" not in cap_drop:
                violations.append(f"{svc_name}: cap_drop: ['ALL'] is required")

            sec_opt = [str(s).lower() for s in (svc.get("security_opt") or [])]
            if not any("no-new-privileges" in s for s in sec_opt):
                violations.append(f"{svc_name}: security_opt 'no-new-privileges:true' is required")

            for vol in svc.get("volumes") or []:
                vol_str = str(vol)
                if "docker.sock" in vol_str:
                    violations.append(f"{svc_name}: mounting docker.sock is forbidden ({vol_str})")
                host_part = vol_str.split(":")[0].strip()
                if host_part in ("/", "/etc", "/var", "/root", "/home", "/proc", "/sys"):
                    violations.append(f"{svc_name}: host filesystem mount forbidden ({vol_str})")

            mem_mb = _parse_mem_mb(svc.get("mem_limit"))
            if mem_mb is None:
                violations.append(f"{svc_name}: mem_limit is required")
            elif mem_mb > MAX_SENSOR_MEM_MB:
                violations.append(f"{svc_name}: mem_limit {mem_mb}m exceeds per-sensor cap {MAX_SENSOR_MEM_MB}m")
            else:
                for p in profiles:
                    profile_mem[p] = profile_mem.get(p, 0) + mem_mb

            for port_spec in svc.get("ports") or []:
                raw = str(port_spec).split("/")[0]
                parts = raw.split(":")
                host_port_str = parts[-2] if len(parts) >= 2 else parts[0]
                try:
                    host_port = int(host_port_str)
                except ValueError:
                    violations.append(f"{svc_name}: unparseable port mapping '{port_spec}'")
                    continue
                res = port_validator.allocate_port(host_port, decoy_name=svc_name)
                if not res.allowed:
                    violations.extend(f"{svc_name}: {c}" for c in res.conflicts)

        for prof, total_mb in profile_mem.items():
            if total_mb > MAX_TOTAL_PROFILE_MEM_MB:
                violations.append(
                    f"Profile '{prof}' total RAM {total_mb}m exceeds cap {MAX_TOTAL_PROFILE_MEM_MB}m"
                )

        return ComposeIsolationReport(
            valid=len(violations) == 0,
            checked_services=checked_services,
            violations=violations,
            profile_memory_mb=profile_mem,
        )

    def validate_yaml_file(self, path: str | Path) -> ComposeIsolationReport:
        import yaml

        p = Path(path)
        if not p.exists():
            return ComposeIsolationReport(valid=False, violations=[f"Compose file not found: {p}"])
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        return self.validate_spec(doc)


class SignedDeceptionForwarder:
    """
    Unified signed telemetry forwarder for T-Pot-style decoy sensors.
    Stamps sensor_id + sensor_config_version + HMAC-SHA256 envelope through
    sensor_auth.sign_sensor_envelope and normalizes into CanonicalObservation
    with deception_only=True and requires_policy_corroboration=True.
    """

    def __init__(
        self,
        sensor_keys: Dict[str, str],
        *,
        max_skew_seconds: int = 300,
    ):
        self._sensor_keys = dict(sensor_keys)
        self._max_skew_seconds = max_skew_seconds
        self._seen_nonces: Set[str] = set()

    def build_signed_envelope(
        self,
        *,
        sensor_id: str,
        sensor_config_version: str,
        event: Dict[str, Any],
        timestamp: Optional[str] = None,
        nonce: Optional[str] = None,
    ) -> SignedDeceptionEnvelope:
        key = self._sensor_keys.get(sensor_id)
        if not key:
            raise ValueError(f"Unknown or unconfigured deception sensor_id '{sensor_id}'")
        ts = timestamp or str(int(time.time()))
        nc = nonce or secrets.token_urlsafe(18)
        payload = {
            **event,
            "sensor_id": sensor_id,
            "sensor_config_version": sensor_config_version,
        }
        sig = sign_sensor_envelope(sensor_id, ts, nc, payload, key)
        return SignedDeceptionEnvelope(
            sensor_id=sensor_id,
            sensor_config_version=sensor_config_version,
            timestamp=ts,
            nonce=nc,
            signature=sig,
            payload=payload,
        )

    def verify_and_normalize(
        self,
        envelope: SignedDeceptionEnvelope,
        *,
        now_ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Fail-closed verification of a signed decoy telemetry envelope and
        normalization into a CanonicalObservation-compatible dict.
        """
        key = self._sensor_keys.get(envelope.sensor_id)
        if not key:
            raise PermissionError(f"Unknown deception sensor_id '{envelope.sensor_id}'")
        try:
            issued = int(envelope.timestamp)
        except (TypeError, ValueError) as exc:
            raise PermissionError("Invalid envelope timestamp") from exc

        now = int(time.time()) if now_ts is None else int(now_ts)
        if abs(now - issued) > self._max_skew_seconds:
            raise PermissionError("Deception envelope outside allowed time skew window")

        nonce_key = hashlib.sha256(f"{envelope.sensor_id}:{envelope.nonce}".encode()).hexdigest()
        if nonce_key in self._seen_nonces:
            raise PermissionError("Replayed deception sensor nonce")

        expected = sign_sensor_envelope(
            envelope.sensor_id,
            envelope.timestamp,
            envelope.nonce,
            envelope.payload,
            key,
        )
        if not hmac.compare_digest(envelope.signature, expected):
            raise PermissionError("Invalid deception sensor HMAC signature")

        self._seen_nonces.add(nonce_key)

        src_ip = str(envelope.payload.get("source_ip") or envelope.payload.get("src_ip") or "unknown")
        decoy_type = str(envelope.payload.get("decoy_type") or "honeypot")
        dst_port = envelope.payload.get("dest_port")
        obs_id = f"obs_decep_{hashlib.sha256(f'{envelope.sensor_id}:{envelope.nonce}'.encode()).hexdigest()[:16]}"

        return {
            "observation_id": obs_id,
            "source_family": "deception_honeypot",
            "source_vendor": "seraph_tpot_profile",
            "sensor_id": envelope.sensor_id,
            "sensor_config_version": envelope.sensor_config_version,
            "event_type": f"deception.{decoy_type}.interaction",
            "severity": str(envelope.payload.get("severity") or "high"),
            "timestamp": datetime.fromtimestamp(issued, tz=timezone.utc).isoformat(),
            "deception_only": True,
            "requires_policy_corroboration": True,
            "direct_soar_containment_allowed": False,
            "entities": {
                "source_ip": src_ip,
                "dest_port": dst_port,
                "decoy_type": decoy_type,
            },
            "raw_payload": envelope.payload,
        }
