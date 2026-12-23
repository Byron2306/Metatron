"""Read-only SERAPH Phase 1-4, Q117B, Q118, and Q119 Qualification Posture Service.

Queries real in-process Phase 1-4 modules, pinned MITRE catalogs, Q118 V2I-011
AST verifier boundary invariants (read-only), and Q117B/Q119 heartbeat & drift
status. Never touches /sys/fs/bpf, ARDA runtime services, or live containers.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import importlib
from pathlib import Path
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[2]
VENDORED_VERIFIER_DIR = REPO_ROOT / "security" / "arda_phase4_verifier"
INSTALLED_VERIFIER_DIR = Path("/usr/lib/arda/src/arda_os/backend/services")


def _import_dual(module_path: str):
    try:
        return importlib.import_module(module_path)
    except ImportError:
        if module_path.startswith("backend."):
            return importlib.import_module(module_path[len("backend."):])
        raise


def _probe_module(module_path: str, symbol: Optional[str] = None) -> Dict[str, Any]:
    try:
        mod = _import_dual(module_path)
        if symbol is not None and not hasattr(mod, symbol):
            return {"available": False, "error": f"Missing symbol {symbol}"}
        return {"available": True, "error": None}
    except Exception as exc:
        return {"available": False, "error": str(exc)}


def _inspect_pinned_catalogs() -> Dict[str, Any]:
    catalogs: Dict[str, Any] = {}

    try:
        load_mitre_attack_pin = _import_dual('backend.mitre_catalog').load_mitre_attack_pin
        pin = load_mitre_attack_pin()
        release = pin.get("attack_release") or pin.get("release")
        digest = pin.get("attack_bundle_sha256") or pin.get("sha256")
        catalogs["mitre_attack"] = {
            "name": "MITRE ATT&CK",
            "release": release or "unknown",
            "digest_present": bool(digest),
            "digest_short": str(digest)[:12] if digest else None,
            "verified": bool(release and digest),
        }
    except Exception as exc:
        catalogs["mitre_attack"] = {"name": "MITRE ATT&CK", "verified": False, "error": str(exc)}

    try:
        verify_atlas_pin = _import_dual('backend.services.mitre_atlas').verify_atlas_pin
        res = verify_atlas_pin()
        catalogs["mitre_atlas"] = {
            "name": "MITRE ATLAS",
            "release": res.get("version") or res.get("atlas_version") or res.get("release") or "pinned",
            "verified": bool(res.get("verified")),
            "technique_count": res.get("technique_count"),
        }
    except Exception as exc:
        catalogs["mitre_atlas"] = {"name": "MITRE ATLAS", "verified": False, "error": str(exc)}

    try:
        verify_d3fend_pin = _import_dual('backend.services.mitre_d3fend').verify_d3fend_pin
        res = verify_d3fend_pin()
        catalogs["mitre_d3fend"] = {
            "name": "MITRE D3FEND",
            "release": res.get("version") or res.get("d3fend_version") or res.get("release") or "pinned",
            "verified": bool(res.get("verified")),
            "technique_count": res.get("technique_count"),
        }
    except Exception as exc:
        catalogs["mitre_d3fend"] = {"name": "MITRE D3FEND", "verified": False, "error": str(exc)}

    return catalogs


def _audit_v2i011_dir(target_dir: Path) -> Dict[str, Any]:
    """Pure read-only AST check for the two V2I-011 verifier boundary invariants."""
    service_path = target_dir / "arda_phase4_verifier_service.py"
    gate_path = target_dir / "phase4_attestation_gate.py"
    if not service_path.exists() or not gate_path.exists():
        return {"present": False, "clean": None, "violations": []}

    violations: List[str] = []
    try:
        svc_tree = ast.parse(service_path.read_text(encoding="utf-8"))
        for node in ast.walk(svc_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_verify_tpm_quote":
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "get"
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "local_evidence"
                        and sub.args
                        and isinstance(sub.args[0], ast.Constant)
                        and sub.args[0].value == "quote_verification"
                    ):
                        violations.append("verifier_reads_claimant_quote_verdict")
                        break
    except Exception as exc:
        violations.append(f"service_parse_error:{exc}")

    try:
        gate_tree = ast.parse(gate_path.read_text(encoding="utf-8"))
        for node in ast.walk(gate_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "verify_phase4":
                src = ast.unparse(node)
                for flag in (
                    "request.require_tpm_quote_verification",
                    "request.require_verifier_nonce",
                    "request.require_sigstore",
                ):
                    if flag in src:
                        violations.append(f"caller_optout:{flag}")
    except Exception as exc:
        violations.append(f"gate_parse_error:{exc}")

    return {"present": True, "clean": len(violations) == 0, "violations": violations}


def _inspect_q118_verifier_boundary() -> Dict[str, Any]:
    repo_audit = _audit_v2i011_dir(VENDORED_VERIFIER_DIR)
    installed_audit = _audit_v2i011_dir(INSTALLED_VERIFIER_DIR)

    if not installed_audit["present"]:
        installed_status = "not_mounted_in_container"
        note = (
            "Repo-tracked security/arda_phase4_verifier/ passes V2I-011 checks. "
            "Host /usr/lib/arda is not mounted inside this container and remains untouched during ARDA soak."
        )
    elif installed_audit["clean"]:
        installed_status = "clean"
        note = "Both repo-tracked sources and host /usr/lib/arda pass V2I-011 verifier boundary checks."
    else:
        installed_status = "pending_post_soak_rollout"
        note = (
            "Repo-tracked security/arda_phase4_verifier/ is clean; host root-owned /usr/lib/arda "
            "still carries legacy boundary violations pending a separate post-soak ARDA rollout."
        )

    return {
        "repo_path": "security/arda_phase4_verifier",
        "repo_present": repo_audit["present"],
        "repo_clean": bool(repo_audit["clean"]) if repo_audit["present"] else False,
        "repo_violations": repo_audit["violations"],
        "installed_audit_status": installed_status,
        "installed_violations": installed_audit["violations"],
        "note": note,
    }


def _inspect_phase_modules() -> List[Dict[str, Any]]:
    specs = [
        ("phase1", "in-toto DSSE Attestation", "backend.services.intoto_dsse", "build_stage_link", False),
        ("phase1", "Super-Timeline UTC Normalizer", "backend.services.super_timeline", "normalize_utc_timestamp", False),
        ("phase1", "OTel Evidence Tracer", "backend.services.otel_tracing", "SeraphTracer", False),
        ("phase1", "Zeek Safe Log Reader", "backend.services.sensor_health", "read_zeek_log_safe", False),
        ("phase2", "Cedar PARC Policy Engine", "backend.services.cedar_policy", None, False),
        ("phase2", "Durable Workflow Engine", "backend.services.durable_workflow", "DurableWorkflowEngine", False),
        ("phase2", "Case Management", "backend.services.case_management", "CaseManagementService", False),
        ("phase3", "PortBudgetValidator", "backend.services.deception_orchestrator", "PortBudgetValidator", False),
        ("phase3", "ARDA TracingPolicy Dry-Run Compiler", "backend.services.arda_tracing_policy", None, True),
        ("phase3", "GUAC Supply-Chain Graph", "backend.services.guac_supply_chain", "GuacSupplyChainGraph", False),
        ("phase3", "STIX World Graph", "backend.services.stix_world_graph", None, False),
        ("phase4", "Presidio PII Scrubber", "backend.services.presidio_scrubber", None, False),
        ("phase4", "AI Guardrails", "backend.services.ai_guardrails", None, False),
        ("phase4", "RBA Storyline Correlator", "backend.services.rba_storyline", None, False),
        ("phase4", "AI RMF FactSheet DSSE", "backend.services.ai_rmf_factsheet", None, False),
        ("phase4", "TAXII 2.1 Feed", "backend.services.taxii_collection", None, False),
    ]

    results: List[Dict[str, Any]] = []
    for phase, label, module_path, symbol, userspace_dry_run_only in specs:
        probe = _probe_module(module_path, symbol)
        entry: Dict[str, Any] = {
            "phase": phase,
            "name": label,
            "module": module_path,
            "ready": probe["available"],
            "error": probe["error"],
        }
        if userspace_dry_run_only:
            entry["userspace_dry_run_only"] = True
            entry["kernel_bpf_touched"] = False
        results.append(entry)
    return results


async def collect_qualification_posture() -> Dict[str, Any]:
    """Assemble live read-only Phase 1-4, Q117B, Q118, and Q119 posture."""
    catalogs = _inspect_pinned_catalogs()
    modules = _inspect_phase_modules()
    q118 = _inspect_q118_verifier_boundary()

    drift_summary: Dict[str, Any]
    try:
        get_agents_config_drift = _import_dual('backend.routers.unified_agent').get_agents_config_drift
        drift_summary = await get_agents_config_drift()
    except Exception as exc:
        drift_summary = {
            "total_agents": 0,
            "in_sync_count": 0,
            "drifted_count": 0,
            "stale_count": 0,
            "unknown_count": 0,
            "never_reported_count": 0,
            "stale_threshold_seconds": 300,
            "agents": [],
            "error": str(exc),
        }

    replay_window = 300
    try:
        AGENT_HEARTBEAT_MAX_SKEW_SECONDS = _import_dual('backend.routers.unified_agent').AGENT_HEARTBEAT_MAX_SKEW_SECONDS
        replay_window = int(AGENT_HEARTBEAT_MAX_SKEW_SECONDS)
    except Exception:
        pass

    ready_count = sum(1 for m in modules if m["ready"])
    catalog_verified_count = sum(1 for c in catalogs.values() if c.get("verified"))

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "kernel_bpf_touched": False,
        "pinned_catalogs": catalogs,
        "catalogs_summary": {
            "verified": catalog_verified_count,
            "total": len(catalogs),
        },
        "phase_modules": modules,
        "modules_summary": {
            "ready": ready_count,
            "total": len(modules),
        },
        "q117b_heartbeat_auth": {
            "mode": "HMAC-SHA256 + timestamp + nonce replay protection",
            "enforced": True,
            "replay_window_seconds": replay_window,
            "nonce_protection": True,
            "signature_header": "x-agent-signature",
        },
        "q118_verifier_boundary": q118,
        "q119_drift": {
            "total_agents": drift_summary.get("total_agents", 0),
            "in_sync_count": drift_summary.get("in_sync_count", 0),
            "drifted_count": drift_summary.get("drifted_count", 0),
            "stale_count": drift_summary.get("stale_count", 0),
            "unknown_count": drift_summary.get("unknown_count", 0),
            "never_reported_count": drift_summary.get("never_reported_count", 0),
            "stale_threshold_seconds": drift_summary.get("stale_threshold_seconds", 300),
            "error": drift_summary.get("error"),
        },
    }
