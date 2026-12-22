"""TheHive-style Incident Lifecycle (Alert -> Case), Cortex Observable Analyzers,
Yeti DFIQ Investigative Checklists, and Read-Only Velociraptor VQL Triage Tasks.

Integrates with:
- backend/services/observation_fabric.py (PromotionService / canonical_observations)
- backend/threat_intel.py (Phase 1 MISP warninglists, decay scores, and sightings feedback)
- backend/honey_tokens.py (Canarytoken verification)
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sys
import math
import re
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple


VALID_CASE_STATUSES = ("New", "InProgress", "Containment", "Resolved", "FalsePositive")
VALID_CLOSURE_CODES = ("TruePositive", "BenignTruePositive", "FalsePositive")
VALID_TLP_LEVELS = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
VALID_VERDICTS = ("info", "safe", "suspicious", "malicious")

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Curated strictly read-only Velociraptor VQL forensic artifacts
READONLY_VELOCIRAPTOR_ARTIFACTS: Dict[str, Dict[str, Any]] = {
    "Linux.Sys.Pslist": {
        "description": "List running processes with PID, PPID, exe path, and command line",
        "vql": "SELECT Pid, Ppid, Name, Exe, CommandLine FROM pslist()",
        "os": "linux",
        "read_only": True,
    },
    "Linux.Network.Netstat": {
        "description": "Enumerate active network sockets and owning processes",
        "vql": "SELECT Pid, Name, Laddr, Lport, Raddr, Rport, Status FROM netstat()",
        "os": "linux",
        "read_only": True,
    },
    "Linux.Sys.Users": {
        "description": "Enumerate local system user accounts and login shells",
        "vql": "SELECT User, Uid, Gid, Homedir, Shell FROM Artifact.Linux.Sys.Users()",
        "os": "linux",
        "read_only": True,
    },
    "Linux.Sys.Cron": {
        "description": "Inspect scheduled cron jobs for persistence mechanisms",
        "vql": "SELECT OSPath, Line FROM Artifact.Linux.Sys.Cron()",
        "os": "linux",
        "read_only": True,
    },
    "Linux.Forensics.Timeline": {
        "description": "Collect read-only filesystem MACB timeline metadata",
        "vql": "SELECT OSPath, Mtime, Atime, Ctime, Size FROM glob(globs='/tmp/*')",
        "os": "linux",
        "read_only": True,
    },
    "Windows.System.Pslist": {
        "description": "List running Windows processes",
        "vql": "SELECT Pid, Ppid, Name, Exe, CommandLine FROM pslist()",
        "os": "windows",
        "read_only": True,
    },
    "Generic.Client.Info": {
        "description": "Collect basic endpoint OS, hostname, and agent metadata",
        "vql": "SELECT Hostname, OS, Architecture, Release FROM info()",
        "os": "any",
        "read_only": True,
    },
}

_UNSAFE_VQL_PATTERN = re.compile(
    r"(;|\b(execve|shell|powershell|cmd|rm|kill|write_file|upload|delete|drop|update|insert|alter|create|chmod|chown|set_config)\b)",
    re.IGNORECASE,
)

# Yeti DFIQ-style structured investigative checklists by ATT&CK / ATLAS / category
DFIQ_CHECKLISTS: Dict[str, List[Dict[str, str]]] = {
    "T1059": [
        {"dfiq_id": "DFIQ-1059-01", "title": "Verify process lineage and parent shell invocation", "question": "Was the command spawned by an interactive user or an unexpected daemon/service?"},
        {"dfiq_id": "DFIQ-1059-02", "title": "Inspect command-line arguments for encoded payloads or C2 URLs", "question": "Are base64/obfuscated arguments or remote downloaders present?"},
    ],
    "T1003": [
        {"dfiq_id": "DFIQ-1003-01", "title": "Identify targeted credential store and accessing PID", "question": "Which process read /etc/shadow, ~/.aws, or memory credential structures?"},
        {"dfiq_id": "DFIQ-1003-02", "title": "Scope exposed credentials for rotation", "question": "Which keys or sessions must be rotated immediately?"},
    ],
    "T1071": [
        {"dfiq_id": "DFIQ-1071-01", "title": "Check C2 destination against MISP warninglists and decay scores", "question": "Is the remote endpoint a known CDN/Tailscale peer or an active C2 indicator?"},
        {"dfiq_id": "DFIQ-1071-02", "title": "Inspect beaconing periodicity and egress byte volume", "question": "Does the flow exhibit automated C2 beaconing or data exfiltration?"},
    ],
    "DECEPTION_CANARY": [
        {"dfiq_id": "DFIQ-CANARY-01", "title": "Confirm non-deception corroboration before containment", "question": "Do endpoint process or network telemetry corroborate the canary trigger?"},
        {"dfiq_id": "DFIQ-CANARY-02", "title": "Identify actor/source IP accessing the planted canarytoken", "question": "Was access triggered by a scanner, authorized backup, or live adversary?"},
    ],
    "AML": [
        {"dfiq_id": "DFIQ-AML-01", "title": "Inspect untrusted prompt/tool payload for AML.T0051/AML.T0053 hijack", "question": "Did untrusted input attempt to override system instructions or invoke unauthorized MCP tools?"},
        {"dfiq_id": "DFIQ-AML-02", "title": "Verify capability lease and Cedar PARC authorization audit trail", "question": "Were any mutating tool calls blocked or executed under a valid lease?"},
    ],
    "DEFAULT": [
        {"dfiq_id": "DFIQ-GEN-01", "title": "Validate alert provenance and corroborate across independent sensors", "question": "Do at least two independent witnesses confirm malicious activity?"},
        {"dfiq_id": "DFIQ-GEN-02", "title": "Preserve evidence bundle and link TVR receipt", "question": "Has a signed DSSE TVR been generated for this investigation?"},
    ],
}


def compute_case_dedupe_key(
    entity_id: str,
    technique_id: str,
    observed_at: str,
    bucket_seconds: int = 3600,
) -> str:
    """Deterministic merge/dedupe key: entity_id + technique_id + time_bucket."""
    try:
        dt = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        epoch = int(dt.timestamp())
    except Exception:
        epoch = int(datetime.now(timezone.utc).timestamp())
    bucket = epoch // max(60, int(bucket_seconds))
    raw = f"{str(entity_id).strip().lower()}|{str(technique_id).strip().upper()}|{bucket}"
    return "dedupe_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


@dataclass
class CaseObservable:
    observable_id: str
    obs_type: str  # ip, domain, sha256, url, canary, user, host
    value: str
    ioc: bool = True
    sighted: bool = True
    tlp: str = "AMBER"
    analyzer_verdict: str = "info"
    analyzer_reports: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CaseTask:
    task_id: str
    title: str
    status: str = "Open"  # Open | InProgress | Completed | Cancelled
    task_type: str = "dfiq_checklist"  # dfiq_checklist | velociraptor_vql | manual
    dfiq_id: Optional[str] = None
    question: Optional[str] = None
    artifact_name: Optional[str] = None
    evidence_ref: Optional[str] = None
    output: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityCase:
    case_id: str
    title: str
    dedupe_key: str
    entity_id: str
    technique_id: str
    status: str = "New"
    severity: str = "medium"
    tlp: str = "AMBER+STRICT"
    signal_origin: str = "sensor"
    corroborated: bool = False
    auto_containment_eligible: bool = False
    promoted_from_observations: List[str] = field(default_factory=list)
    observables: List[CaseObservable] = field(default_factory=list)
    tasks: List[CaseTask] = field(default_factory=list)
    attack_techniques: List[str] = field(default_factory=list)
    atlas_techniques: List[str] = field(default_factory=list)
    closure_code: Optional[str] = None
    closure_summary: Optional[str] = None
    closed_by: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    sla_due_at: str = field(default_factory=lambda: (datetime.now(timezone.utc) + timedelta(hours=4)).isoformat())
    misp_sightings_emitted: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "dedupe_key": self.dedupe_key,
            "entity_id": self.entity_id,
            "technique_id": self.technique_id,
            "status": self.status,
            "severity": self.severity,
            "tlp": self.tlp,
            "signal_origin": self.signal_origin,
            "corroborated": self.corroborated,
            "auto_containment_eligible": self.auto_containment_eligible,
            "promoted_from_observations": list(self.promoted_from_observations),
            "observables": [o.to_dict() for o in self.observables],
            "tasks": [t.to_dict() for t in self.tasks],
            "attack_techniques": list(self.attack_techniques),
            "atlas_techniques": list(self.atlas_techniques),
            "closure_code": self.closure_code,
            "closure_summary": self.closure_summary,
            "closed_by": self.closed_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sla_due_at": self.sla_due_at,
            "misp_sightings_emitted": list(self.misp_sightings_emitted),
        }


AnalyzerFn = Callable[[CaseObservable], Dict[str, Any]]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class ObservableAnalyzerRegistry:
    """Cortex-style pluggable Observable Analyzers returning structured taxonomy verdicts."""

    def __init__(self, threat_intel_mgr: Any = None):
        self.threat_intel_mgr = threat_intel_mgr
        self._analyzers: Dict[str, AnalyzerFn] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        self.register("misp_warninglist_and_decay", self._analyze_misp)
        self.register("canary_token_verifier", self._analyze_canary)
        self.register("domain_entropy", self._analyze_domain_entropy)

    def register(self, name: str, fn: AnalyzerFn) -> None:
        self._analyzers[name] = fn

    def _analyze_misp(self, obs: CaseObservable) -> Dict[str, Any]:
        backend_dir = str(Path(__file__).resolve().parent.parent)
        if backend_dir not in sys.path:
            sys.path.insert(0, backend_dir)
        from backend.threat_intel import warninglist_matches
        wl = warninglist_matches(obs.obs_type, obs.value)
        if wl:
            return {
                "analyzer": "misp_warninglist_and_decay",
                "verdict": "safe",
                "summary": f"Matched MISP warninglist: {wl}",
                "warninglists": [wl],
            }
        if self.threat_intel_mgr is not None:
            try:
                match = self.threat_intel_mgr.check_indicator(obs.value)
                if match is not None:
                    score = float(getattr(match, "confidence", 0.8))
                    verdict = "malicious" if score >= 0.7 else "suspicious"
                    return {
                        "analyzer": "misp_warninglist_and_decay",
                        "verdict": verdict,
                        "summary": f"Matched threat feed IOC (confidence={score:.2f})",
                        "confidence": score,
                    }
            except Exception:
                pass
        return {
            "analyzer": "misp_warninglist_and_decay",
            "verdict": "info",
            "summary": "No warninglist or active feed match",
        }

    def _analyze_canary(self, obs: CaseObservable) -> Dict[str, Any]:
        try:
            from backend.honey_tokens import honey_token_manager
            tok = honey_token_manager.check_token(obs.value)
            if tok is not None:
                return {
                    "analyzer": "canary_token_verifier",
                    "verdict": "malicious",
                    "summary": f"Exact match for active canarytoken '{tok.name}' ({tok.token_type.value})",
                    "token_id": tok.id,
                    "signal_origin": "deception_only",
                }
        except Exception:
            pass
        return {
            "analyzer": "canary_token_verifier",
            "verdict": "info",
            "summary": "Not a registered canarytoken",
        }

    def _analyze_domain_entropy(self, obs: CaseObservable) -> Dict[str, Any]:
        if obs.obs_type != "domain":
            return {"analyzer": "domain_entropy", "verdict": "info", "summary": "Not a domain observable"}
        label = obs.value.split(".")[0]
        ent = round(_shannon_entropy(label), 3)
        if len(label) >= 14 and ent >= 3.6:
            return {
                "analyzer": "domain_entropy",
                "verdict": "suspicious",
                "summary": f"High-entropy DGA-like domain label (H={ent})",
                "entropy": ent,
            }
        return {"analyzer": "domain_entropy", "verdict": "info", "summary": f"Normal domain entropy (H={ent})", "entropy": ent}

    def analyze(self, obs: CaseObservable) -> CaseObservable:
        verdict_rank = {"info": 0, "safe": 1, "suspicious": 2, "malicious": 3}
        reports: List[Dict[str, Any]] = []
        best_verdict = "info"
        safe_override = False

        for name, fn in self._analyzers.items():
            rep = dict(fn(obs))
            rep.setdefault("analyzer", name)
            v = str(rep.get("verdict") or "info")
            if v not in VALID_VERDICTS:
                v = "info"
            rep["verdict"] = v
            reports.append(rep)
            if name == "misp_warninglist_and_decay" and v == "safe":
                safe_override = True
            if verdict_rank[v] > verdict_rank[best_verdict]:
                best_verdict = v

        obs.analyzer_reports = reports
        obs.analyzer_verdict = "safe" if (safe_override and best_verdict != "malicious") else best_verdict
        return obs


class VelociraptorVQLTaskRunner:
    """Strictly read-only Velociraptor VQL forensic artifact collector for Case tasks."""

    def __init__(self, backend_executor: Optional[Callable[[str, str, str], Dict[str, Any]]] = None):
        self.backend_executor = backend_executor

    @staticmethod
    def validate_readonly_vql(vql: str) -> None:
        text = str(vql or "").strip()
        if not text:
            raise ValueError("Empty VQL query rejected")
        if not text.upper().startswith("SELECT "):
            raise ValueError("Only read-only SELECT VQL queries are permitted")
        if _UNSAFE_VQL_PATTERN.search(text):
            raise ValueError(f"Unsafe/mutating VQL rejected: {text}")

    def list_allowed_artifacts(self) -> List[str]:
        return sorted(READONLY_VELOCIRAPTOR_ARTIFACTS.keys())

    def collect_artifact(self, artifact_name: str, target_host: str, *, custom_vql: Optional[str] = None) -> Dict[str, Any]:
        if custom_vql is not None:
            self.validate_readonly_vql(custom_vql)
            vql = custom_vql.strip()
            spec = {"description": "Validated read-only custom VQL", "os": "any", "read_only": True}
        else:
            spec = READONLY_VELOCIRAPTOR_ARTIFACTS.get(artifact_name)
            if spec is None:
                raise ValueError(f"Artifact '{artifact_name}' is not in the read-only Velociraptor allowlist")
            vql = spec["vql"]
            self.validate_readonly_vql(vql)

        if self.backend_executor is not None:
            rows = self.backend_executor(artifact_name, target_host, vql)
        else:
            rows = {
                "mode": "offline_triage_receipt",
                "host": target_host,
                "artifact": artifact_name,
                "vql": vql,
                "rows_collected": 0,
            }

        receipt_id = f"vql_{uuid.uuid4().hex[:12]}"
        return {
            "receipt_id": receipt_id,
            "artifact_name": artifact_name,
            "target_host": target_host,
            "read_only": True,
            "vql": vql,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "result": rows,
        }


class CaseManagementService:
    """Two-stage Alert -> Case promotion lifecycle with dedupe, analyzers, DFIQ tasks, VQL, and MISP feedback."""

    def __init__(
        self,
        *,
        db: Any = None,
        threat_intel_mgr: Any = None,
        analyzer_registry: Optional[ObservableAnalyzerRegistry] = None,
        vql_runner: Optional[VelociraptorVQLTaskRunner] = None,
        dedupe_bucket_seconds: int = 3600,
    ):
        self.db = db
        self.threat_intel_mgr = threat_intel_mgr
        self.analyzers = analyzer_registry or ObservableAnalyzerRegistry(threat_intel_mgr=threat_intel_mgr)
        self.vql_runner = vql_runner or VelociraptorVQLTaskRunner()
        self.dedupe_bucket_seconds = int(dedupe_bucket_seconds)
        self.cases: Dict[str, SecurityCase] = {}
        self._open_by_dedupe: Dict[str, str] = {}

    def _build_dfiq_tasks(self, technique_id: str, signal_origin: str, atlas_techniques: List[str]) -> List[CaseTask]:
        parent = str(technique_id or "").strip().upper().split(".")[0]
        templates: List[Dict[str, str]] = []
        if signal_origin == "deception_only":
            templates.extend(DFIQ_CHECKLISTS["DECEPTION_CANARY"])
        if atlas_techniques:
            templates.extend(DFIQ_CHECKLISTS["AML"])
        if parent in DFIQ_CHECKLISTS:
            templates.extend(DFIQ_CHECKLISTS[parent])
        if not templates:
            templates.extend(DFIQ_CHECKLISTS["DEFAULT"])
        return [
            CaseTask(
                task_id=f"task_{uuid.uuid4().hex[:10]}",
                title=t["title"],
                status="Open",
                task_type="dfiq_checklist",
                dfiq_id=t["dfiq_id"],
                question=t["question"],
            )
            for t in templates
        ]

    def promote_alert(
        self,
        *,
        observation_id: str,
        entity_id: str,
        technique_id: str,
        severity: str,
        title: str,
        observed_at: Optional[str] = None,
        signal_origin: str = "sensor",
        corroborated: bool = False,
        tlp: str = "AMBER+STRICT",
        observables: Optional[List[Dict[str, Any]]] = None,
        atlas_techniques: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Promote an alert/observation into a new or merged SecurityCase.

        - Low/medium uncorroborated sensor alerts stay as Alerts (promoted=False).
        - High/critical, corroborated, or deception_only canary alerts open/merge into a Case.
        - Single uncorroborated deception_only alerts NEVER set auto_containment_eligible=True.
        - Alert storms sharing (entity_id, technique_id, time_bucket) merge into the open Case.
        """
        sev = str(severity or "low").strip().lower()
        obs_ts = observed_at or datetime.now(timezone.utc).isoformat()
        sig_origin = str(signal_origin or "sensor").strip().lower()
        atlas_list = list(atlas_techniques or [])

        should_promote = corroborated or sev in ("high", "critical") or sig_origin == "deception_only"
        if not should_promote:
            return {
                "promoted": False,
                "reason": f"Alert retained in Alert queue (severity={sev}, corroborated={corroborated})",
                "observation_id": observation_id,
                "case_id": None,
            }

        dedupe_key = compute_case_dedupe_key(entity_id, technique_id, obs_ts, bucket_seconds=self.dedupe_bucket_seconds)
        existing_id = self._open_by_dedupe.get(dedupe_key)
        existing = self.cases.get(existing_id) if existing_id else None

        parsed_obs: List[CaseObservable] = []
        for raw in observables or []:
            ob = CaseObservable(
                observable_id=f"cobs_{uuid.uuid4().hex[:10]}",
                obs_type=str(raw.get("type") or raw.get("obs_type") or "ip"),
                value=str(raw.get("value") or ""),
                ioc=bool(raw.get("ioc", True)),
                sighted=bool(raw.get("sighted", True)),
                tlp=str(raw.get("tlp") or tlp),
            )
            if ob.value:
                self.analyzers.analyze(ob)
                parsed_obs.append(ob)

        if existing is not None and existing.status not in ("Resolved", "FalsePositive"):
            if observation_id not in existing.promoted_from_observations:
                existing.promoted_from_observations.append(observation_id)
            if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = sev
            # If a non-deception sensor corroborates an earlier deception_only case, upgrade corroboration!
            if corroborated or (existing.signal_origin == "deception_only" and sig_origin != "deception_only"):
                existing.corroborated = True
                existing.signal_origin = "corroborated"
                existing.auto_containment_eligible = existing.severity in ("high", "critical")
            existing_vals = {(o.obs_type, o.value) for o in existing.observables}
            for ob in parsed_obs:
                if (ob.obs_type, ob.value) not in existing_vals:
                    existing.observables.append(ob)
                    existing_vals.add((ob.obs_type, ob.value))
            for at in atlas_list:
                if at not in existing.atlas_techniques:
                    existing.atlas_techniques.append(at)
            existing.updated_at = datetime.now(timezone.utc).isoformat()
            return {
                "promoted": True,
                "merged": True,
                "case_id": existing.case_id,
                "dedupe_key": dedupe_key,
                "case": existing.to_dict(),
            }

        case_id = f"case_{datetime.now(timezone.utc).strftime('%Y')}_{uuid.uuid4().hex[:8]}"
        auto_contain = bool(corroborated and sig_origin != "deception_only" and sev in ("high", "critical"))
        case = SecurityCase(
            case_id=case_id,
            title=title,
            dedupe_key=dedupe_key,
            entity_id=entity_id,
            technique_id=technique_id,
            status="New",
            severity=sev,
            tlp=tlp if tlp in VALID_TLP_LEVELS else "AMBER+STRICT",
            signal_origin=sig_origin,
            corroborated=bool(corroborated),
            auto_containment_eligible=auto_contain,
            promoted_from_observations=[observation_id],
            observables=parsed_obs,
            tasks=self._build_dfiq_tasks(technique_id, sig_origin, atlas_list),
            attack_techniques=[technique_id] if technique_id else [],
            atlas_techniques=atlas_list,
        )
        self.cases[case_id] = case
        self._open_by_dedupe[dedupe_key] = case_id
        return {
            "promoted": True,
            "merged": False,
            "case_id": case_id,
            "dedupe_key": dedupe_key,
            "case": case.to_dict(),
        }

    def transition_status(self, case_id: str, new_status: str, *, human_reviewed: bool = False) -> Dict[str, Any]:
        case = self.cases.get(case_id)
        if case is None:
            raise KeyError(f"Case '{case_id}' not found")
        if new_status not in VALID_CASE_STATUSES:
            raise ValueError(f"Invalid case status '{new_status}'")
        if new_status == "Containment" and case.signal_origin == "deception_only" and not case.corroborated and not human_reviewed:
            raise PermissionError(
                "Uncorroborated deception_only case cannot enter Containment without corroboration or explicit human review"
            )
        case.status = new_status
        case.updated_at = datetime.now(timezone.utc).isoformat()
        return case.to_dict()

    def run_velociraptor_vql_task(
        self,
        case_id: str,
        *,
        artifact_name: str,
        target_host: str,
        custom_vql: Optional[str] = None,
    ) -> Dict[str, Any]:
        case = self.cases.get(case_id)
        if case is None:
            raise KeyError(f"Case '{case_id}' not found")
        receipt = self.vql_runner.collect_artifact(artifact_name, target_host, custom_vql=custom_vql)
        task = CaseTask(
            task_id=f"task_{uuid.uuid4().hex[:10]}",
            title=f"Velociraptor VQL: {artifact_name} on {target_host}",
            status="Completed",
            task_type="velociraptor_vql",
            artifact_name=artifact_name,
            evidence_ref=receipt["receipt_id"],
            output=receipt,
        )
        case.tasks.append(task)
        case.updated_at = datetime.now(timezone.utc).isoformat()
        return task.to_dict()

    def close_case(
        self,
        case_id: str,
        *,
        closure_code: str,
        summary: str,
        actor: str,
        threat_intel_mgr: Any = None,
    ) -> Dict[str, Any]:
        case = self.cases.get(case_id)
        if case is None:
            raise KeyError(f"Case '{case_id}' not found")
        if closure_code not in VALID_CLOSURE_CODES:
            raise ValueError(f"Invalid closure_code '{closure_code}'; expected one of {VALID_CLOSURE_CODES}")

        case.closure_code = closure_code
        case.closure_summary = summary
        case.closed_by = actor
        case.status = "FalsePositive" if closure_code == "FalsePositive" else "Resolved"
        case.updated_at = datetime.now(timezone.utc).isoformat()
        if self._open_by_dedupe.get(case.dedupe_key) == case_id:
            del self._open_by_dedupe[case.dedupe_key]

        # Feed back into Phase 1 MISP sightings (0=positive, 1=false-positive, 2=expiration/benign)
        sighting_type = {"TruePositive": 0, "FalsePositive": 1, "BenignTruePositive": 2}[closure_code]
        ti = threat_intel_mgr or self.threat_intel_mgr
        emitted: List[Dict[str, Any]] = []
        for obs in case.observables:
            if not obs.ioc:
                continue
            record = {
                "observable": obs.value,
                "obs_type": obs.obs_type,
                "sighting_type": sighting_type,
                "closure_code": closure_code,
                "source": f"case:{case_id}",
                "recorded": False,
            }
            if ti is not None and hasattr(ti, "record_sighting"):
                try:
                    import inspect as _inspect, asyncio as _asyncio
                    res = ti.record_sighting(
                        obs.value,
                        sighting_type=sighting_type,
                        source=f"case:{case_id}",
                    )
                    if _inspect.isawaitable(res):
                        try:
                            _loop = _asyncio.get_running_loop()
                            _loop.create_task(res)
                            res = {"scheduled": True, "sighting_type": sighting_type}
                        except RuntimeError:
                            res = _asyncio.run(res)
                    record["recorded"] = True
                    record["misp_result"] = res
                except Exception as exc:
                    record["error"] = str(exc)
            emitted.append(record)
        case.misp_sightings_emitted = emitted
        return case.to_dict()


case_management_service = CaseManagementService()
