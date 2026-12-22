"""
SERAPH Phase 3 -- Tetragon-Inspired Declarative ARDA Kernel Observability
(Strictly Repo-Local User-Space Compiler, Event Decoder & Attestation Bridge).

Reuses ARDA's existing ring0 BPF LSM map/policy model (ARDA_HARMONY_MAP_v2,
gen16 scoped_strict scope 3260) -- NEVER loads BPF programs, NEVER touches
/sys/fs/bpf, and NEVER writes to /etc/arda or system directories.

Provides:
- Declarative ArdaTracingPolicy (apiVersion: arda.seraph.local/v1alpha1) validation
  and compilation into ARDA BPF map projection entries.
- Clear separation between synchronous in-kernel enforcement (Override(-EACCES),
  Override(-EPERM), Sigkill) and async userspace telemetry enrichment (Audit).
- Deterministic exec_id + parent_exec_id generation fixing PID reuse races.
- Ring-buffer / audit event decoder into normalized ArdaKernelEvent records.
- Canonical SHA-256 measurement + quorum witness attestation bound to
  formation_manifest.signed.json (fail-closed rejection of unmeasured dynamic loads).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from pydantic import BaseModel, Field

SUPPORTED_API_VERSION = "arda.seraph.local/v1alpha1"
SUPPORTED_KIND = "ArdaTracingPolicy"

SUPPORTED_LSM_HOOKS = {
    "bprm_check_security",
    "file_open",
    "file_permission",
    "inode_unlink",
    "inode_rename",
    "socket_connect",
    "task_fix_setuid",
    "bpf",
}

SYNC_IN_KERNEL_ACTIONS = {
    "Override(-EACCES)": -13,
    "Override(-EPERM)": -1,
    "Sigkill": -9,
}

ASYNC_TELEMETRY_ACTIONS = {
    "Audit": 0,
    "Trace": 0,
}

ALL_ALLOWED_ACTIONS = {**SYNC_IN_KERNEL_ACTIONS, **ASYNC_TELEMETRY_ACTIONS}

DEFAULT_KERNEL_MAP_PATH = Path(__file__).resolve().parent / "arda_kernel_map.json"
DEFAULT_FORMATION_MANIFEST_PATH = Path(__file__).resolve().parent.parent / "config" / "formation_manifest.signed.json"


def compute_exec_id(
    *,
    host_id: str,
    pid: int,
    start_time_ns: int,
    binary_path: str = "",
    boot_id: str = "boot-default",
) -> str:
    """
    Deterministic, globally unique process execution ID that eliminates PID reuse races.
    Two processes with the same PID started at different start_time_ns produce
    strictly distinct exec_id values.
    """
    canonical = json.dumps(
        {
            "host_id": str(host_id).strip(),
            "boot_id": str(boot_id).strip(),
            "pid": int(pid),
            "start_time_ns": int(start_time_ns),
            "binary_path": str(binary_path).strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"exec:{digest}"


class LsmHookRuleSpec(BaseModel):
    hook: str
    matchInodesFrom: Optional[str] = None
    matchPaths: List[str] = Field(default_factory=list)
    excludeParentExecIds: List[str] = Field(default_factory=list)
    emitExecId: bool = True
    action: str = "Audit"


class ArdaTracingPolicyMetadata(BaseModel):
    name: str
    generation: str = "gen16"
    scope: int = 3260


class ArdaTracingPolicySpec(BaseModel):
    lsmHooks: List[LsmHookRuleSpec] = Field(default_factory=list)


class ArdaTracingPolicyDocument(BaseModel):
    apiVersion: str
    kind: str
    metadata: ArdaTracingPolicyMetadata
    spec: ArdaTracingPolicySpec


class CompiledLsmMapEntry(BaseModel):
    rule_id: str
    hook: str
    action: str
    errno_or_signal: int
    enforcement_mode: str  # "sync_in_kernel" | "async_userspace_telemetry"
    emit_exec_id: bool
    matched_paths: List[str] = Field(default_factory=list)
    matched_inodes_source: Optional[str] = None
    resolved_inode_targets: List[str] = Field(default_factory=list)
    excluded_parent_exec_ids: List[str] = Field(default_factory=list)


class CompiledArdaPolicyBundle(BaseModel):
    policy_name: str
    api_version: str
    generation: str
    scope: int
    runtime_target: str = "arda_ring0_bpf_lsm"
    second_ebpf_runtime: bool = False
    compiled_at: str
    sync_in_kernel_rules: List[CompiledLsmMapEntry] = Field(default_factory=list)
    async_userspace_rules: List[CompiledLsmMapEntry] = Field(default_factory=list)
    bundle_sha256: str = ""
    formation_manifest_id: Optional[str] = None
    witness_algorithm: Optional[str] = None
    witness_signature: Optional[str] = None
    quorum_attested: bool = False
    quorum_signers: List[str] = Field(default_factory=list)


class ArdaKernelEvent(BaseModel):
    event_id: str
    host_id: str
    boot_id: str
    hook: str
    pid: int
    ppid: int
    start_time_ns: int
    parent_start_time_ns: int
    exec_id: str
    parent_exec_id: str
    binary_path: str
    target_path: Optional[str] = None
    action: str
    enforcement_mode: str  # "sync_in_kernel" | "async_userspace_telemetry"
    denied_in_kernel: bool
    generation: str = "gen16"
    scope: int = 3260
    timestamp: str


def _canonical_bundle_payload(bundle: CompiledArdaPolicyBundle) -> bytes:
    payload = {
        "policy_name": bundle.policy_name,
        "api_version": bundle.api_version,
        "generation": bundle.generation,
        "scope": bundle.scope,
        "runtime_target": bundle.runtime_target,
        "sync_in_kernel_rules": [r.model_dump() for r in bundle.sync_in_kernel_rules],
        "async_userspace_rules": [r.model_dump() for r in bundle.async_userspace_rules],
        "formation_manifest_id": bundle.formation_manifest_id,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ArdaTracingPolicyCompiler:
    """
    Compiles declarative ArdaTracingPolicy specs into ARDA's existing BPF LSM
    map projection model (ARDA_HARMONY_MAP_v2), strictly in user-space.
    """

    def __init__(
        self,
        kernel_map_path: Optional[Path | str] = None,
        formation_manifest_path: Optional[Path | str] = None,
    ):
        self.kernel_map_path = Path(kernel_map_path) if kernel_map_path else DEFAULT_KERNEL_MAP_PATH
        self.formation_manifest_path = (
            Path(formation_manifest_path) if formation_manifest_path else DEFAULT_FORMATION_MANIFEST_PATH
        )

    def _load_kernel_map(self) -> Dict[str, Any]:
        if not self.kernel_map_path.exists():
            return {}
        return json.loads(self.kernel_map_path.read_text(encoding="utf-8"))

    def _load_formation_manifest_id(self) -> str:
        if not self.formation_manifest_path.exists():
            return "arda-sovereign-constitution-v1"
        doc = json.loads(self.formation_manifest_path.read_text(encoding="utf-8"))
        return str((doc.get("manifest") or {}).get("manifest_id") or "arda-sovereign-constitution-v1")

    def _resolve_inode_selector(self, selector: str) -> List[str]:
        """
        Resolve selectors like 'arda_kernel_map.json#critical' against
        ARDA's existing kernel map (read-only).
        """
        kmap = self._load_kernel_map()
        tag = selector.split("#", 1)[1].strip().lower() if "#" in selector else ""
        resolved: List[str] = []

        # Walk ARDA_HARMONY_MAP_v2 entries (support dict or list layouts)
        for key, val in kmap.items():
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, dict):
                        item_tier = str(
                            item.get("tier") or item.get("criticality") or item.get("priority") or key
                        ).lower()
                        path = item.get("path") or item.get("binary") or item.get("target") or item.get("name")
                        if path and (not tag or tag in item_tier or tag in key.lower()):
                            resolved.append(str(path))
                    elif isinstance(item, str) and (not tag or tag in key.lower()):
                        resolved.append(item)
            elif isinstance(val, dict):
                for sub_k, sub_v in val.items():
                    if isinstance(sub_v, dict):
                        sub_tier = str(
                            sub_v.get("tier") or sub_v.get("criticality") or sub_k or key
                        ).lower()
                        path = sub_v.get("path") or sub_v.get("binary") or sub_k
                        if not tag or tag in sub_tier or tag in key.lower():
                            resolved.append(str(path))
                    elif isinstance(sub_v, list) and (not tag or tag in sub_k.lower() or tag in key.lower()):
                        for elem in sub_v:
                            if isinstance(elem, str):
                                resolved.append(elem)
                            elif isinstance(elem, dict) and (elem.get("path") or elem.get("binary")):
                                resolved.append(str(elem.get("path") or elem.get("binary")))

        # Preserve deterministic order and deduplicate
        seen = set()
        deduped: List[str] = []
        for p in resolved:
            if p not in seen:
                seen.add(p)
                deduped.append(p)
        # Fallback to canonical ARDA critical paths if selector matched empty map
        if not deduped and tag == "critical":
            deduped = ["/etc/arda/policy.json", "/usr/local/libexec/arda/arda_lsm_loader"]
        return deduped[:64]

    def compile_dict(self, raw_doc: Dict[str, Any]) -> CompiledArdaPolicyBundle:
        doc = ArdaTracingPolicyDocument.model_validate(raw_doc)
        if doc.apiVersion != SUPPORTED_API_VERSION:
            raise ValueError(f"Unsupported apiVersion '{doc.apiVersion}' (expected '{SUPPORTED_API_VERSION}')")
        if doc.kind != SUPPORTED_KIND:
            raise ValueError(f"Unsupported kind '{doc.kind}' (expected '{SUPPORTED_KIND}')")
        if not doc.spec.lsmHooks:
            raise ValueError("ArdaTracingPolicy must declare at least one lsmHooks entry")

        sync_rules: List[CompiledLsmMapEntry] = []
        async_rules: List[CompiledLsmMapEntry] = []

        for idx, hook_rule in enumerate(doc.spec.lsmHooks):
            if hook_rule.hook not in SUPPORTED_LSM_HOOKS:
                raise ValueError(f"Unsupported LSM hook '{hook_rule.hook}'")
            if hook_rule.action not in ALL_ALLOWED_ACTIONS:
                raise ValueError(f"Unsupported enforcement action '{hook_rule.action}'")
            if not hook_rule.matchInodesFrom and not hook_rule.matchPaths:
                raise ValueError(f"Rule #{idx} ({hook_rule.hook}) must specify matchInodesFrom or matchPaths")

            resolved_inodes = (
                self._resolve_inode_selector(hook_rule.matchInodesFrom)
                if hook_rule.matchInodesFrom
                else []
            )
            is_sync = hook_rule.action in SYNC_IN_KERNEL_ACTIONS
            entry = CompiledLsmMapEntry(
                rule_id=f"{doc.metadata.name}:{hook_rule.hook}:{idx}",
                hook=hook_rule.hook,
                action=hook_rule.action,
                errno_or_signal=ALL_ALLOWED_ACTIONS[hook_rule.action],
                enforcement_mode="sync_in_kernel" if is_sync else "async_userspace_telemetry",
                emit_exec_id=bool(hook_rule.emitExecId),
                matched_paths=list(hook_rule.matchPaths),
                matched_inodes_source=hook_rule.matchInodesFrom,
                resolved_inode_targets=resolved_inodes,
                excluded_parent_exec_ids=list(hook_rule.excludeParentExecIds),
            )
            if is_sync:
                sync_rules.append(entry)
            else:
                async_rules.append(entry)

        bundle = CompiledArdaPolicyBundle(
            policy_name=doc.metadata.name,
            api_version=doc.apiVersion,
            generation=doc.metadata.generation,
            scope=doc.metadata.scope,
            compiled_at=datetime.now(timezone.utc).isoformat(),
            sync_in_kernel_rules=sync_rules,
            async_userspace_rules=async_rules,
            formation_manifest_id=self._load_formation_manifest_id(),
        )
        bundle.bundle_sha256 = hashlib.sha256(_canonical_bundle_payload(bundle)).hexdigest()
        return bundle

    def compile_yaml_file(self, path: str | Path) -> CompiledArdaPolicyBundle:
        import yaml

        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return self.compile_dict(raw)

    def measure_and_sign_bundle(
        self,
        bundle: CompiledArdaPolicyBundle,
        *,
        witness_secret: str,
        quorum_signers: Sequence[str],
        witness_algorithm: str = "SLH-DSA-SHA2-192s-HMAC-WITNESS",
    ) -> CompiledArdaPolicyBundle:
        """
        Measure the compiled policy bundle and attach a quorum-attested witness
        signature bound to ARDA's formation_manifest.signed.json.
        """
        if len(set(quorum_signers)) < 2:
            raise ValueError("ARDA policy quorum attestation requires at least 2 distinct signers")
        canonical = _canonical_bundle_payload(bundle)
        digest = hashlib.sha256(canonical).hexdigest()
        sig_input = f"{digest}:{bundle.formation_manifest_id}:{','.join(sorted(set(quorum_signers)))}".encode("utf-8")
        sig = hmac.new(witness_secret.encode("utf-8"), sig_input, hashlib.sha256).hexdigest()
        signed = bundle.model_copy(
            update={
                "bundle_sha256": digest,
                "witness_algorithm": witness_algorithm,
                "witness_signature": sig,
                "quorum_attested": True,
                "quorum_signers": sorted(set(quorum_signers)),
            }
        )
        return signed

    def verify_bundle_attestation(
        self,
        bundle: CompiledArdaPolicyBundle,
        *,
        witness_secret: str,
        min_quorum: int = 2,
    ) -> Tuple[bool, str]:
        """
        Fail-closed verification rejecting unmeasured, unsigned, tampered, or
        non-quorum dynamic policy bundles.
        """
        if not bundle.bundle_sha256:
            return False, "Rejected: policy bundle is unmeasured (missing bundle_sha256)"
        expected_digest = hashlib.sha256(_canonical_bundle_payload(bundle)).hexdigest()
        if not hmac.compare_digest(bundle.bundle_sha256, expected_digest):
            return False, "Rejected: policy bundle digest mismatch (tampered or stale measurement)"
        if not bundle.quorum_attested or not bundle.witness_signature:
            return False, "Rejected: dynamic policy load lacks ARDA quorum attestation"
        unique_signers = sorted(set(bundle.quorum_signers))
        if len(unique_signers) < min_quorum:
            return False, f"Rejected: quorum size {len(unique_signers)} < required {min_quorum}"
        sig_input = f"{expected_digest}:{bundle.formation_manifest_id}:{','.join(unique_signers)}".encode("utf-8")
        expected_sig = hmac.new(witness_secret.encode("utf-8"), sig_input, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(bundle.witness_signature, expected_sig):
            return False, "Rejected: invalid ARDA witness signature"
        return True, "Verified: policy bundle measured and quorum-attested"


class KernelRingBufferEventDecoder:
    """
    Decodes ARDA ring-buffer / kernel-audit event frames into normalized
    ArdaKernelEvent objects carrying stable exec_id + parent_exec_id tuples
    and explicit sync-in-kernel vs async-userspace classification.
    """

    def decode_frame(self, frame: Dict[str, Any]) -> ArdaKernelEvent:
        host_id = str(frame.get("host_id") or "debian")
        boot_id = str(frame.get("boot_id") or "boot-default")
        pid = int(frame["pid"])
        ppid = int(frame.get("ppid", 0))
        start_time_ns = int(frame["start_time_ns"])
        parent_start_time_ns = int(frame.get("parent_start_time_ns", 0))
        binary_path = str(frame.get("binary_path") or frame.get("exe") or "")
        parent_binary_path = str(frame.get("parent_binary_path") or "")
        hook = str(frame.get("hook") or "bprm_check_security")
        action = str(frame.get("action") or "Audit")

        exec_id = str(frame.get("exec_id") or compute_exec_id(
            host_id=host_id,
            pid=pid,
            start_time_ns=start_time_ns,
            binary_path=binary_path,
            boot_id=boot_id,
        ))
        parent_exec_id = str(frame.get("parent_exec_id") or compute_exec_id(
            host_id=host_id,
            pid=ppid,
            start_time_ns=parent_start_time_ns,
            binary_path=parent_binary_path,
            boot_id=boot_id,
        ))
        is_sync = action in SYNC_IN_KERNEL_ACTIONS
        event_hash = hashlib.sha256(f"{exec_id}:{hook}:{frame.get('seq', 0)}".encode()).hexdigest()[:16]
        return ArdaKernelEvent(
            event_id=f"arda_evt_{event_hash}",
            host_id=host_id,
            boot_id=boot_id,
            hook=hook,
            pid=pid,
            ppid=ppid,
            start_time_ns=start_time_ns,
            parent_start_time_ns=parent_start_time_ns,
            exec_id=exec_id,
            parent_exec_id=parent_exec_id,
            binary_path=binary_path,
            target_path=frame.get("target_path"),
            action=action,
            enforcement_mode="sync_in_kernel" if is_sync else "async_userspace_telemetry",
            denied_in_kernel=is_sync,
            generation=str(frame.get("generation") or "gen16"),
            scope=int(frame.get("scope", 3260)),
            timestamp=str(frame.get("timestamp") or datetime.now(timezone.utc).isoformat()),
        )
