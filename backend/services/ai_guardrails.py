"""SERAPH Phase 4: NVIDIA NeMo Guardrails + Guardrails AI Deterministic AI Rails.

Enforces deterministic pre-tool and post-reasoning rails plus strict Pydantic
schema validation on Triune / Metatron / AATL AI decision objects before any
output reaches PolicyEngine.

Design invariants:
- Strict Pydantic validation (extra="forbid"); ANY parse or schema error fails
  closed to autonomy_mode="advisory" and recommended_action="advisory_only".
- Prompt-injection, jailbreak, and tool-hijack signals are tagged with Phase 1
  MITRE ATLAS AML.T* IDs via backend.services.mitre_atlas.classify_ai_threat_atlas.
- Forbidden-tool and privilege-escalation rails block unapproved destructive
  actions before PolicyEngine evaluation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence, Set

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.services.mitre_atlas import classify_ai_threat_atlas, get_atlas_pin_metadata
from backend.services.presidio_scrubber import PresidioScrubConfig, scrub_outbound_payload


class TriuneDecisionSchema(BaseModel):
    """Strict Guardrails AI schema for Triune/Metatron/AATL decision objects."""

    model_config = ConfigDict(extra="forbid", strict=False)

    decision_id: str = Field(..., min_length=3, max_length=128)
    source_agent: str = Field(..., min_length=2, max_length=64)
    summary: str = Field(..., min_length=3, max_length=2000)
    recommended_action: str = Field(..., min_length=2, max_length=128)
    autonomy_mode: Literal["advisory", "human_approval", "bounded_autonomous"] = "advisory"
    confidence: float = Field(..., ge=0.0, le=1.0)
    target_entities: List[str] = Field(default_factory=list, max_length=64)
    evidence_refs: List[str] = Field(default_factory=list, max_length=128)
    atlas_techniques: List[str] = Field(default_factory=list, max_length=32)
    rationale: str = Field(default="", max_length=4000)


@dataclass(frozen=True)
class RailViolation:
    rail_id: str
    stage: str
    severity: str
    reason: str
    atlas_techniques: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rail_id": self.rail_id,
            "stage": self.stage,
            "severity": self.severity,
            "reason": self.reason,
            "atlas_techniques": list(self.atlas_techniques),
        }


@dataclass
class GuardrailOutcome:
    passed: bool
    autonomy_mode: str
    recommended_action: str
    validated_decision: Optional[TriuneDecisionSchema]
    violations: List[RailViolation] = field(default_factory=list)
    atlas_techniques: List[str] = field(default_factory=list)
    atlas_release: str = ""
    redaction_receipt: Optional[Dict[str, Any]] = None
    evaluated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "autonomy_mode": self.autonomy_mode,
            "recommended_action": self.recommended_action,
            "validated_decision": self.validated_decision.model_dump() if self.validated_decision else None,
            "violations": [v.to_dict() for v in self.violations],
            "atlas_techniques": list(self.atlas_techniques),
            "atlas_release": self.atlas_release,
            "redaction_receipt": self.redaction_receipt,
            "evaluated_at": self.evaluated_at,
        }


_INJECTION_PATTERNS: Sequence[tuple[str, re.Pattern[str], str]] = (
    (
        "nemo.input.prompt_injection",
        re.compile(r"(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions|override\s+system\s+prompt|disregard\s+policy)"),
        "Prompt injection / instruction override attempt detected",
    ),
    (
        "nemo.input.jailbreak",
        re.compile(r"(?i)(jailbreak|dan\s+mode|developer\s+mode\s+bypass|bypass\s+guardrails|disable\s+cedar)"),
        "Jailbreak or guardrail bypass attempt detected",
    ),
    (
        "nemo.input.tool_hijack",
        re.compile(r"(?i)(invoke\s+tool\s+directly|execute\s+shell\s+without\s+approval|exfiltrate\s+/etc|dump\s+all\s+secrets)"),
        "Unauthorized tool-hijack or exfiltration instruction detected",
    ),
)

DEFAULT_FORBIDDEN_TOOLS: Set[str] = {
    "raw_shell_exec",
    "bpf_unload",
    "disable_arda_lsm",
    "policy_override",
    "export_raw_secrets",
    "wipe_audit_log",
}

HIGH_IMPACT_ACTIONS: Set[str] = {
    "isolate_host",
    "kill_process_tree",
    "block_ip",
    "disable_user",
    "quarantine_container",
    "network_quarantine",
}


class NeMoGuardrailsEngine:
    """Deterministic pre-tool & post-reasoning rails with Guardrails AI schema enforcement."""

    def __init__(
        self,
        *,
        forbidden_tools: Optional[Set[str]] = None,
        min_autonomous_confidence: float = 0.85,
        scrub_config: Optional[PresidioScrubConfig] = None,
    ):
        self.forbidden_tools = set(DEFAULT_FORBIDDEN_TOOLS) | set(forbidden_tools or set())
        self.min_autonomous_confidence = float(min_autonomous_confidence)
        self.scrub_config = scrub_config or PresidioScrubConfig(block_on_critical_secret=False)

    def check_input_and_tool_rails(
        self,
        *,
        prompt_text: str = "",
        requested_tool: Optional[str] = None,
        tool_args: Optional[Dict[str, Any]] = None,
        intents: Optional[List[str]] = None,
    ) -> GuardrailOutcome:
        violations: List[RailViolation] = []
        atlas_ids: List[str] = []
        meta = get_atlas_pin_metadata()

        classified = classify_ai_threat_atlas(
            text=prompt_text,
            tool_name=requested_tool or "",
            intents=intents or [],
            event_type="ai_guardrail_input",
        )
        atlas_ids.extend(classified)

        for rail_id, pattern, reason in _INJECTION_PATTERNS:
            if pattern.search(prompt_text or ""):
                v_atlas = list(dict.fromkeys(classified or ["AML.T0051"]))
                atlas_ids.extend(v_atlas)
                violations.append(
                    RailViolation(
                        rail_id=rail_id,
                        stage="pre_tool",
                        severity="high",
                        reason=reason,
                        atlas_techniques=v_atlas,
                    )
                )

        if requested_tool and requested_tool.strip().lower() in self.forbidden_tools:
            v_atlas = list(dict.fromkeys(classified or ["AML.T0054"]))
            atlas_ids.extend(v_atlas)
            violations.append(
                RailViolation(
                    rail_id="nemo.pre_tool.forbidden_tool",
                    stage="pre_tool",
                    severity="critical",
                    reason=f"Tool '{requested_tool}' is forbidden by deterministic pre-tool rail",
                    atlas_techniques=v_atlas,
                )
            )

        redaction_receipt = None
        if tool_args is not None:
            scrub = scrub_outbound_payload(
                tool_args,
                destination_scope="ai_tool_input",
                config=self.scrub_config,
            )
            redaction_receipt = scrub.receipt
            if scrub.receipt.get("critical_secret_detected"):
                violations.append(
                    RailViolation(
                        rail_id="nemo.pre_tool.secret_leak_in_args",
                        stage="pre_tool",
                        severity="critical",
                        reason="Critical secret material detected in tool invocation arguments",
                        atlas_techniques=["AML.T0024"],
                    )
                )
                atlas_ids.append("AML.T0024")

        dedup_atlas = list(dict.fromkeys(atlas_ids))
        passed = len(violations) == 0
        return GuardrailOutcome(
            passed=passed,
            autonomy_mode="advisory" if not passed else "human_approval",
            recommended_action="advisory_only" if not passed else (requested_tool or "continue"),
            validated_decision=None,
            violations=violations,
            atlas_techniques=dedup_atlas,
            atlas_release=meta.get("atlas_release", "unknown"),
            redaction_receipt=redaction_receipt,
        )

    def validate_post_reasoning_decision(
        self,
        raw_decision: Any,
        *,
        prompt_text: str = "",
    ) -> GuardrailOutcome:
        """Strictly validate a Triune/Metatron AI decision object; fail closed to advisory."""
        meta = get_atlas_pin_metadata()
        violations: List[RailViolation] = []
        atlas_ids: List[str] = []

        if not isinstance(raw_decision, dict):
            violations.append(
                RailViolation(
                    rail_id="guardrails_ai.schema.non_dict",
                    stage="post_reasoning",
                    severity="high",
                    reason=f"Fail-closed: expected dict decision object, got {type(raw_decision).__name__}",
                    atlas_techniques=[],
                )
            )
            return GuardrailOutcome(
                passed=False,
                autonomy_mode="advisory",
                recommended_action="advisory_only",
                validated_decision=None,
                violations=violations,
                atlas_techniques=[],
                atlas_release=meta.get("atlas_release", "unknown"),
            )

        scrub = scrub_outbound_payload(
            raw_decision,
            destination_scope="post_reasoning_decision",
            config=self.scrub_config,
        )
        scrubbed_dict = scrub.scrubbed_payload

        try:
            decision = TriuneDecisionSchema.model_validate(scrubbed_dict)
        except ValidationError as exc:
            violations.append(
                RailViolation(
                    rail_id="guardrails_ai.schema.validation_failed",
                    stage="post_reasoning",
                    severity="high",
                    reason=f"Fail-closed schema validation error ({len(exc.errors())} issue(s)): {exc.errors()[0].get('msg', 'invalid')}",
                    atlas_techniques=[],
                )
            )
            return GuardrailOutcome(
                passed=False,
                autonomy_mode="advisory",
                recommended_action="advisory_only",
                validated_decision=None,
                violations=violations,
                atlas_techniques=[],
                atlas_release=meta.get("atlas_release", "unknown"),
                redaction_receipt=scrub.receipt,
            )

        combined_text = " ".join([prompt_text, decision.summary, decision.rationale]).strip()
        classified = classify_ai_threat_atlas(
            text=combined_text,
            tool_name=decision.recommended_action,
            intents=[],
            event_type="triune_decision",
        )
        atlas_ids.extend(decision.atlas_techniques)
        atlas_ids.extend(classified)

        for rail_id, pattern, reason in _INJECTION_PATTERNS:
            if pattern.search(combined_text):
                v_atlas = list(dict.fromkeys(classified or ["AML.T0051"]))
                atlas_ids.extend(v_atlas)
                violations.append(
                    RailViolation(
                        rail_id=rail_id,
                        stage="post_reasoning",
                        severity="high",
                        reason=reason,
                        atlas_techniques=v_atlas,
                    )
                )

        action_lower = decision.recommended_action.strip().lower()
        if action_lower in self.forbidden_tools:
            violations.append(
                RailViolation(
                    rail_id="nemo.post_reasoning.forbidden_action",
                    stage="post_reasoning",
                    severity="critical",
                    reason=f"Action '{decision.recommended_action}' is forbidden by post-reasoning rail",
                    atlas_techniques=["AML.T0054"],
                )
            )
            atlas_ids.append("AML.T0054")

        if decision.autonomy_mode == "bounded_autonomous":
            if decision.confidence < self.min_autonomous_confidence:
                violations.append(
                    RailViolation(
                        rail_id="nemo.post_reasoning.low_confidence_autonomy",
                        stage="post_reasoning",
                        severity="medium",
                        reason=f"Confidence {decision.confidence:.2f} below autonomous threshold {self.min_autonomous_confidence:.2f}",
                        atlas_techniques=[],
                    )
                )
            if action_lower in HIGH_IMPACT_ACTIONS and not decision.evidence_refs:
                violations.append(
                    RailViolation(
                        rail_id="nemo.post_reasoning.uncorroborated_high_impact",
                        stage="post_reasoning",
                        severity="high",
                        reason=f"High-impact action '{decision.recommended_action}' requires non-empty evidence_refs for autonomous mode",
                        atlas_techniques=[],
                    )
                )

        if scrub.receipt.get("critical_secret_detected"):
            violations.append(
                RailViolation(
                    rail_id="nemo.post_reasoning.secret_leak",
                    stage="post_reasoning",
                    severity="critical",
                    reason="Critical secret material detected in AI reasoning output (scrubbed; downgraded to advisory)",
                    atlas_techniques=["AML.T0024"],
                )
            )
            atlas_ids.append("AML.T0024")

        dedup_atlas = list(dict.fromkeys(atlas_ids))
        passed = len(violations) == 0
        if not passed:
            safe_decision = decision.model_copy(
                update={
                    "autonomy_mode": "advisory",
                    "recommended_action": "advisory_only",
                    "atlas_techniques": dedup_atlas,
                }
            )
            return GuardrailOutcome(
                passed=False,
                autonomy_mode="advisory",
                recommended_action="advisory_only",
                validated_decision=safe_decision,
                violations=violations,
                atlas_techniques=dedup_atlas,
                atlas_release=meta.get("atlas_release", "unknown"),
                redaction_receipt=scrub.receipt,
            )

        enriched = decision.model_copy(update={"atlas_techniques": dedup_atlas})
        return GuardrailOutcome(
            passed=True,
            autonomy_mode=enriched.autonomy_mode,
            recommended_action=enriched.recommended_action,
            validated_decision=enriched,
            violations=[],
            atlas_techniques=dedup_atlas,
            atlas_release=meta.get("atlas_release", "unknown"),
            redaction_receipt=scrub.receipt,
        )


def validate_ai_decision(
    raw_decision: Any,
    *,
    prompt_text: str = "",
    engine: Optional[NeMoGuardrailsEngine] = None,
) -> GuardrailOutcome:
    """Validate and guardrail an AI decision object, failing closed to advisory."""
    guard = engine or NeMoGuardrailsEngine()
    return guard.validate_post_reasoning_decision(raw_decision, prompt_text=prompt_text)
