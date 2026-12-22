"""
Policy & Permissions Engine
===========================
Policy Decision Point (PDP) and Policy Enforcement Point (PEP).
Implements least privilege, action gates, and human-in-the-loop tiers.
"""

import os
import json
from pathlib import Path
import math
import hashlib
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class ApprovalTier(Enum):
    """Human-in-the-loop approval tiers"""
    AUTO = "auto"                       # Execute automatically
    SUGGEST = "suggest"                 # Suggest, wait for approval
    REQUIRE_APPROVAL = "require_approval"  # Require explicit approval
    TWO_PERSON = "two_person"           # Two-person rule for destructive actions


class ActionCategory(Enum):
    """Action categories with increasing privilege"""
    OBSERVE = "observe"         # Read-only queries
    COLLECT = "collect"         # Acquire artifacts
    CONTAIN = "contain"         # Isolate, block
    REMEDIATE = "remediate"     # Kill, delete, patch
    CREDENTIAL = "credential"   # Rotate/revoke tokens
    DECEPTION = "deception"     # Deploy honey tokens


@dataclass
class PolicyDecision:
    """Result of policy evaluation"""
    decision_id: str
    timestamp: str
    
    # Request
    principal: str
    action: str
    action_category: ActionCategory
    targets: List[str]
    
    # Decision
    permitted: bool
    approval_tier: ApprovalTier
    denial_reason: Optional[str]
    
    # Constraints
    allowed_scopes: List[str]
    rate_limit: Optional[int]       # Actions per hour
    blast_radius_cap: Optional[int] # Max targets
    ttl_seconds: int
    
    # Hash for audit
    decision_hash: str
    policy_version: str = "seraph-response-policy-v1.0.0"
    policy_bundle_sha256: str = ""
    trace_id: str = ""
    traceparent: str = ""


@dataclass
class RateLimitState:
    """Track rate limits per principal/action"""
    count: int
    window_start: datetime
    window_hours: int = 1


class PolicyEngine:
    """
    Policy Decision Point (PDP) for all agent/SOAR actions.
    
    Features:
    - Allowlisted tools per agent role (least privilege)
    - Action gates: rate limits, blast-radius caps
    - Human-in-the-loop tiers: observe → suggest → approve → auto
    - Trust-state based permissions
    """
    
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        self._initialized = True
        
        # Rate limiting state
        self.rate_limits: Dict[str, RateLimitState] = defaultdict(
            lambda: RateLimitState(count=0, window_start=datetime.now(timezone.utc))
        )
        
        # Pending approvals
        self.pending_approvals: Dict[str, PolicyDecision] = {}
        self.approval_votes: Dict[str, List[str]] = {}  # For two-person rule
        
        # Load policy rules + declarative OPA-style response policy bundle
        self._load_policy_rules()
        self._load_declarative_bundle()
        
        logger.info("Policy & Permissions Engine initialized (bundle=%s)", self.policy_version)
    
    def _load_policy_rules(self):
        """Load policy rules from config"""
        
        # Default action permissions by category
        self.action_permissions = {
            ActionCategory.OBSERVE: {
                "approval_tier": ApprovalTier.AUTO,
                "rate_limit": 1000,
                "blast_radius_cap": None,
                "ttl_seconds": 300
            },
            ActionCategory.COLLECT: {
                "approval_tier": ApprovalTier.AUTO,
                "rate_limit": 100,
                "blast_radius_cap": 50,
                "ttl_seconds": 600
            },
            ActionCategory.CONTAIN: {
                "approval_tier": ApprovalTier.SUGGEST,
                "rate_limit": 20,
                "blast_radius_cap": 10,
                "ttl_seconds": 300
            },
            ActionCategory.REMEDIATE: {
                "approval_tier": ApprovalTier.REQUIRE_APPROVAL,
                "rate_limit": 10,
                "blast_radius_cap": 5,
                "ttl_seconds": 180
            },
            ActionCategory.CREDENTIAL: {
                "approval_tier": ApprovalTier.TWO_PERSON,
                "rate_limit": 5,
                "blast_radius_cap": 3,
                "ttl_seconds": 60
            },
            ActionCategory.DECEPTION: {
                "approval_tier": ApprovalTier.REQUIRE_APPROVAL,
                "rate_limit": 10,
                "blast_radius_cap": 20,
                "ttl_seconds": 3600
            }
        }
        
        # Trust state -> allowed action categories
        self.trust_permissions = {
            "trusted": [ActionCategory.OBSERVE, ActionCategory.COLLECT, 
                       ActionCategory.CONTAIN, ActionCategory.REMEDIATE,
                       ActionCategory.CREDENTIAL, ActionCategory.DECEPTION],
            "degraded": [ActionCategory.OBSERVE, ActionCategory.COLLECT,
                        ActionCategory.CONTAIN],
            "unknown": [ActionCategory.OBSERVE],
            "quarantined": []
        }
        
        # Tool allowlist by role
        self.tool_allowlist = {
            "agent": [
                "process_list", "process_kill", "network_scan", "file_hash",
                "memory_dump", "network_isolate", "firewall_block"
            ],
            "operator": [
                "process_list", "process_kill", "network_scan", "file_hash",
                "memory_dump", "network_isolate", "firewall_block",
                "credential_rotate", "agent_deploy", "playbook_execute"
            ],
            "admin": ["*"]  # All tools
        }
        
        # High-risk actions requiring elevated approval
        self.high_risk_actions = [
            "credential_revoke", "mass_isolate", "wipe", "format",
            "agent_uninstall", "firewall_disable", "encryption_key_rotate"
        ]
    
    def _load_declarative_bundle(self, bundle_path: Optional[Path] = None) -> None:
        """Load versioned, declarative OPA-style response policy bundle (fail-closed)."""
        default_path = Path(__file__).resolve().parent.parent / "config" / "seraph_response_policy.json"
        path = bundle_path or Path(os.environ.get("SERAPH_RESPONSE_POLICY_PATH", str(default_path)))
        raw = path.read_bytes()
        self.policy_bundle = json.loads(raw.decode("utf-8"))
        self.policy_version = str(self.policy_bundle.get("policy_version") or "unknown")
        self.policy_bundle_sha256 = hashlib.sha256(raw).hexdigest()
        self.high_impact_actions = set(self.policy_bundle.get("high_impact_actions", []))
        self.destructive_actions = set(self.policy_bundle.get("destructive_actions", []))
        self.deception_signal_sources = set(
            self.policy_bundle.get("deception_separation", {}).get("deception_signal_sources", [])
        )
        for act, cfg in self.policy_bundle.get("action_tiers", {}).items():
            if cfg.get("approval_tier") == "two_person":
                if act not in self.high_risk_actions:
                    self.high_risk_actions.append(act)

    def _evaluate_opa_adapter(self, opa_input: Dict[str, Any], opa_url: Optional[str] = None) -> Tuple[bool, str]:
        """Optional OPA HTTP policy evaluation adapter. Always fails closed on error/unavailability."""
        url = (opa_url if opa_url is not None else os.environ.get("SERAPH_OPA_URL", "")).strip()
        if not url:
            return True, "local_bundle"
        import urllib.request
        req = urllib.request.Request(
            url,
            data=json.dumps({"input": opa_input}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        timeout_s = float(os.environ.get("SERAPH_OPA_TIMEOUT_SECONDS", "3.0"))
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                if resp.status != 200:
                    return False, f"OPA policy engine returned HTTP {resp.status} (fail-closed)"
                body = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return False, f"OPA policy engine unavailable (fail-closed): {type(exc).__name__}"
        result = body.get("result") if isinstance(body, dict) else None
        if isinstance(result, bool):
            return (True, "opa_allow") if result else (False, "Denied by OPA policy")
        if isinstance(result, dict) and result.get("allow") is True:
            return True, str(result.get("reason") or "opa_allow")
        reason = result.get("reason") if isinstance(result, dict) else "Denied by OPA policy (fail-closed)"
        return False, str(reason or "Denied by OPA policy (fail-closed)")

    async def persist_decision(self, db: Any, decision: PolicyDecision) -> Dict[str, Any]:
        """Persist a policy decision/approval record in MongoDB (in-memory fallback only when db is None)."""
        doc = asdict(decision)
        doc["action_category"] = decision.action_category.value
        doc["approval_tier"] = decision.approval_tier.value
        doc["status"] = "pending" if decision.approval_tier in (ApprovalTier.REQUIRE_APPROVAL, ApprovalTier.TWO_PERSON) else ("permitted" if decision.permitted else "denied")
        doc["votes"] = []
        if db is None:
            return doc
        await db.policy_approvals.update_one(
            {"decision_id": decision.decision_id},
            {"$set": doc},
            upsert=True,
        )
        return doc

    async def approve_persisted(self, db: Any, decision_id: str, approver: str) -> Tuple[bool, str]:
        """Approve a decision and persist the approval state to MongoDB when available."""
        ok, msg = self.approve(decision_id, approver)
        if db is not None and ok:
            status = "approved" if decision_id not in self.pending_approvals else "pending_second_approval"
            await db.policy_approvals.update_one(
                {"decision_id": decision_id},
                {"$set": {"status": status, "last_approver": approver, "updated_at": datetime.now(timezone.utc).isoformat()},
                 "$addToSet": {"votes": approver}},
            )
        return ok, msg

    async def require_persisted_approval(self, db: Any, decision_id: str, action: str) -> Tuple[bool, str]:
        """Fail closed for high-impact execution when MongoDB persistence is missing or decision unapproved."""
        if action in getattr(self, "high_impact_actions", set()) and db is None:
            return False, "High-impact action requires persisted approval store (db unavailable; fail-closed)"
        if db is None:
            return False, "Approval store unavailable"
        rec = await db.policy_approvals.find_one({"decision_id": decision_id})
        if not rec:
            return False, "Persisted approval record not found"
        if rec.get("status") != "approved":
            return False, f"Decision is not approved (status={rec.get('status')})"
        return True, "Persisted approval verified"

    def _get_action_category(self, action: str) -> ActionCategory:
        """Determine action category from action name"""
        collect_actions = ['dump', 'capture', 'export', 'download', 'acquire']
        contain_actions = ['isolate', 'block', 'quarantine', 'suspend', 'disable']
        remediate_actions = ['kill', 'delete', 'remove', 'patch', 'clean', 'terminate']
        credential_actions = ['rotate', 'revoke', 'reset', 'regenerate']
        deception_actions = ['honeypot', 'decoy', 'canary', 'trap']
        
        action_lower = action.lower()
        
        for keyword in credential_actions:
            if keyword in action_lower:
                return ActionCategory.CREDENTIAL
        
        for keyword in deception_actions:
            if keyword in action_lower:
                return ActionCategory.DECEPTION
        
        for keyword in remediate_actions:
            if keyword in action_lower:
                return ActionCategory.REMEDIATE
        
        for keyword in contain_actions:
            if keyword in action_lower:
                return ActionCategory.CONTAIN
        
        for keyword in collect_actions:
            if keyword in action_lower:
                return ActionCategory.COLLECT
        
        return ActionCategory.OBSERVE
    
    def _check_rate_limit(self, principal: str, action: str, 
                          category: ActionCategory) -> Tuple[bool, str]:
        """Check if action is within rate limits"""
        key = f"{principal}:{category.value}"
        state = self.rate_limits[key]
        
        now = datetime.now(timezone.utc)
        window_age = (now - state.window_start).total_seconds() / 3600
        
        # Reset window if expired
        if window_age >= state.window_hours:
            state.count = 0
            state.window_start = now
        
        limit = self.action_permissions[category]["rate_limit"]
        
        if limit and state.count >= limit:
            return False, f"Rate limit exceeded: {state.count}/{limit} per hour"
        
        # Increment counter
        state.count += 1
        
        return True, "Within rate limit"
    
    def _check_blast_radius(self, targets: List[str], 
                            category: ActionCategory) -> Tuple[bool, str]:
        """Check if targets are within blast radius cap"""
        cap = self.action_permissions[category]["blast_radius_cap"]
        
        if cap and len(targets) > cap:
            return False, f"Blast radius exceeded: {len(targets)} targets > {cap} cap"
        
        return True, "Within blast radius"
    
    def _check_tool_permission(self, principal: str, tool_id: str, 
                               role: str = "agent") -> Tuple[bool, str]:
        """Check if principal has permission to use tool"""
        allowed_tools = self.tool_allowlist.get(role, [])
        
        if "*" in allowed_tools:
            return True, "Admin access"
        
        if tool_id not in allowed_tools:
            return False, f"Tool '{tool_id}' not in allowlist for role '{role}'"
        
        return True, "Tool allowed"
    
    def evaluate(self, principal: str, action: str, targets: List[str],
                 trust_state: str = "unknown", role: str = "agent",
                 tool_id: str = None, evidence_confidence: float = 0.5,
                 incident_mode: str = "normal",
                 signal_sources: Optional[List[str]] = None,
                 deception_only: bool = False,
                 corroborated: bool = False,
                 human_approved: bool = False,
                 opa_url: Optional[str] = None) -> PolicyDecision:
        """
        Evaluate a policy decision.
        
        Args:
            principal: Who is requesting (agent:{id}, operator:{user})
            action: What action is requested
            targets: What are the targets
            trust_state: Current trust state of principal
            role: Role of principal
            tool_id: Specific tool being used
            evidence_confidence: How confident are we in the evidence (0-1)
            incident_mode: normal / elevated / emergency
        
        Returns:
            PolicyDecision with permit/deny and constraints
        """
        import uuid
        
        decision_id = f"pdp-{uuid.uuid4().hex[:12]}"
        timestamp = datetime.now(timezone.utc).isoformat()

        # Fail-closed validation on untrusted/malformed inputs
        if (
            isinstance(evidence_confidence, bool)
            or not isinstance(evidence_confidence, (int, float))
            or math.isnan(evidence_confidence)
            or not 0.0 <= float(evidence_confidence) <= 1.0
        ):
            return self._deny_decision(
                decision_id, timestamp, principal, action, ActionCategory.OBSERVE,
                targets if isinstance(targets, list) else [],
                "Evidence confidence must be between 0 and 1",
            )
        if not isinstance(targets, list) or not targets or any(not isinstance(t, str) or not t.strip() for t in targets):
            return self._deny_decision(
                decision_id, timestamp, principal, action, ActionCategory.OBSERVE, [],
                "At least one valid target is required",
            )

        # OpenCanary separation: deception/honeypot signals alone cannot directly authorize destructive actions
        normalized_sources = [str(s).strip().lower() for s in (signal_sources or []) if str(s).strip()]
        is_deception_only = deception_only or (
            bool(normalized_sources) and all(s in getattr(self, "deception_signal_sources", set()) for s in normalized_sources)
        )
        if action in getattr(self, "destructive_actions", set()) and is_deception_only and not corroborated and not human_approved:
            return self._deny_decision(
                decision_id, timestamp, principal, action, self._get_action_category(action), targets,
                "Deception-only signal cannot directly authorize destructive response without non-deception corroboration or explicit human approval",
            )

        # Cedar PARC forbid-overrides-permit hard invariants (control-plane protection, deception-only guard)
        try:
            from backend.services.cedar_policy import CedarAuthorizationRequest, cedar_policy_evaluator
            cedar_ctx = {
                "signal_origin": "deception_only" if is_deception_only else "sensor",
                "corroborated": bool(corroborated),
                "human_approved": bool(human_approved),
                "blast_radius": len(targets),
                "evidence_confidence": float(evidence_confidence),
                "incident_mode": str(incident_mode),
                "trust_state": str(trust_state),
            }
            for target_res in targets:
                cedar_dec = cedar_policy_evaluator.authorize(
                    CedarAuthorizationRequest(
                        principal=principal,
                        action=action,
                        resource=target_res,
                        context=cedar_ctx,
                    )
                )
                if cedar_dec.effect == "forbid":
                    return self._deny_decision(
                        decision_id, timestamp, principal, action, self._get_action_category(action), targets,
                        cedar_dec.reason,
                    )
        except Exception as cedar_exc:
            logger.warning("Cedar policy invariant check warning: %s", cedar_exc)

        # Optional OPA HTTP evaluation (fails closed on error/unavailability)
        opa_ok, opa_msg = self._evaluate_opa_adapter(
            {
                "principal": principal,
                "action": action,
                "targets": targets,
                "trust_state": trust_state,
                "role": role,
                "tool_id": tool_id,
                "evidence_confidence": evidence_confidence,
                "incident_mode": incident_mode,
                "deception_only": is_deception_only,
                "corroborated": corroborated,
                "human_approved": human_approved,
                "policy_version": getattr(self, "policy_version", "unknown"),
            },
            opa_url=opa_url,
        )
        if not opa_ok:
            return self._deny_decision(
                decision_id, timestamp, principal, action, self._get_action_category(action), targets, opa_msg
            )

        # Determine action category
        category = self._get_action_category(action)
        
        # Check trust state permissions
        allowed_categories = self.trust_permissions.get(trust_state, [])
        
        if category not in allowed_categories:
            return self._deny_decision(
                decision_id, timestamp, principal, action, category, targets,
                f"Action category '{category.value}' not allowed for trust state '{trust_state}'"
            )
        
        # Check tool permission
        if tool_id:
            tool_ok, tool_msg = self._check_tool_permission(principal, tool_id, role)
            if not tool_ok:
                return self._deny_decision(
                    decision_id, timestamp, principal, action, category, targets, tool_msg
                )
        
        # Check rate limit
        rate_ok, rate_msg = self._check_rate_limit(principal, action, category)
        if not rate_ok:
            return self._deny_decision(
                decision_id, timestamp, principal, action, category, targets, rate_msg
            )
        
        # Check blast radius
        blast_ok, blast_msg = self._check_blast_radius(targets, category)
        if not blast_ok:
            return self._deny_decision(
                decision_id, timestamp, principal, action, category, targets, blast_msg
            )
        
        # Determine approval tier
        base_tier = self.action_permissions[category]["approval_tier"]
        
        # Elevate tier for high-risk actions
        if action in self.high_risk_actions:
            base_tier = ApprovalTier.TWO_PERSON
        
        # Emergency context must never weaken an approval requirement.
        if incident_mode not in {"normal", "elevated", "emergency"}:
            return self._deny_decision(
                decision_id, timestamp, principal, action, category, targets,
                "Invalid incident mode",
            )
        bundle_tier = getattr(self, "policy_bundle", {}).get("action_tiers", {}).get(action, {}).get("approval_tier")
        if bundle_tier == "two_person":
            base_tier = ApprovalTier.TWO_PERSON
        elif bundle_tier == "require_approval" and base_tier in (ApprovalTier.AUTO, ApprovalTier.SUGGEST):
            base_tier = ApprovalTier.REQUIRE_APPROVAL
        
        # Elevate tier if low evidence confidence
        if evidence_confidence < 0.3 and base_tier == ApprovalTier.AUTO:
            base_tier = ApprovalTier.SUGGEST
        
        # Build decision
        perms = self.action_permissions[category]
        
        from backend.services.otel_tracing import seraph_tracer
        with seraph_tracer.start_span(
            "policy_engine.evaluate",
            stage="policy",
            attributes={
                "seraph.decision_id": decision_id,
                "seraph.policy_bundle_sha256": getattr(self, "policy_bundle_sha256", ""),
                "seraph.approval_tier": base_tier.value,
                "seraph.action": action,
            },
        ) as (trace_ctx, _span_attrs):
            decision = PolicyDecision(
                decision_id=decision_id,
                timestamp=timestamp,
                principal=principal,
                action=action,
                action_category=category,
                targets=targets,
                permitted=True,
                approval_tier=base_tier,
                denial_reason=None,
                allowed_scopes=[category.value],
                rate_limit=perms["rate_limit"],
                blast_radius_cap=perms["blast_radius_cap"],
                ttl_seconds=perms["ttl_seconds"],
                decision_hash="",
                policy_version=getattr(self, "policy_version", "unknown"),
                policy_bundle_sha256=getattr(self, "policy_bundle_sha256", ""),
                trace_id=trace_ctx.trace_id,
                traceparent=trace_ctx.traceparent,
            )
        
        # Compute decision hash for audit
        decision.decision_hash = self._hash_decision(decision)
        
        # Track if approval needed
        if base_tier in [ApprovalTier.REQUIRE_APPROVAL, ApprovalTier.TWO_PERSON]:
            self.pending_approvals[decision_id] = decision
        
        logger.info(f"POLICY: {principal} | {action} | {len(targets)} targets | "
                   f"PERMIT ({base_tier.value})")
        
        return decision
    
    def _deny_decision(self, decision_id: str, timestamp: str,
                       principal: str, action: str, category: ActionCategory,
                       targets: List[str], reason: str) -> PolicyDecision:
        """Create a denial decision"""
        decision = PolicyDecision(
            decision_id=decision_id,
            timestamp=timestamp,
            principal=principal,
            action=action,
            action_category=category,
            targets=targets,
            permitted=False,
            approval_tier=ApprovalTier.REQUIRE_APPROVAL,
            denial_reason=reason,
            allowed_scopes=[],
            rate_limit=None,
            blast_radius_cap=None,
            ttl_seconds=0,
            decision_hash="",
            policy_version=getattr(self, "policy_version", "unknown"),
            policy_bundle_sha256=getattr(self, "policy_bundle_sha256", ""),
            trace_id=_active_trace_id(),
            traceparent=_active_traceparent(),
        )
        
        decision.decision_hash = self._hash_decision(decision)
        
        logger.warning(f"POLICY: {principal} | {action} | DENY: {reason}")
        
        return decision
    
    def _hash_decision(self, decision: PolicyDecision) -> str:
        """Hash decision for audit trail"""
        data = {
            "decision_id": decision.decision_id,
            "principal": decision.principal,
            "action": decision.action,
            "targets": decision.targets,
            "permitted": decision.permitted
        }
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:32]
    
    def approve(self, decision_id: str, approver: str) -> Tuple[bool, str]:
        """Approve a pending decision"""
        if decision_id not in self.pending_approvals:
            return False, "Decision not found or already processed"
        
        decision = self.pending_approvals[decision_id]
        try:
            issued_at = datetime.fromisoformat(decision.timestamp)
            if issued_at.tzinfo is None:
                issued_at = issued_at.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            self.pending_approvals.pop(decision_id, None)
            self.approval_votes.pop(decision_id, None)
            return False, "Decision timestamp invalid; request denied"
        if datetime.now(timezone.utc) > issued_at + timedelta(seconds=decision.ttl_seconds):
            self.pending_approvals.pop(decision_id, None)
            self.approval_votes.pop(decision_id, None)
            return False, "Decision expired; reevaluation required"
        if not approver or approver == decision.principal:
            return False, "Requester cannot approve their own action"

        if decision.approval_tier == ApprovalTier.TWO_PERSON:
            # Track approval votes
            if decision_id not in self.approval_votes:
                self.approval_votes[decision_id] = []
            
            if approver in self.approval_votes[decision_id]:
                return False, "Already voted"
            
            self.approval_votes[decision_id].append(approver)
            
            if len(self.approval_votes[decision_id]) < 2:
                return True, "Approval recorded (1/2). Need one more approver."
            
            # Two approvals received
            del self.pending_approvals[decision_id]
            del self.approval_votes[decision_id]
            return True, "Two-person approval complete. Action permitted."
        
        else:
            del self.pending_approvals[decision_id]
            return True, "Approval granted. Action permitted."
    
    def deny(self, decision_id: str, denier: str, reason: str = None) -> bool:
        """Deny a pending decision"""
        if decision_id in self.pending_approvals:
            del self.pending_approvals[decision_id]
            if decision_id in self.approval_votes:
                del self.approval_votes[decision_id]
            logger.info(f"POLICY: Decision {decision_id} denied by {denier}")
            return True
        return False
    
    def get_pending_approvals(self) -> List[Dict]:
        """Get all pending approvals"""
        return [asdict(d) for d in self.pending_approvals.values()]
    
    def evaluate_with_supply_chain_posture(
        self,
        *,
        base_risk_score: float,
        host_posture: Any,
    ) -> Dict[str, Any]:
        """
        Phase 3 (GUAC -> PolicyEngine): Incorporate live host supply-chain exposure
        into risk thresholds. VEX not_affected/fixed CVEs do not inflate risk.
        """
        posture_dict = host_posture.model_dump() if hasattr(host_posture, "model_dump") else dict(host_posture)
        delta = float(posture_dict.get("supply_chain_risk_delta") or 0.0)
        eff_crit = list(posture_dict.get("effective_critical_cves") or [])
        vex_sup = list(posture_dict.get("vex_suppressed_cves") or [])
        adjusted = round(min(1.0, max(0.0, float(base_risk_score) + delta)), 3)
        escalated_tier = (
            "two_person_approval"
            if (eff_crit or adjusted >= 0.85)
            else ("single_approval" if adjusted >= 0.60 else "auto_with_audit")
        )
        return {
            "base_risk_score": float(base_risk_score),
            "supply_chain_risk_delta": delta,
            "adjusted_risk_score": adjusted,
            "recommended_tier": escalated_tier,
            "effective_critical_cves": eff_crit,
            "vex_suppressed_cves": vex_sup,
        }

    def get_policy_status(self) -> Dict:
        """Get policy engine status"""
        return {
            "pending_approvals": len(self.pending_approvals),
            "rate_limit_entries": len(self.rate_limits),
            "action_categories": [c.value for c in ActionCategory],
            "approval_tiers": [t.value for t in ApprovalTier]
        }


# Global singleton
policy_engine = PolicyEngine()


def _active_trace_id() -> str:
    try:
        from backend.services.otel_tracing import current_trace_id
        return current_trace_id()
    except Exception:
        return ""


def _active_traceparent() -> str:
    try:
        from backend.services.otel_tracing import current_traceparent
        return current_traceparent()
    except Exception:
        return ""
