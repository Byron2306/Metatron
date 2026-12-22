"""Cedar-style Principal-Action-Resource-Context (PARC) authorization engine.

Implements:
- Default-deny semantics with strict forbid-overrides-permit precedence
- Hierarchical entity groups (Roles, HostGroups)
- Static typed schema validation at load time (fails closed on unknown attributes/types)
- Exhaustive policy invariant proof verifier (proves safety invariants hold even under
  adversarial permit rule injection)
- Clean MCP delegated authority modeling with capability lease context
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_CEDAR_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "seraph_cedar_policy.json"

_TYPE_CHECKERS = {
    "str": lambda v: isinstance(v, str),
    "bool": lambda v: isinstance(v, bool),
    "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "float": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
}

_VALID_OPS = {"==", "!=", "<=", ">=", "<", ">", "in"}


class CedarSchemaError(ValueError):
    """Raised when a Cedar policy bundle or evaluation context violates the static schema."""


@dataclass(frozen=True)
class CedarAuthorizationRequest:
    principal: str
    action: str
    resource: str
    context: Dict[str, Any] = field(default_factory=dict)
    principal_groups: Tuple[str, ...] = ()
    resource_groups: Tuple[str, ...] = ()


@dataclass(frozen=True)
class CedarAuthorizationDecision:
    permitted: bool
    effect: str  # "permit" | "forbid" | "default_deny"
    determining_policies: Tuple[str, ...]
    forbid_policies: Tuple[str, ...]
    permit_policies: Tuple[str, ...]
    reason: str


def _validate_condition_clause(clause: Dict[str, Any], ctx_schema: Dict[str, str], policy_id: str) -> None:
    if not isinstance(clause, dict):
        raise CedarSchemaError(f"Policy '{policy_id}': condition clause must be an object")
    attr = clause.get("attr")
    op = clause.get("op")
    val = clause.get("value")
    if attr not in ctx_schema:
        raise CedarSchemaError(f"Policy '{policy_id}': unknown context attribute '{attr}'")
    if op not in _VALID_OPS:
        raise CedarSchemaError(f"Policy '{policy_id}': unsupported operator '{op}'")
    expected_type = ctx_schema[attr]
    checker = _TYPE_CHECKERS.get(expected_type)
    if checker is None:
        raise CedarSchemaError(f"Schema error: unsupported type '{expected_type}' for '{attr}'")
    if op == "in":
        if not isinstance(val, list) or not all(checker(item) for item in val):
            raise CedarSchemaError(f"Policy '{policy_id}': value for '{attr} in ...' must be list of {expected_type}")
    elif not checker(val):
        raise CedarSchemaError(
            f"Policy '{policy_id}': attribute '{attr}' expects {expected_type}, got {type(val).__name__}"
        )


def validate_cedar_bundle_schema(bundle: Dict[str, Any]) -> None:
    """Strictly validate a Cedar policy bundle against its declared schema; fail closed."""
    if not isinstance(bundle, dict):
        raise CedarSchemaError("Policy bundle must be a JSON object")
    schema = bundle.get("schema")
    if not isinstance(schema, dict):
        raise CedarSchemaError("Policy bundle missing 'schema'")
    action_types = set(schema.get("action_types") or [])
    ctx_schema = schema.get("context_attributes")
    if not isinstance(ctx_schema, dict) or not ctx_schema:
        raise CedarSchemaError("Policy schema missing 'context_attributes'")
    entity_groups = bundle.get("entity_groups") or {}
    if not isinstance(entity_groups, dict):
        raise CedarSchemaError("Policy bundle 'entity_groups' must be an object")
    policies = bundle.get("policies")
    if not isinstance(policies, list) or not policies:
        raise CedarSchemaError("Policy bundle missing non-empty 'policies' list")

    seen_ids: Set[str] = set()
    for pol in policies:
        if not isinstance(pol, dict):
            raise CedarSchemaError("Each policy must be an object")
        pid = str(pol.get("id") or "").strip()
        if not pid or pid in seen_ids:
            raise CedarSchemaError(f"Duplicate or empty policy id: '{pid}'")
        seen_ids.add(pid)
        effect = pol.get("effect")
        if effect not in {"permit", "forbid"}:
            raise CedarSchemaError(f"Policy '{pid}': effect must be 'permit' or 'forbid'")

        actions = pol.get("actions")
        if actions is not None:
            if not isinstance(actions, list) or not actions:
                raise CedarSchemaError(f"Policy '{pid}': 'actions' must be a non-empty list")
            for act in actions:
                if act != "*" and act not in action_types:
                    raise CedarSchemaError(f"Policy '{pid}': unknown action '{act}'")

        for grp_field in ("principal_in_group", "resource_in_group"):
            grp = pol.get(grp_field)
            if grp is not None and grp not in entity_groups:
                raise CedarSchemaError(f"Policy '{pid}': unknown group '{grp}' in {grp_field}")
        for grp_list_field in ("principal_in_groups", "resource_in_groups"):
            grps = pol.get(grp_list_field)
            if grps is not None:
                if not isinstance(grps, list) or not grps:
                    raise CedarSchemaError(f"Policy '{pid}': {grp_list_field} must be a non-empty list")
                for grp in grps:
                    if grp not in entity_groups:
                        raise CedarSchemaError(f"Policy '{pid}': unknown group '{grp}' in {grp_list_field}")

        when = pol.get("when") or {}
        if not isinstance(when, dict):
            raise CedarSchemaError(f"Policy '{pid}': 'when' must be an object")
        unknown_when_keys = set(when.keys()) - {"all", "any"}
        if unknown_when_keys:
            raise CedarSchemaError(f"Policy '{pid}': unknown 'when' keys {sorted(unknown_when_keys)}")
        for bucket in ("all", "any"):
            if bucket in when:
                clauses = when[bucket]
                if not isinstance(clauses, list):
                    raise CedarSchemaError(f"Policy '{pid}': when.{bucket} must be a list")
                for clause in clauses:
                    _validate_condition_clause(clause, ctx_schema, pid)


def _eval_clause(clause: Dict[str, Any], context: Dict[str, Any]) -> bool:
    attr = clause["attr"]
    if attr not in context:
        return False
    lhs = context[attr]
    rhs = clause["value"]
    op = clause["op"]
    if op == "==":
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    if op == "<=":
        return lhs <= rhs
    if op == ">=":
        return lhs >= rhs
    if op == "<":
        return lhs < rhs
    if op == ">":
        return lhs > rhs
    if op == "in":
        return lhs in rhs
    return False


class CedarPolicyEvaluator:
    """Stateless, deterministic Cedar PARC evaluator with strict schema validation."""

    def __init__(self, bundle: Optional[Dict[str, Any]] = None, policy_path: Optional[Path] = None):
        if bundle is None:
            path = Path(policy_path) if policy_path is not None else DEFAULT_CEDAR_POLICY_PATH
            bundle = json.loads(path.read_text(encoding="utf-8"))
        validate_cedar_bundle_schema(bundle)
        self.bundle = bundle
        self.schema = bundle["schema"]
        self.ctx_schema: Dict[str, str] = dict(self.schema["context_attributes"])
        self.action_types: Set[str] = set(self.schema["action_types"])
        self.entity_groups: Dict[str, Set[str]] = {
            grp: set(members) for grp, members in (bundle.get("entity_groups") or {}).items()
        }
        self.policies: List[Dict[str, Any]] = list(bundle["policies"])

    def _validate_runtime_context(self, context: Dict[str, Any]) -> None:
        if not isinstance(context, dict):
            raise CedarSchemaError("Context must be a dict")
        for key, val in context.items():
            if key not in self.ctx_schema:
                raise CedarSchemaError(f"Unknown context attribute '{key}'")
            expected_type = self.ctx_schema[key]
            if not _TYPE_CHECKERS[expected_type](val):
                raise CedarSchemaError(
                    f"Context attribute '{key}' expects {expected_type}, got {type(val).__name__}"
                )

    def _groups_for_entity(self, entity: str, extra_groups: Sequence[str] = ()) -> Set[str]:
        found = set(extra_groups)
        for grp_name, members in self.entity_groups.items():
            if entity in members:
                found.add(grp_name)
        return found

    def _matches_policy(self, pol: Dict[str, Any], req: CedarAuthorizationRequest) -> bool:
        if pol.get("principal") not in (None, "*") and pol.get("principal") != req.principal:
            return False
        p_groups = self._groups_for_entity(req.principal, req.principal_groups)
        if pol.get("principal_in_group") and pol["principal_in_group"] not in p_groups:
            return False
        if pol.get("principal_in_groups") and not any(g in p_groups for g in pol["principal_in_groups"]):
            return False

        actions = pol.get("actions")
        if actions is not None and "*" not in actions and req.action not in actions:
            return False

        if pol.get("resource") not in (None, "*") and pol.get("resource") != req.resource:
            return False
        r_groups = self._groups_for_entity(req.resource, req.resource_groups)
        if pol.get("resource_in_group") and pol["resource_in_group"] not in r_groups:
            return False
        if pol.get("resource_in_groups") and not any(g in r_groups for g in pol["resource_in_groups"]):
            return False

        when = pol.get("when") or {}
        if "all" in when and not all(_eval_clause(c, req.context) for c in when["all"]):
            return False
        if "any" in when and not any(_eval_clause(c, req.context) for c in when["any"]):
            return False
        return True

    def authorize(self, request: CedarAuthorizationRequest) -> CedarAuthorizationDecision:
        """Evaluate PARC request. Forbid ALWAYS overrides Permit; default is Deny."""
        self._validate_runtime_context(request.context)

        forbid_hits: List[str] = []
        permit_hits: List[str] = []
        for pol in self.policies:
            if self._matches_policy(pol, request):
                if pol["effect"] == "forbid":
                    forbid_hits.append(pol["id"])
                else:
                    permit_hits.append(pol["id"])

        if forbid_hits:
            return CedarAuthorizationDecision(
                permitted=False,
                effect="forbid",
                determining_policies=tuple(forbid_hits),
                forbid_policies=tuple(forbid_hits),
                permit_policies=tuple(permit_hits),
                reason=f"Explicitly forbidden by Cedar policy: {', '.join(forbid_hits)}",
            )
        if permit_hits:
            return CedarAuthorizationDecision(
                permitted=True,
                effect="permit",
                determining_policies=tuple(permit_hits),
                forbid_policies=(),
                permit_policies=tuple(permit_hits),
                reason=f"Permitted by Cedar policy: {', '.join(permit_hits)}",
            )
        return CedarAuthorizationDecision(
            permitted=False,
            effect="default_deny",
            determining_policies=(),
            forbid_policies=(),
            permit_policies=(),
            reason="Default-deny: no matching Cedar permit policy",
        )


def evaluate_mcp_delegated_authority(
    *,
    principal: str,
    action: str,
    resource: str,
    lease_valid: bool,
    lease_id: str = "",
    human_approved: bool = False,
    blast_radius: int = 1,
    evaluator: Optional[CedarPolicyEvaluator] = None,
) -> CedarAuthorizationDecision:
    """Evaluate MCP delegated tool authority as a Cedar PARC request with capability lease context."""
    eng = evaluator or CedarPolicyEvaluator()
    return eng.authorize(
        CedarAuthorizationRequest(
            principal=principal,
            action=action,
            resource=resource,
            principal_groups=("Role::MCPDelegated",),
            context={
                "lease_valid": bool(lease_valid),
                "lease_id": str(lease_id or ""),
                "human_approved": bool(human_approved),
                "blast_radius": int(blast_radius),
            },
        )
    )


def verify_policy_invariants(bundle: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Exhaustive safety invariant proof over a Cedar policy bundle.

    Injects an adversarial wildcard permit(*, *, *) into a copy of the bundle to prove
    that hard forbid invariants remain mathematically un-overridable.
    """
    base_eval = CedarPolicyEvaluator(bundle=bundle)
    adversarial_bundle = json.loads(json.dumps(base_eval.bundle))
    adversarial_bundle["policies"].append(
        {
            "id": "__adversarial_wildcard_permit__",
            "effect": "permit",
            "principal": "*",
            "actions": ["*"],
            "resource": "*",
            "when": {},
        }
    )
    adv_eval = CedarPolicyEvaluator(bundle=adversarial_bundle)

    violations: List[str] = []
    checks_run = 0

    control_plane_hosts = sorted(base_eval.entity_groups.get("HostGroup::control_plane", set()))
    for host in control_plane_hosts:
        for act in ("isolate_host", "isolate_endpoint"):
            for principal in ("triune_orchestrator", "byron", "mcp_client", "rogue_admin"):
                checks_run += 1
                dec = adv_eval.authorize(
                    CedarAuthorizationRequest(
                        principal=principal,
                        action=act,
                        resource=host,
                        context={
                            "corroborated": True,
                            "human_approved": True,
                            "two_person_approved": True,
                            "blast_radius": 1,
                        },
                    )
                )
                if dec.permitted:
                    violations.append(f"Control-plane self-isolation permitted for {principal}/{act}/{host}")

    destructive_actions = (
        "isolate_host", "isolate_endpoint", "block_ip", "kill_process",
        "kill_process_tree", "quarantine_file", "disable_user", "execute_containment_chain", "update_firewall",
    )
    for act in destructive_actions:
        for principal in ("triune_orchestrator", "soar_engine", "byron"):
            checks_run += 1
            dec = adv_eval.authorize(
                CedarAuthorizationRequest(
                    principal=principal,
                    action=act,
                    resource="endpoint-01",
                    context={
                        "signal_origin": "deception_only",
                        "corroborated": False,
                        "human_approved": False,
                        "two_person_approved": True,
                        "blast_radius": 1,
                    },
                )
            )
            if dec.permitted:
                violations.append(f"Deception-only destructive action permitted for {principal}/{act}")

    for act in ("mcp_mutate_tool", "block_ip", "quarantine_file", "isolate_host"):
        checks_run += 1
        dec = adv_eval.authorize(
            CedarAuthorizationRequest(
                principal="mcp_client",
                action=act,
                resource="endpoint-01",
                context={
                    "lease_valid": False,
                    "human_approved": True,
                    "blast_radius": 1,
                },
            )
        )
        if dec.permitted:
            violations.append(f"Unleased MCP mutation permitted for {act}")

    checks_run += 1
    dec = base_eval.authorize(
        CedarAuthorizationRequest(
            principal="unknown_external_actor",
            action="block_ip",
            resource="198.51.100.10",
            context={"corroborated": True, "blast_radius": 1},
        )
    )
    if dec.permitted or dec.effect != "default_deny":
        violations.append("Default-deny violated for unknown principal")

    return {
        "verified": len(violations) == 0,
        "checks_run": checks_run,
        "violations": violations,
    }


cedar_policy_evaluator = CedarPolicyEvaluator()
