from backend.services.policy_engine import ApprovalTier, PolicyEngine
from backend.services.agent_deployment import AgentDeploymentService


def fresh_engine():
    engine = PolicyEngine()
    engine._initialized = False
    engine.__init__()
    engine.rate_limits.clear()
    engine.pending_approvals.clear()
    engine.approval_votes.clear()
    return engine


def test_emergency_mode_never_downgrades_remediation_approval():
    engine = fresh_engine()
    decision = engine.evaluate(
        "operator:alice", "delete_file", ["host-1"],
        trust_state="trusted", role="operator", incident_mode="emergency",
    )
    assert decision.permitted
    assert decision.approval_tier == ApprovalTier.REQUIRE_APPROVAL


def test_requester_cannot_approve_their_own_decision():
    engine = fresh_engine()
    decision = engine.evaluate(
        "operator:alice", "delete_file", ["host-1"],
        trust_state="trusted", role="operator",
    )
    assert engine.approve(decision.decision_id, "operator:alice") == (
        False, "Requester cannot approve their own action"
    )


def test_agent_deployment_never_assumes_privileged_default_credentials():
    service = AgentDeploymentService(db=None, api_url="https://seraph.invalid")
    assert service.default_credentials == {}


def test_invalid_confidence_and_empty_targets_fail_closed():
    engine = fresh_engine()
    invalid_confidence = engine.evaluate(
        "operator:alice", "observe", ["host-1"], trust_state="trusted",
        role="operator", evidence_confidence=1.5,
    )
    empty_targets = engine.evaluate(
        "operator:alice", "observe", [], trust_state="trusted", role="operator",
    )
    assert not invalid_confidence.permitted
    assert not empty_targets.permitted
