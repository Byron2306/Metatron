"""SERAPH Phase 2 (World Model & Governed Autonomy) conformance test suite.

Covers all Phase 2 blueprints:
- #2 MITRE D3FEND (SHA-256 pin, ATT&CK <-> Digital Artifact <-> D3FEND, PlaybookAction & ARDA rule mapping, TVR stamping)
- #11 Cedar (PARC default-deny, forbid-overrides-permit, strict schema fail-closed, invariant proofs, MCP delegated authority)
- #3 Temporal (event-sourced durable workflows, Signal approvals, TTL expiry, crash replay, retry semantics, LIFO Saga rollbacks)
- #4 TheHive + Yeti DFIQ + Velociraptor VQL (Alert->Case dedupe, Cortex analyzers, deception containment gate, read-only VQL, MISP closure feedback)
- Thinkst Canary (DNS/HTTP/kubeconfig/cloned_doc/SQL trigger canarytokens, redaction, high-signal deception_only observation emission)
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import pytest

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


# =============================================================================
# 1. MITRE D3FEND (#2)
# =============================================================================

def test_d3fend_pin_verification_and_tamper_detection(tmp_path):
    from backend.services.mitre_d3fend import DEFAULT_D3FEND_PIN_PATH, verify_d3fend_pin, VALID_D3FEND_TACTICS
    from backend.mitre_catalog import verify_mitre_d3fend_pin

    res = verify_d3fend_pin()
    assert res["verified"] is True
    assert res["d3fend_release"] == "v1.0.0"
    assert set(VALID_D3FEND_TACTICS).issubset(set(res["tactics"]))
    assert verify_mitre_d3fend_pin()["verified"] is True

    # Tamper with ontology_sha256 -> must fail closed
    tampered = json.loads(DEFAULT_D3FEND_PIN_PATH.read_text(encoding="utf-8"))
    tampered["mappings"][0]["digital_artifact"] = "d3f:TamperedArtifact"
    tampered_path = tmp_path / "tampered_d3fend.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    bad = verify_d3fend_pin(tampered_path)
    assert bad["verified"] is False
    assert "SHA-256 mismatch" in bad["reason"]


def test_d3fend_maps_every_playbook_action_and_arda_rules():
    from backend.soar_engine import PlaybookAction, SOAREngine
    from backend.services.mitre_d3fend import get_d3fend_for_arda_rule, VALID_D3FEND_TACTICS

    for action in PlaybookAction:
        mapping = SOAREngine.get_d3fend_mapping(action)
        assert mapping is not None, f"Missing D3FEND mapping for PlaybookAction.{action.name}"
        assert mapping["d3fend_id"].startswith("D3-")
        assert mapping["tactic"] in VALID_D3FEND_TACTICS

    for rule_id in ("arda.exec_deny", "arda.open_protect", "arda.net_egress_drop", "arda.ptrace_deny", "arda.kmod_lock", "arda.cred_protect"):
        rule_map = get_d3fend_for_arda_rule(rule_id)
        assert rule_map is not None
        assert rule_map["d3fend_id"].startswith("D3-")
        assert rule_map["tactic"] in VALID_D3FEND_TACTICS


def test_d3fend_digital_artifact_ranking_respects_policy_engine():
    from backend.services.mitre_d3fend import get_d3fend_for_attack, rank_defensive_responses
    from backend.services.policy_engine import PolicyEngine

    # Sub-technique fallback (T1055.001 -> T1055)
    sub = get_d3fend_for_attack("T1055.001")
    assert sub["matched"] is True
    assert sub["digital_artifact"] == "d3f:ProcessMemory"

    pe = PolicyEngine()
    ranked = rank_defensive_responses(
        ["T1059.004", "T1071"],
        policy_engine=pe,
        principal="triune_orchestrator",
        targets=["endpoint-01"],
        deception_only=True,
        corroborated=False,
        human_approved=False,
    )
    assert len(ranked) >= 4
    # Deterministic ranking: scores descending
    scores = [r["score"] for r in ranked]
    assert scores == sorted(scores, reverse=True)
    # D3FEND recommendations NEVER bypass PolicyEngine deception-only guard on destructive actions
    destructive_decisions = [r["policy_decision"] for r in ranked if r["destructive"] and r["policy_decision"]]
    assert destructive_decisions
    assert all(d["permitted"] is False for d in destructive_decisions)


def test_d3fend_stamped_onto_tvr_and_dsse_statement(tmp_path, monkeypatch):
    from backend.evidence_bundle import EvidenceBundleManager

    monkeypatch.setenv("TVR_SIGNING_KEY", "test-phase2-d3fend-signing-key-32-chars-min!!")
    monkeypatch.setenv("SERAPH_INTOTO_KEY_DIR", str(tmp_path / "keys"))
    mgr = EvidenceBundleManager(evidence_root=tmp_path / "bundle")
    tvr_dir = mgr.write_tvr(
        "T1059.004",
        {"validation_id": "val-phase2-d3fend", "summary": "Phase 2 D3FEND TVR test", "status": "verified"},
    )
    tvr_json = json.loads((tvr_dir / "tvr.json").read_text(encoding="utf-8"))
    assert tvr_json["d3fend_release"] == "v1.0.0"
    assert len(tvr_json["d3fend_ontology_sha256"]) == 64
    d3_ids = {c["d3fend_id"] for c in tvr_json["d3fend_countermeasures"]}
    assert {"D3-EAL", "D3-PSA", "D3-PT", "D3-NI"}.issubset(d3_ids)

    verified = mgr.verify_tvr_bundle(tvr_dir)
    assert verified["valid"] is True
    assert verified["d3fend_release"] == "v1.0.0"
    assert len(verified["d3fend_countermeasures"]) >= 4


# =============================================================================
# 2. Cedar PARC Authorization (#11)
# =============================================================================

def test_cedar_schema_validation_fails_closed():
    from backend.services.cedar_policy import (
        CedarAuthorizationRequest,
        CedarPolicyEvaluator,
        CedarSchemaError,
        DEFAULT_CEDAR_POLICY_PATH,
    )

    base = json.loads(DEFAULT_CEDAR_POLICY_PATH.read_text(encoding="utf-8"))

    # Unknown context attribute in policy rule -> fail closed
    bad_attr = json.loads(json.dumps(base))
    bad_attr["policies"][0]["when"]["all"].append({"attr": "typo_attribute", "op": "==", "value": True})
    with pytest.raises(CedarSchemaError, match="unknown context attribute"):
        CedarPolicyEvaluator(bundle=bad_attr)

    # Type mismatch in policy rule -> fail closed
    bad_type = json.loads(json.dumps(base))
    bad_type["policies"][0]["when"]["all"][1]["value"] = "not_a_bool"
    with pytest.raises(CedarSchemaError, match="expects bool"):
        CedarPolicyEvaluator(bundle=bad_type)

    # Unknown attribute at runtime evaluation -> fail closed
    ev = CedarPolicyEvaluator()
    with pytest.raises(CedarSchemaError, match="Unknown context attribute"):
        ev.authorize(CedarAuthorizationRequest(
            principal="triune_orchestrator",
            action="observe",
            resource="endpoint-01",
            context={"undeclared_key": 123},
        ))


def test_cedar_forbid_overrides_permit_and_invariant_proofs():
    from backend.services.cedar_policy import (
        CedarAuthorizationRequest,
        CedarPolicyEvaluator,
        verify_policy_invariants,
    )

    proof = verify_policy_invariants()
    assert proof["verified"] is True
    assert proof["checks_run"] >= 80
    assert proof["violations"] == []

    ev = CedarPolicyEvaluator()
    # Managed endpoint isolate permitted with two-person approval + blast_radius <= 1
    ok = ev.authorize(CedarAuthorizationRequest(
        principal="triune_orchestrator",
        action="isolate_host",
        resource="endpoint-01",
        context={"two_person_approved": True, "blast_radius": 1, "corroborated": True},
    ))
    assert ok.permitted is True
    assert ok.effect == "permit"

    # Control-plane isolate ALWAYS forbidden even with two-person approval
    cp_deny = ev.authorize(CedarAuthorizationRequest(
        principal="triune_orchestrator",
        action="isolate_host",
        resource="lenovo-debian",
        context={"two_person_approved": True, "blast_radius": 1, "corroborated": True},
    ))
    assert cp_deny.permitted is False
    assert cp_deny.effect == "forbid"
    assert "forbid_control_plane_self_isolation" in cp_deny.forbid_policies


def test_policy_engine_and_mcp_enforce_cedar_invariants():
    from backend.services.policy_engine import PolicyEngine
    from backend.services.mcp_server import authorize_delegated_tool_call

    pe = PolicyEngine()
    # Control-plane self-isolation must be denied by Cedar forbid inside PolicyEngine.evaluate
    cp_dec = pe.evaluate(
        principal="triune_orchestrator",
        action="isolate_host",
        targets=["lenovo-debian"],
        trust_state="trusted",
        evidence_confidence=0.99,
        corroborated=True,
        human_approved=True,
    )
    assert cp_dec.permitted is False
    assert "forbid_control_plane_self_isolation" in (cp_dec.denial_reason or '')

    # MCP delegated authority: read allowed, unleased mutation forbidden, leased+approved mutation permitted
    read_dec = authorize_delegated_tool_call(
        principal="mcp_client", action="mcp_read_tool", resource="endpoint-01", lease_valid=False
    )
    assert read_dec.permitted is True

    unleased = authorize_delegated_tool_call(
        principal="mcp_client", action="mcp_mutate_tool", resource="endpoint-01", lease_valid=False, human_approved=True
    )
    assert unleased.permitted is False
    assert unleased.effect == "forbid"
    assert "forbid_mcp_unleased_mutation" in unleased.forbid_policies

    leased = authorize_delegated_tool_call(
        principal="mcp_client",
        action="mcp_mutate_tool",
        resource="endpoint-01",
        lease_valid=True,
        lease_id="lease-abc123",
        human_approved=True,
        blast_radius=1,
    )
    assert leased.permitted is True


# =============================================================================
# 3. Temporal-style Durable Workflows & Saga Rollbacks (#3)
# =============================================================================

@pytest.mark.asyncio
async def test_durable_workflow_signal_two_person_approval_and_ttl():
    from backend.services.durable_workflow import DurableWorkflowEngine, WorkflowActivityStep
    from backend.services.policy_engine import PolicyEngine

    executed = []

    async def fake_exec(connector, payload, idem_key):
        executed.append((connector, payload, idem_key))
        return {"ok": True, "connector": connector}

    eng = DurableWorkflowEngine(policy_engine=PolicyEngine(), activity_executor=fake_exec)
    t0 = datetime(2026, 12, 22, 22, 0, 0, tzinfo=timezone.utc)
    st = await eng.start_workflow(
        principal="triune_orchestrator",
        action="isolate_host",
        targets=["endpoint-01"],
        steps=[WorkflowActivityStep(step_id="s1", connector_name="isolate_host", payload={"host_id": "endpoint-01"})],
        corroborated=True,
        human_approved=False,
        approval_ttl_seconds=600,
        now=t0,
    )
    assert st["stage"] == "awaiting_approval"
    assert st["required_approvers"] == 2
    assert st["pending_approvers"] == 2
    assert executed == []

    # First approval
    st1 = await eng.deliver_signal(st["workflow_id"], "approve", actor="byron", reason="verified", now=t0 + timedelta(seconds=30))
    assert st1["stage"] == "awaiting_approval"
    assert st1["pending_approvers"] == 1

    # Duplicate approver rejected
    with pytest.raises(ValueError, match="distinct approver"):
        await eng.deliver_signal(st["workflow_id"], "approve", actor="byron", now=t0 + timedelta(seconds=45))

    # Second distinct approver completes quorum and executes
    st2 = await eng.deliver_signal(st["workflow_id"], "approve", actor="soc_lead", reason="concur", now=t0 + timedelta(seconds=60))
    assert st2["stage"] == "completed"
    assert st2["completed_steps"] == ["s1"]
    assert len(executed) == 1

    # TTL expiration test
    st_ttl = await eng.start_workflow(
        principal="triune_orchestrator",
        action="isolate_host",
        targets=["endpoint-02"],
        steps=[WorkflowActivityStep(step_id="s1", connector_name="isolate_host", payload={"host_id": "endpoint-02"})],
        corroborated=True,
        human_approved=False,
        approval_ttl_seconds=60,
        now=t0,
    )
    expired = await eng.deliver_signal(st_ttl["workflow_id"], "approve", actor="byron", now=t0 + timedelta(seconds=120))
    assert expired["stage"] == "timed_out"


@pytest.mark.asyncio
async def test_durable_workflow_saga_lifo_compensation_and_retry_semantics():
    from backend.services.durable_workflow import DurableWorkflowEngine, RetryPolicy, WorkflowActivityStep

    call_log = []
    flaky_attempts = {"count": 0}

    async def saga_exec(connector, payload, idem_key):
        call_log.append(connector)
        if connector == "block_ip":
            flaky_attempts["count"] += 1
            if flaky_attempts["count"] == 1:
                raise ConnectionError("transient firewall timeout")
            return {"blocked": payload["ip_address"]}
        if connector == "kill_process_tree":
            raise ValueError("non-retryable invalid pid")
        return {"ok": True, "connector": connector}

    eng = DurableWorkflowEngine(activity_executor=saga_exec)
    st = await eng.start_workflow(
        principal="soar_engine",
        action="execute_containment_chain",
        targets=["endpoint-01"],
        steps=[
            WorkflowActivityStep(
                step_id="step1_block",
                connector_name="block_ip",
                payload={"ip_address": "198.51.100.44"},
                retry_policy=RetryPolicy(initial_interval=0.0, maximum_attempts=3),
            ),
            WorkflowActivityStep(
                step_id="step2_isolate",
                connector_name="isolate_host",
                payload={"host_id": "endpoint-01"},
                retry_policy=RetryPolicy(initial_interval=0.0, maximum_attempts=2),
            ),
            WorkflowActivityStep(
                step_id="step3_kill",
                connector_name="kill_process_tree",
                payload={"pid": -1},
                retry_policy=RetryPolicy(initial_interval=0.0, maximum_attempts=3, non_retryable_error_types=("ValueError",)),
            ),
        ],
    )
    assert st["stage"] == "compensated"
    # step1 retried once (2 calls), step2 ran once, step3 failed immediately on non-retryable ValueError (1 call),
    # then LIFO compensations ran: unisolate_host BEFORE unblock_ip!
    assert call_log == ["block_ip", "block_ip", "isolate_host", "kill_process_tree", "unisolate_host", "unblock_ip"]
    assert [c["compensation_connector"] for c in st["compensations_run"]] == ["unisolate_host", "unblock_ip"]
    # Monotonic sequence numbers in append-only event history
    seqs = [e.seq for e in eng.history.get_history(st["workflow_id"])]
    assert seqs == list(range(1, len(seqs) + 1))


@pytest.mark.asyncio
async def test_durable_workflow_crash_replay_never_refires_completed_steps():
    from backend.services.durable_workflow import DurableWorkflowEngine, WorkflowActivityStep

    fired = []
    fail_step2 = {"should_fail": True}

    async def exec_fn(connector, payload, idem_key):
        fired.append(connector)
        if connector == "step2_conn" and fail_step2["should_fail"]:
            raise RuntimeError("simulated worker crash")
        return {"done": connector}

    eng = DurableWorkflowEngine(activity_executor=exec_fn)
    steps = [
        WorkflowActivityStep(step_id="s1", connector_name="step1_conn", payload={}, compensation_connector=""),
        WorkflowActivityStep(step_id="s2", connector_name="step2_conn", payload={}, compensation_connector=""),
    ]
    # Run initial start (auto_execute=False so we can simulate step1 completing then crash)
    st = await eng.start_workflow(
        principal="soar_engine",
        action="collect_forensics",
        targets=["endpoint-01"],
        steps=steps,
        auto_execute=False,
    )
    # Manually complete step1 in history and simulate crash before step2
    wf = eng.workflows[st["workflow_id"]]
    wf.completed_steps = ["s1"]
    await eng.history.append(st["workflow_id"], "ACTIVITY_COMPLETED", wf.stage, {"step_id": "s1", "connector": "step1_conn"})
    # Wipe in-memory completed_steps to simulate process restart, then resume from history
    wf.completed_steps = []
    fail_step2["should_fail"] = False
    resumed = await eng.resume_workflow(st["workflow_id"])
    assert resumed["stage"] == "completed"
    assert fired == ["step2_conn"]  # step1_conn was NOT re-fired!


# =============================================================================
# 4. TheHive Alert->Case + Cortex Analyzers + DFIQ + Velociraptor VQL (#4)
# =============================================================================

def test_thehive_case_promotion_dedupe_analyzers_and_deception_gate():
    from backend.services.case_management import CaseManagementService

    cms = CaseManagementService()
    # Low uncorroborated sensor alert stays in Alert queue
    low = cms.promote_alert(
        observation_id="obs-low-1",
        entity_id="endpoint-01",
        technique_id="T1059.004",
        severity="low",
        title="Minor shell event",
        corroborated=False,
    )
    assert low["promoted"] is False

    # Alert storm with same (entity_id, technique_id, time_bucket) merges into ONE case
    ts = "2026-12-22T22:15:00+00:00"
    p1 = cms.promote_alert(
        observation_id="obs-hi-1",
        entity_id="endpoint-01",
        technique_id="T1059.004",
        severity="high",
        title="Suspicious Unix shell execution",
        observed_at=ts,
        corroborated=True,
        observables=[
            {"type": "ip", "value": "100.113.55.14"},  # Tailscale CGNAT -> warninglist safe
            {"type": "domain", "value": "xk9q2z7m4p8w1v5r.badc2.example"},  # high entropy -> suspicious
        ],
    )
    assert p1["promoted"] is True
    assert p1["merged"] is False
    case_id = p1["case_id"]
    verdicts = {o["value"]: o["analyzer_verdict"] for o in p1["case"]["observables"]}
    assert verdicts["100.113.55.14"] == "safe"
    assert verdicts["xk9q2z7m4p8w1v5r.badc2.example"] == "suspicious"
    # DFIQ checklist tasks attached for T1059
    assert any(t["dfiq_id"] == "DFIQ-1059-01" for t in p1["case"]["tasks"])

    p2 = cms.promote_alert(
        observation_id="obs-hi-2",
        entity_id="endpoint-01",
        technique_id="T1059.004",
        severity="critical",
        title="Repeated shell alert",
        observed_at="2026-12-22T22:20:00+00:00",
        corroborated=True,
    )
    assert p2["merged"] is True
    assert p2["case_id"] == case_id
    assert len(cms.cases) == 1
    assert cms.cases[case_id].severity == "critical"

    # Uncorroborated deception_only case cannot jump directly to Containment without human review
    dec = cms.promote_alert(
        observation_id="obs-canary-1",
        entity_id="endpoint-02",
        technique_id="T1003",
        severity="high",
        title="Canary credential touched",
        signal_origin="deception_only",
        corroborated=False,
    )
    assert dec["promoted"] is True
    assert dec["case"]["auto_containment_eligible"] is False
    with pytest.raises(PermissionError, match="deception_only"):
        cms.transition_status(dec["case_id"], "Containment", human_reviewed=False)
    reviewed = cms.transition_status(dec["case_id"], "Containment", human_reviewed=True)
    assert reviewed["status"] == "Containment"


def test_velociraptor_vql_readonly_guard_and_misp_closure_feedback():
    from backend.services.case_management import CaseManagementService
    from backend.threat_intel import ThreatIntelManager

    ti = ThreatIntelManager()
    cms = CaseManagementService(threat_intel_mgr=ti)
    p = cms.promote_alert(
        observation_id="obs-vql-1",
        entity_id="endpoint-01",
        technique_id="T1071",
        severity="high",
        title="Suspected C2 beacon",
        corroborated=True,
        observables=[{"type": "ip", "value": "198.51.100.77", "ioc": True}],
    )
    cid = p["case_id"]

    # Read-only allowlisted VQL artifact succeeds and attaches triage receipt
    vql_task = cms.run_velociraptor_vql_task(cid, artifact_name="Linux.Network.Netstat", target_host="endpoint-01")
    assert vql_task["status"] == "Completed"
    assert vql_task["output"]["read_only"] is True
    assert vql_task["evidence_ref"].startswith("vql_")

    # Mutating / arbitrary VQL MUST fail closed
    with pytest.raises(ValueError, match="Unsafe/mutating VQL"):
        cms.run_velociraptor_vql_task(
            cid,
            artifact_name="Custom",
            target_host="endpoint-01",
            custom_vql="SELECT * FROM execve(argv=['rm', '-rf', '/'])",
        )
    with pytest.raises(ValueError, match="not in the read-only Velociraptor allowlist"):
        cms.run_velociraptor_vql_task(cid, artifact_name="Evil.Mutate.Host", target_host="endpoint-01")

    # Closing case as FalsePositive emits MISP sighting type 1
    closed = cms.close_case(cid, closure_code="FalsePositive", summary="Benign scanner", actor="byron")
    assert closed["status"] == "FalsePositive"
    assert len(closed["misp_sightings_emitted"]) == 1
    assert closed["misp_sightings_emitted"][0]["sighting_type"] == 1
    assert closed["misp_sightings_emitted"][0]["recorded"] is True


# =============================================================================
# 5. Thinkst Canary Expansion
# =============================================================================

def test_thinkst_canary_types_redaction_and_deception_observation():
    from backend.honey_tokens import HoneyTokenManager, HoneyTokenType
    from backend.services.case_management import CaseManagementService

    mgr = HoneyTokenManager()
    created_ids = []
    for ctype in (
        HoneyTokenType.DNS_CANARY,
        HoneyTokenType.HTTP_CANARY,
        HoneyTokenType.KUBECONFIG_CANARY,
        HoneyTokenType.CLONED_DOC_CANARY,
        HoneyTokenType.SQL_TRIGGER_CANARY,
    ):
        tok = mgr.create_token(
            name=f"Canary {ctype.value}",
            token_type=ctype.value,
            description="Phase 2 Thinkst canary",
            location="/opt/decoy",
            created_by="byron",
        )
        created_ids.append(tok["id"])
        # Default redaction preserved
        redacted = mgr.get_token(tok["id"], include_value=False)
        assert "..." in redacted["token_value"] or redacted["token_value"] == "[REDACTED]"
        artifact_redacted = mgr.generate_canary_artifact(tok["id"], include_value=False)
        assert artifact_redacted["redacted"] is True
        artifact_raw = mgr.generate_canary_artifact(tok["id"], include_value=True)
        assert artifact_raw["redacted"] is False

    # Trigger DNS canary -> emits high-signal deception_only CanonicalObservation -> promotes to Case with DFIQ-CANARY
    trig = mgr.trigger_canary_observation(
        created_ids[0],
        source_ip="203.0.113.55",
        entity_id="endpoint-09",
        technique_id="T1003",
    )
    obs = trig["observation"]
    assert obs["witness"] == "seraph.thinkst_canary"
    assert obs["payload"]["signal_origin"] == "deception_only"
    assert obs["payload"]["corroborated"] is False

    cms = CaseManagementService()
    promoted = cms.promote_alert(
        observation_id=obs["observation_id"],
        entity_id="endpoint-09",
        technique_id="T1003",
        severity=obs["native_severity"],
        title="DNS Canary Triggered",
        observed_at=obs["observed_at"],
        signal_origin=obs["payload"]["signal_origin"],
        corroborated=obs["payload"]["corroborated"],
    )
    assert promoted["promoted"] is True
    assert promoted["case"]["auto_containment_eligible"] is False
    assert any(t["dfiq_id"] == "DFIQ-CANARY-01" for t in promoted["case"]["tasks"])
