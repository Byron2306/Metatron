"""Temporal-style event-sourced durable workflow engine for SERAPH Governance & SOAR.

Implements:
- Append-only monotonic event history (persisted to db.soar_workflow_history or in-memory)
- Deterministic crash-safe replay (completed activities are never re-fired on resume)
- Signal-driven human approval waits with TTL & two-person distinct-approver guards (zero polling)
- Activity execution with Temporal retry semantics (initial_interval, backoff_coefficient,
  maximum_attempts, non_retryable_error_types) and heartbeats
- Compensating Saga rollback stack (LIFO reverse rollback on step N failure)
- Live Query inspection (query_status)
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from enum import Enum
import uuid
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple


class WorkflowStage(str, Enum):
    CREATED = "created"
    POLICY_EVALUATED = "policy_evaluated"
    AWAITING_APPROVAL = "awaiting_approval"
    EXECUTING = "executing"
    COMPENSATING = "compensating"
    COMPLETED = "completed"
    COMPENSATED = "compensated"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    REJECTED = "rejected"


TERMINAL_STAGES = {
    WorkflowStage.COMPLETED,
    WorkflowStage.COMPENSATED,
    WorkflowStage.FAILED,
    WorkflowStage.TIMED_OUT,
    WorkflowStage.REJECTED,
}

DEFAULT_COMPENSATION_MAP: Dict[str, str] = {
    "block_ip": "unblock_ip",
    "isolate_host": "unisolate_host",
    "isolate_endpoint": "unisolate_host",
    "quarantine_file": "restore_file",
    "disable_user": "enable_user",
    "lock_sensitive_resources": "unlock_sensitive_resources",
}


@dataclass(frozen=True)
class RetryPolicy:
    initial_interval: float = 0.01
    backoff_coefficient: float = 2.0
    maximum_attempts: int = 3
    non_retryable_error_types: Tuple[str, ...] = ("ValueError", "PermissionError", "CedarSchemaError")


@dataclass
class WorkflowActivityStep:
    step_id: str
    connector_name: str
    payload: Dict[str, Any] = field(default_factory=dict)
    compensation_connector: Optional[str] = None
    compensation_payload: Optional[Dict[str, Any]] = None
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    timeout_seconds: float = 30.0

    def resolved_compensation_connector(self) -> Optional[str]:
        if self.compensation_connector is not None:
            return self.compensation_connector
        return DEFAULT_COMPENSATION_MAP.get(self.connector_name)

    def resolved_compensation_payload(self) -> Dict[str, Any]:
        return dict(self.compensation_payload if self.compensation_payload is not None else self.payload)


@dataclass
class WorkflowHistoryEvent:
    workflow_id: str
    seq: int
    event_type: str
    stage: str
    timestamp: str
    payload: Dict[str, Any] = field(default_factory=dict)
    traceparent: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _iso_now(now: Optional[datetime] = None) -> str:
    dt = now or datetime.now(timezone.utc)
    return dt.isoformat()


def _active_trace_meta() -> Tuple[Optional[str], Optional[str]]:
    try:
        from backend.services.otel_tracing import current_trace_id, current_traceparent
        return current_trace_id(), current_traceparent()
    except Exception:
        return None, None


class WorkflowHistoryStore:
    """Append-only event history store backed by MongoDB (db.soar_workflow_history) or in-memory."""

    def __init__(self, db: Any = None):
        self.db = db
        self._events: Dict[str, List[WorkflowHistoryEvent]] = {}

    async def append(
        self,
        workflow_id: str,
        event_type: str,
        stage: WorkflowStage,
        payload: Optional[Dict[str, Any]] = None,
        now: Optional[datetime] = None,
    ) -> WorkflowHistoryEvent:
        events = self._events.setdefault(workflow_id, [])
        seq = len(events) + 1
        _, traceparent = _active_trace_meta()
        evt = WorkflowHistoryEvent(
            workflow_id=workflow_id,
            seq=seq,
            event_type=event_type,
            stage=stage.value,
            timestamp=_iso_now(now),
            payload=dict(payload or {}),
            traceparent=traceparent,
        )
        events.append(evt)
        if self.db is not None:
            try:
                await self.db.soar_workflow_history.insert_one(evt.to_dict())
            except Exception:
                pass
        return evt

    def get_history(self, workflow_id: str) -> List[WorkflowHistoryEvent]:
        return list(self._events.get(workflow_id) or [])


class GovernedResponseWorkflow:
    """Deterministic state machine for a single governed SOAR response workflow."""

    def __init__(
        self,
        *,
        workflow_id: str,
        principal: str,
        action: str,
        targets: List[str],
        steps: List[WorkflowActivityStep],
        approval_ttl_seconds: int = 3600,
        required_approvers: int = 0,
        trace_id: Optional[str] = None,
    ):
        self.workflow_id = workflow_id
        self.principal = principal
        self.action = action
        self.targets = list(targets)
        self.steps = list(steps)
        self.approval_ttl_seconds = int(approval_ttl_seconds)
        self.required_approvers = int(required_approvers)
        self.stage: WorkflowStage = WorkflowStage.CREATED
        self.policy_decision: Optional[Dict[str, Any]] = None
        self.approvals: List[Dict[str, Any]] = []
        self.approval_deadline: Optional[datetime] = None
        self.completed_steps: List[str] = []
        self.receipts: Dict[str, Dict[str, Any]] = {}
        self.compensations_run: List[Dict[str, Any]] = []
        self.heartbeats: Dict[str, List[str]] = {}
        self.error: Optional[str] = None
        self.trace_id = trace_id or _active_trace_meta()[0]

    @property
    def pending_approvers(self) -> int:
        if self.stage != WorkflowStage.AWAITING_APPROVAL:
            return 0
        return max(0, self.required_approvers - len(self.approvals))


ActivityExecutorFn = Callable[[str, Dict[str, Any], str], Awaitable[Dict[str, Any]]]


class DurableWorkflowEngine:
    """Event-sourced Temporal-style workflow engine with Signal approvals and Saga rollbacks."""

    def __init__(
        self,
        *,
        policy_engine: Any = None,
        activity_executor: Optional[ActivityExecutorFn] = None,
        db: Any = None,
    ):
        self.policy_engine = policy_engine
        self.activity_executor = activity_executor
        self.history = WorkflowHistoryStore(db=db)
        self.workflows: Dict[str, GovernedResponseWorkflow] = {}

    async def start_workflow(
        self,
        *,
        principal: str,
        action: str,
        targets: List[str],
        steps: List[WorkflowActivityStep],
        trust_state: str = "trusted",
        evidence_confidence: float = 0.9,
        deception_only: bool = False,
        corroborated: bool = True,
        human_approved: bool = False,
        approval_ttl_seconds: int = 3600,
        auto_execute: bool = True,
        workflow_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        wf_id = workflow_id or f"wf-{uuid.uuid4().hex[:12]}"
        wf = GovernedResponseWorkflow(
            workflow_id=wf_id,
            principal=principal,
            action=action,
            targets=targets,
            steps=steps,
            approval_ttl_seconds=approval_ttl_seconds,
        )
        self.workflows[wf_id] = wf
        await self.history.append(
            wf_id,
            "WORKFLOW_STARTED",
            WorkflowStage.CREATED,
            {"principal": principal, "action": action, "targets": list(targets), "step_count": len(steps)},
            now=now,
        )

        # Activity 1: Deterministic policy evaluation
        tier = "auto"
        permitted = True
        reason = "Policy permitted"
        if self.policy_engine is not None:
            decision = self.policy_engine.evaluate(
                principal=principal,
                action=action,
                targets=targets,
                trust_state=trust_state,
                evidence_confidence=evidence_confidence,
                deception_only=deception_only,
                corroborated=corroborated,
                human_approved=human_approved,
            )
            permitted = bool(decision.permitted)
            tier = decision.approval_tier.value if hasattr(decision.approval_tier, "value") else str(decision.approval_tier)
            reason = str(decision.denial_reason or "permitted")
            wf.policy_decision = {
                "decision_id": decision.decision_id,
                "permitted": permitted,
                "approval_tier": tier,
                "reason": reason,
            }
        else:
            wf.policy_decision = {"permitted": True, "approval_tier": tier, "reason": reason}

        wf.stage = WorkflowStage.POLICY_EVALUATED
        await self.history.append(wf_id, "POLICY_EVALUATED", wf.stage, wf.policy_decision, now=now)

        if not permitted:
            wf.stage = WorkflowStage.REJECTED
            wf.error = reason
            await self.history.append(wf_id, "WORKFLOW_REJECTED", wf.stage, {"reason": reason}, now=now)
            return self.query_status(wf_id)

        # Signal-driven approval wait (zero polling)
        if tier in ("require_approval", "two_person") and not human_approved:
            wf.required_approvers = 2 if tier == "two_person" else 1
            base_time = now or datetime.now(timezone.utc)
            wf.approval_deadline = base_time + timedelta(seconds=approval_ttl_seconds)
            wf.stage = WorkflowStage.AWAITING_APPROVAL
            await self.history.append(
                wf_id,
                "APPROVAL_SIGNAL_WAIT_STARTED",
                wf.stage,
                {
                    "required_approvers": wf.required_approvers,
                    "deadline": wf.approval_deadline.isoformat(),
                },
                now=now,
            )
            return self.query_status(wf_id)

        if auto_execute:
            return await self.execute_activities(wf_id, now=now)
        return self.query_status(wf_id)

    async def deliver_signal(
        self,
        workflow_id: str,
        signal_name: str,
        *,
        actor: str,
        reason: str = "",
        auto_execute: bool = True,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        wf = self.workflows.get(workflow_id)
        if wf is None:
            raise KeyError(f"Workflow '{workflow_id}' not found")
        if wf.stage in TERMINAL_STAGES:
            raise ValueError(f"Cannot deliver signal '{signal_name}' to terminal workflow in stage '{wf.stage.value}'")

        sig = signal_name.strip().lower()
        current_dt = now or datetime.now(timezone.utc)

        if sig == "cancel":
            wf.stage = WorkflowStage.REJECTED
            wf.error = f"Cancelled by {actor}: {reason}"
            await self.history.append(workflow_id, "SIGNAL_CANCEL", wf.stage, {"actor": actor, "reason": reason}, now=current_dt)
            return self.query_status(workflow_id)

        if wf.stage != WorkflowStage.AWAITING_APPROVAL:
            raise ValueError(f"Signal '{signal_name}' invalid in stage '{wf.stage.value}'")

        if wf.approval_deadline is not None and current_dt > wf.approval_deadline:
            wf.stage = WorkflowStage.TIMED_OUT
            wf.error = "Approval signal TTL expired"
            await self.history.append(workflow_id, "APPROVAL_TIMED_OUT", wf.stage, {"actor": actor}, now=current_dt)
            return self.query_status(workflow_id)

        if sig == "reject":
            wf.stage = WorkflowStage.REJECTED
            wf.error = f"Rejected by {actor}: {reason}"
            await self.history.append(workflow_id, "SIGNAL_REJECT", wf.stage, {"actor": actor, "reason": reason}, now=current_dt)
            return self.query_status(workflow_id)

        if sig != "approve":
            raise ValueError(f"Unsupported signal '{signal_name}'")

        # Enforce distinct approvers for two-person approvals
        existing_actors = {a["actor"] for a in wf.approvals}
        if actor in existing_actors:
            raise ValueError(f"Actor '{actor}' already approved workflow '{workflow_id}'; distinct approver required")

        wf.approvals.append({"actor": actor, "reason": reason, "timestamp": _iso_now(current_dt)})
        await self.history.append(
            workflow_id,
            "SIGNAL_APPROVE",
            wf.stage,
            {"actor": actor, "reason": reason, "approvals_count": len(wf.approvals)},
            now=current_dt,
        )

        if len(wf.approvals) >= wf.required_approvers:
            await self.history.append(
                workflow_id,
                "APPROVAL_QUORUM_MET",
                WorkflowStage.EXECUTING,
                {"approvers": [a["actor"] for a in wf.approvals]},
                now=current_dt,
            )
            if auto_execute:
                return await self.execute_activities(workflow_id, now=current_dt)
            wf.stage = WorkflowStage.EXECUTING
        return self.query_status(workflow_id)

    async def _run_activity_with_retry(
        self,
        wf: GovernedResponseWorkflow,
        step: WorkflowActivityStep,
        connector_name: str,
        payload: Dict[str, Any],
        idempotency_key: str,
    ) -> Dict[str, Any]:
        rp = step.retry_policy
        last_exc: Optional[Exception] = None
        for attempt in range(1, max(1, rp.maximum_attempts) + 1):
            wf.heartbeats.setdefault(step.step_id, []).append(_iso_now())
            await self.history.append(
                wf.workflow_id,
                "ACTIVITY_HEARTBEAT",
                wf.stage,
                {"step_id": step.step_id, "connector": connector_name, "attempt": attempt},
            )
            try:
                if self.activity_executor is not None:
                    result = await asyncio.wait_for(
                        self.activity_executor(connector_name, payload, idempotency_key),
                        timeout=step.timeout_seconds,
                    )
                else:
                    result = {"connector": connector_name, "status": "simulated_ok", "payload": payload}
                return {"success": True, "attempts": attempt, "output": result, "idempotency_key": idempotency_key}
            except Exception as exc:
                last_exc = exc
                exc_name = type(exc).__name__
                await self.history.append(
                    wf.workflow_id,
                    "ACTIVITY_ATTEMPT_FAILED",
                    wf.stage,
                    {"step_id": step.step_id, "connector": connector_name, "attempt": attempt, "error": f"{exc_name}: {exc}"},
                )
                if exc_name in rp.non_retryable_error_types:
                    break
                if attempt < rp.maximum_attempts:
                    delay = rp.initial_interval * (rp.backoff_coefficient ** (attempt - 1))
                    if delay > 0:
                        await asyncio.sleep(delay)
        raise RuntimeError(f"Activity '{step.step_id}' ({connector_name}) failed: {last_exc}")

    async def execute_activities(self, workflow_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
        """Execute pending activities; replay-safe (never re-fires completed steps)."""
        wf = self.workflows.get(workflow_id)
        if wf is None:
            raise KeyError(f"Workflow '{workflow_id}' not found")
        if wf.stage in TERMINAL_STAGES:
            return self.query_status(workflow_id)
        if wf.stage == WorkflowStage.AWAITING_APPROVAL and wf.pending_approvers > 0:
            return self.query_status(workflow_id)

        wf.stage = WorkflowStage.EXECUTING
        completed_set = set(wf.completed_steps)
        completed_mutating: List[WorkflowActivityStep] = [
            s for s in wf.steps if s.step_id in completed_set and s.resolved_compensation_connector()
        ]

        for step in wf.steps:
            if step.step_id in completed_set:
                # Replay-safe: already recorded as completed in event history
                continue
            idem_key = f"{workflow_id}:{step.step_id}:{step.connector_name}"
            try:
                receipt = await self._run_activity_with_retry(wf, step, step.connector_name, step.payload, idem_key)
                wf.completed_steps.append(step.step_id)
                completed_set.add(step.step_id)
                wf.receipts[step.step_id] = receipt
                if step.resolved_compensation_connector():
                    completed_mutating.append(step)
                await self.history.append(
                    workflow_id,
                    "ACTIVITY_COMPLETED",
                    wf.stage,
                    {"step_id": step.step_id, "connector": step.connector_name, "attempts": receipt["attempts"]},
                    now=now,
                )
            except Exception as exc:
                wf.error = str(exc)
                await self.history.append(
                    workflow_id,
                    "ACTIVITY_FAILED",
                    WorkflowStage.COMPENSATING,
                    {"step_id": step.step_id, "connector": step.connector_name, "error": str(exc)},
                    now=now,
                )
                return await self._run_saga_compensations(wf, completed_mutating, now=now)

        wf.stage = WorkflowStage.COMPLETED
        await self.history.append(
            workflow_id,
            "WORKFLOW_COMPLETED",
            wf.stage,
            {"completed_steps": list(wf.completed_steps)},
            now=now,
        )
        return self.query_status(workflow_id)

    async def resume_workflow(self, workflow_id: str) -> Dict[str, Any]:
        """Replay history and resume execution after a simulated crash without re-firing completed steps."""
        wf = self.workflows.get(workflow_id)
        if wf is None:
            raise KeyError(f"Workflow '{workflow_id}' not found")
        # Reconstruct completed_steps strictly from append-only history log
        replayed_completed: List[str] = []
        for evt in self.history.get_history(workflow_id):
            if evt.event_type == "ACTIVITY_COMPLETED":
                sid = str(evt.payload.get("step_id") or "")
                if sid and sid not in replayed_completed:
                    replayed_completed.append(sid)
        wf.completed_steps = replayed_completed
        await self.history.append(
            workflow_id,
            "WORKFLOW_RESUMED",
            wf.stage,
            {"replayed_completed_steps": list(replayed_completed)},
        )
        return await self.execute_activities(workflow_id)

    async def _run_saga_compensations(
        self,
        wf: GovernedResponseWorkflow,
        completed_mutating: List[WorkflowActivityStep],
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        wf.stage = WorkflowStage.COMPENSATING
        all_ok = True
        for step in reversed(completed_mutating):
            comp_conn = step.resolved_compensation_connector()
            if not comp_conn:
                continue
            comp_payload = step.resolved_compensation_payload()
            comp_idem = f"{wf.workflow_id}:comp:{step.step_id}:{comp_conn}"
            try:
                comp_receipt = await self._run_activity_with_retry(wf, step, comp_conn, comp_payload, comp_idem)
                record = {
                    "step_id": step.step_id,
                    "original_connector": step.connector_name,
                    "compensation_connector": comp_conn,
                    "status": "compensated",
                    "output": comp_receipt["output"],
                }
                wf.compensations_run.append(record)
                await self.history.append(wf.workflow_id, "COMPENSATION_COMPLETED", wf.stage, record, now=now)
            except Exception as exc:
                all_ok = False
                record = {
                    "step_id": step.step_id,
                    "original_connector": step.connector_name,
                    "compensation_connector": comp_conn,
                    "status": "compensation_failed",
                    "error": str(exc),
                }
                wf.compensations_run.append(record)
                await self.history.append(wf.workflow_id, "COMPENSATION_FAILED", wf.stage, record, now=now)

        wf.stage = WorkflowStage.COMPENSATED if (all_ok and wf.compensations_run) else WorkflowStage.FAILED
        await self.history.append(
            wf.workflow_id,
            "SAGA_FINISHED",
            wf.stage,
            {"compensations_count": len(wf.compensations_run), "all_compensated": all_ok},
            now=now,
        )
        return self.query_status(wf.workflow_id)

    def query_status(self, workflow_id: str) -> Dict[str, Any]:
        """Temporal-style live Query returning current deterministic workflow state."""
        wf = self.workflows.get(workflow_id)
        if wf is None:
            raise KeyError(f"Workflow '{workflow_id}' not found")
        events = self.history.get_history(workflow_id)
        return {
            "workflow_id": wf.workflow_id,
            "stage": wf.stage.value,
            "principal": wf.principal,
            "action": wf.action,
            "targets": list(wf.targets),
            "policy_decision": wf.policy_decision,
            "pending_approvers": wf.pending_approvers,
            "required_approvers": wf.required_approvers,
            "approvals_received": list(wf.approvals),
            "completed_steps": list(wf.completed_steps),
            "receipts": dict(wf.receipts),
            "compensations_run": list(wf.compensations_run),
            "history_length": len(events),
            "last_seq": events[-1].seq if events else 0,
            "error": wf.error,
            "trace_id": wf.trace_id,
        }


durable_workflow_engine = DurableWorkflowEngine()
