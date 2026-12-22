"""Shuffle-style typed, idempotent SOAR action connectors with scoped secret isolation."""
import asyncio
import hashlib
import inspect
import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Type
from pydantic import BaseModel, Field, ValidationError


class RedactedSecret:
    """Wrapper ensuring connector secrets never leak into logs, receipts, or reprs."""

    def __init__(self, value: str, name: str = "secret"):
        self._value = value
        self._name = name

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"<RedactedSecret:{self._name}:[REDACTED]>"

    def __str__(self) -> str:
        return "[REDACTED_SECRET]"


class ScopedSecretResolver:
    """Resolves per-connector secrets from isolated config; never returns raw values in metadata."""

    def __init__(self, secrets_map: Optional[Dict[str, str]] = None):
        self._secrets_map = dict(secrets_map) if secrets_map is not None else None

    def resolve(self, connector_name: str, secret_key: str = "api_key") -> Optional[RedactedSecret]:
        if self._secrets_map is not None:
            val = self._secrets_map.get(f"{connector_name}:{secret_key}") or self._secrets_map.get(connector_name)
            return RedactedSecret(val, f"{connector_name}:{secret_key}") if val else None
        raw = os.environ.get("SERAPH_CONNECTOR_SECRETS", "").strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    conn_cfg = parsed.get(connector_name)
                    if isinstance(conn_cfg, dict) and conn_cfg.get(secret_key):
                        return RedactedSecret(str(conn_cfg[secret_key]), f"{connector_name}:{secret_key}")
                    if isinstance(conn_cfg, str) and conn_cfg:
                        return RedactedSecret(conn_cfg, f"{connector_name}:{secret_key}")
            except Exception:
                pass
        env_key = f"SERAPH_CONNECTOR_{connector_name.upper()}_{secret_key.upper()}"
        val = os.environ.get(env_key, "").strip()
        return RedactedSecret(val, env_key) if val else None


class ConnectorInputBase(BaseModel):
    target: str = Field(..., min_length=1, max_length=512)
    reason: str = Field(default="soar_playbook_action", max_length=1024)
    parameters: Dict[str, Any] = Field(default_factory=dict)


class BlockIPInput(ConnectorInputBase):
    duration_minutes: int = Field(default=60, ge=1, le=10080)


class IsolateHostInput(ConnectorInputBase):
    allow_management_channel: bool = True


class KillProcessTreeInput(ConnectorInputBase):
    pid: int = Field(..., ge=1)


class UnblockIPInput(ConnectorInputBase):
    ip_address: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(default="saga_compensation", max_length=256)


class UnisolateHostInput(ConnectorInputBase):
    host_id: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(default="saga_compensation", max_length=256)


class RestoreFileInput(ConnectorInputBase):
    file_path: str = Field(..., min_length=1, max_length=512)
    reason: str = Field(default="saga_compensation", max_length=256)


class EnableUserInput(ConnectorInputBase):
    username: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(default="saga_compensation", max_length=256)


class ConnectorReceipt(BaseModel):
    connector_name: str
    idempotency_key: str
    success: bool
    status: str
    attempts: int = 1
    idempotent_replay: bool = False
    duration_ms: float = 0.0
    output: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    executed_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    traceparent: Optional[str] = None


class IdempotencyStore:
    """Tracks per-step idempotency keys in MongoDB with in-memory fallback for unit tests."""

    def __init__(self):
        self._memory: Dict[str, Dict[str, Any]] = {}

    async def get(self, key: str, db: Any = None) -> Optional[Dict[str, Any]]:
        if db is not None:
            doc = await db.soar_step_idempotency.find_one({"_id": key})
            if doc:
                return dict(doc.get("receipt") or {})
        return self._memory.get(key)

    async def put(self, key: str, receipt: Dict[str, Any], db: Any = None) -> None:
        self._memory[key] = dict(receipt)
        if db is not None:
            await db.soar_step_idempotency.update_one(
                {"_id": key},
                {"$set": {"receipt": dict(receipt), "updated_at": datetime.now(timezone.utc).isoformat()}},
                upsert=True,
            )


@dataclass
class ConnectorSpec:
    name: str
    input_schema: Type[BaseModel]
    handler: Callable[..., Any]
    timeout_seconds: float = 15.0
    max_retries: int = 2
    retry_backoff_seconds: float = 0.05
    compensation_for: Optional[str] = None
    secret_key: Optional[str] = None


class SOARConnectorRegistry:
    """Registry executing typed, timeout-bounded, retry-bounded, idempotent SOAR connectors."""

    def __init__(
        self,
        secret_resolver: Optional[ScopedSecretResolver] = None,
        idempotency_store: Optional[IdempotencyStore] = None,
    ):
        self._connectors: Dict[str, ConnectorSpec] = {}
        self.secret_resolver = secret_resolver or ScopedSecretResolver()
        self.idempotency_store = idempotency_store or IdempotencyStore()

    def register(self, spec: ConnectorSpec) -> None:
        self._connectors[spec.name] = spec

    def get(self, name: str) -> Optional[ConnectorSpec]:
        return self._connectors.get(name)

    def list_connectors(self) -> Dict[str, Dict[str, Any]]:
        return {
            name: {
                "input_schema": spec.input_schema.__name__,
                "timeout_seconds": spec.timeout_seconds,
                "max_retries": spec.max_retries,
                "requires_secret": bool(spec.secret_key),
            }
            for name, spec in self._connectors.items()
        }

    @staticmethod
    def compute_idempotency_key(connector_name: str, payload: Dict[str, Any], explicit_key: Optional[str] = None) -> str:
        if explicit_key:
            return str(explicit_key)
        canonical = json.dumps({"connector": connector_name, "payload": payload}, sort_keys=True, separators=(",", ":"), default=str)
        return f"idem-{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:24]}"

    async def execute(
        self,
        connector_name: str,
        payload: Dict[str, Any],
        *,
        idempotency_key: Optional[str] = None,
        db: Any = None,
        traceparent: Optional[str] = None,
    ) -> ConnectorReceipt:
        from backend.services.otel_tracing import seraph_tracer
        with seraph_tracer.start_span(
            f"soar.connector.{connector_name}",
            stage="execute",
            parent_traceparent=traceparent,
            carrier=payload if isinstance(payload, dict) else None,
            attributes={
                "seraph.action": connector_name,
                "seraph.idempotency_key": idempotency_key or "",
            },
        ) as (trace_ctx, span_attrs):
            receipt = await self._execute_traced(
                connector_name,
                payload,
                idempotency_key=idempotency_key,
                db=db,
                trace_ctx=trace_ctx,
            )
            if not receipt.trace_id:
                receipt.trace_id = trace_ctx.trace_id
                receipt.span_id = trace_ctx.span_id
                receipt.traceparent = trace_ctx.traceparent
            span_attrs["seraph.idempotency_key"] = receipt.idempotency_key
            span_attrs["seraph.status"] = receipt.status
            return receipt

    async def _execute_traced(
        self,
        connector_name: str,
        payload: Dict[str, Any],
        *,
        idempotency_key: Optional[str] = None,
        db: Any = None,
        trace_ctx: Any = None,
    ) -> ConnectorReceipt:
        spec = self._connectors.get(connector_name)
        idem_key = self.compute_idempotency_key(connector_name, payload, idempotency_key)
        if spec is None:
            return ConnectorReceipt(
                connector_name=connector_name,
                idempotency_key=idem_key,
                success=False,
                status="unknown_connector",
                error=f"Connector '{connector_name}' is not registered",
            )

        cached = await self.idempotency_store.get(idem_key, db=db)
        if cached:
            replay = dict(cached)
            replay["idempotent_replay"] = True
            return ConnectorReceipt(**replay)

        try:
            validated = spec.input_schema(**payload)
        except ValidationError as exc:
            return ConnectorReceipt(
                connector_name=connector_name,
                idempotency_key=idem_key,
                success=False,
                status="validation_failed",
                error=f"Input schema validation failed: {exc.errors()}",
            )

        secret = self.secret_resolver.resolve(connector_name, spec.secret_key) if spec.secret_key else None
        secret_raw = secret.reveal() if secret is not None else None
        started = time.perf_counter()
        last_error: Optional[str] = None
        attempts = 0
        max_attempts = max(1, int(spec.max_retries) + 1)

        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                call_kwargs: Dict[str, Any] = {"validated_input": validated}
                if "secret" in inspect.signature(spec.handler).parameters:
                    call_kwargs["secret"] = secret
                res = spec.handler(**call_kwargs)
                if inspect.isawaitable(res):
                    res = await asyncio.wait_for(res, timeout=spec.timeout_seconds)
                out = res if isinstance(res, dict) else {"result": res}
                sanitized_out = self._redact_secrets(out, secret_raw)
                receipt = ConnectorReceipt(
                    connector_name=connector_name,
                    idempotency_key=idem_key,
                    success=True,
                    status="completed",
                    attempts=attempts,
                    duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
                    output=sanitized_out,
                    trace_id=trace_ctx.trace_id if trace_ctx else None,
                    span_id=trace_ctx.span_id if trace_ctx else None,
                    traceparent=trace_ctx.traceparent if trace_ctx else None,
                )
                await self.idempotency_store.put(idem_key, receipt.model_dump(), db=db)
                return receipt
            except asyncio.TimeoutError:
                last_error = f"Connector '{connector_name}' timed out after {spec.timeout_seconds}s"
            except Exception as exc:
                err_text = str(exc)
                if secret_raw and secret_raw in err_text:
                    err_text = err_text.replace(secret_raw, "[REDACTED_SECRET]")
                last_error = f"{type(exc).__name__}: {err_text}"
            if attempt < max_attempts:
                await asyncio.sleep(spec.retry_backoff_seconds * attempt)

        return ConnectorReceipt(
            connector_name=connector_name,
            idempotency_key=idem_key,
            success=False,
            status="failed",
            attempts=attempts,
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            error=last_error,
        )

    @classmethod
    def _redact_secrets(cls, obj: Any, secret_raw: Optional[str]) -> Any:
        if isinstance(obj, RedactedSecret):
            return "[REDACTED_SECRET]"
        if isinstance(obj, str):
            return obj.replace(secret_raw, "[REDACTED_SECRET]") if (secret_raw and secret_raw in obj) else obj
        if isinstance(obj, dict):
            return {k: cls._redact_secrets(v, secret_raw) for k, v in obj.items()}
        if isinstance(obj, list):
            return [cls._redact_secrets(v, secret_raw) for v in obj]
        return obj


soar_connector_registry = SOARConnectorRegistry()
