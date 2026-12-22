"""OpenTelemetry-compatible W3C Trace Context propagation, semantic spans, redaction, and stage latency metrics.

Design principles (Phase 1 - #9 OpenTelemetry):
- Zero external runtime dependency: never blocks Seraph boot or defense execution if an OTLP collector is unavailable.
- W3C Trace Context (traceparent / tracestate) propagation across HTTP/WebSocket headers and MongoDB queues
  (triune_decisions, triune_outbound_queue, agent_commands).
- Automatic secret & PII redaction on all span attributes before storage or export.
- Per-stage p50/p95/p99 latency tracking across ingest, promote, policy, approve, and execute.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import math
import os
import re
import secrets
import time
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple
import urllib.request

logger = logging.getLogger(__name__)

TRACEPARENT_RE = re.compile(
    r"^(?P<version>[0-9a-f]{2})-(?P<trace_id>[0-9a-f]{32})-(?P<span_id>[0-9a-f]{16})-(?P<flags>[0-9a-f]{2})$"
)

SENSITIVE_KEY_RE = re.compile(
    r"(secret|token|password|passwd|authorization|api[_-]?key|cookie|private[_-]?key|hmac|credential|ssn|credit[_-]?card|bearer)",
    re.IGNORECASE,
)

SENSITIVE_VALUE_RE = re.compile(
    r"(Bearer\s+\S+|sk-[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)

VALID_STAGES = ("ingest", "promote", "policy", "approve", "execute")


@dataclass(frozen=True)
class W3CTraceContext:
    trace_id: str
    span_id: str
    trace_flags: str = "01"
    version: str = "00"
    tracestate: str = ""

    @property
    def traceparent(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.span_id}-{self.trace_flags}"

    def child(self) -> "W3CTraceContext":
        return W3CTraceContext(
            trace_id=self.trace_id,
            span_id=secrets.token_hex(8),
            trace_flags=self.trace_flags,
            version=self.version,
            tracestate=self.tracestate,
        )


_CURRENT_TRACE: ContextVar[Optional[W3CTraceContext]] = ContextVar("seraph_current_trace", default=None)


def parse_traceparent(value: Optional[str], tracestate: str = "") -> Optional[W3CTraceContext]:
    if not value or not isinstance(value, str):
        return None
    m = TRACEPARENT_RE.match(value.strip().lower())
    if not m:
        return None
    version = m.group("version")
    trace_id = m.group("trace_id")
    span_id = m.group("span_id")
    flags = m.group("flags")
    if version == "ff" or trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return W3CTraceContext(
        version=version,
        trace_id=trace_id,
        span_id=span_id,
        trace_flags=flags,
        tracestate=str(tracestate or "")[:512],
    )


def new_trace_context(tracestate: str = "") -> W3CTraceContext:
    return W3CTraceContext(
        trace_id=secrets.token_hex(16),
        span_id=secrets.token_hex(8),
        trace_flags="01",
        version="00",
        tracestate=tracestate,
    )


def get_current_trace_context() -> Optional[W3CTraceContext]:
    return _CURRENT_TRACE.get()


def current_trace_id() -> str:
    ctx = _CURRENT_TRACE.get()
    return ctx.trace_id if ctx is not None else ""


def current_traceparent() -> str:
    ctx = _CURRENT_TRACE.get()
    return ctx.traceparent if ctx is not None else ""


def inject_trace_context(carrier: Dict[str, Any], ctx: Optional[W3CTraceContext] = None) -> Dict[str, Any]:
    """Inject W3C traceparent/tracestate and trace_id into an HTTP header dict or Mongo queue document."""
    active = ctx or _CURRENT_TRACE.get()
    if active is None:
        return carrier
    carrier["traceparent"] = active.traceparent
    carrier["trace_id"] = active.trace_id
    carrier["span_id"] = active.span_id
    if active.tracestate:
        carrier["tracestate"] = active.tracestate
    return carrier


def extract_trace_context(carrier: Optional[Dict[str, Any]]) -> Optional[W3CTraceContext]:
    """Extract W3C traceparent (case-insensitive) from HTTP/WS headers or Mongo queue documents."""
    if not isinstance(carrier, dict):
        return None
    lowered = {str(k).lower(): v for k, v in carrier.items()}
    tp = lowered.get("traceparent")
    ts = lowered.get("tracestate") or ""
    if isinstance(tp, str):
        parsed = parse_traceparent(tp, tracestate=str(ts))
        if parsed is not None:
            return parsed
    for nested_key in ("trace_context", "headers", "metadata"):
        nested = lowered.get(nested_key)
        if isinstance(nested, dict):
            parsed = extract_trace_context(nested)
            if parsed is not None:
                return parsed
    return None


def redact_span_attributes(attributes: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Redact secrets, bearer tokens, private keys, and sensitive values from span attributes."""
    if not attributes:
        return {}
    clean: Dict[str, Any] = {}
    for raw_k, raw_v in attributes.items():
        key = str(raw_k)
        if SENSITIVE_KEY_RE.search(key):
            clean[key] = "[REDACTED]"
            continue
        if isinstance(raw_v, str):
            if SENSITIVE_VALUE_RE.search(raw_v):
                clean[key] = "[REDACTED]"
            else:
                clean[key] = raw_v[:1024]
        elif isinstance(raw_v, (int, float, bool)) or raw_v is None:
            clean[key] = raw_v
        elif isinstance(raw_v, (list, tuple)):
            clean[key] = [
                "[REDACTED]" if isinstance(item, str) and SENSITIVE_VALUE_RE.search(item) else item
                for item in raw_v[:50]
            ]
        elif isinstance(raw_v, dict):
            clean[key] = redact_span_attributes(raw_v)
        else:
            s = str(raw_v)
            clean[key] = "[REDACTED]" if SENSITIVE_VALUE_RE.search(s) else s[:512]
    return clean


@dataclass
class SpanRecord:
    name: str
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    stage: Optional[str]
    start_time_utc: str
    end_time_utc: str
    duration_ms: float
    status: str = "OK"
    error: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "stage": self.stage,
            "start_time_utc": self.start_time_utc,
            "end_time_utc": self.end_time_utc,
            "duration_ms": round(self.duration_ms, 3),
            "status": self.status,
            "error": self.error,
            "attributes": dict(self.attributes),
        }


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 3)
    frac = idx - lo
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 3)


class SeraphTracer:
    """Lightweight W3C-compliant tracer with optional non-blocking OTLP HTTP/JSON export."""

    def __init__(self, max_spans: int = 2000, max_stage_samples: int = 1000):
        self._spans: Deque[SpanRecord] = deque(maxlen=max_spans)
        self._stage_latencies: Dict[str, Deque[float]] = {
            stage: deque(maxlen=max_stage_samples) for stage in VALID_STAGES
        }

    @property
    def otlp_endpoint(self) -> str:
        return os.environ.get("SERAPH_OTLP_ENDPOINT", "").strip()

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        stage: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
        parent: Optional[W3CTraceContext] = None,
        parent_traceparent: Optional[str] = None,
        carrier: Optional[Dict[str, Any]] = None,
    ) -> Iterator[Tuple[W3CTraceContext, Dict[str, Any]]]:
        resolved_parent = parent
        if resolved_parent is None and parent_traceparent:
            resolved_parent = parse_traceparent(parent_traceparent)
        if resolved_parent is None and carrier is not None:
            resolved_parent = extract_trace_context(carrier)
        if resolved_parent is None:
            resolved_parent = _CURRENT_TRACE.get()

        ctx = resolved_parent.child() if resolved_parent is not None else new_trace_context()
        parent_span_id = resolved_parent.span_id if resolved_parent is not None else None
        span_attrs: Dict[str, Any] = dict(attributes or {})
        span_attrs.setdefault("trace_id", ctx.trace_id)
        span_attrs.setdefault("span_id", ctx.span_id)

        token = _CURRENT_TRACE.set(ctx)
        t0 = time.perf_counter()
        start_utc = datetime.now(timezone.utc).isoformat()
        status = "OK"
        error_msg: Optional[str] = None
        try:
            yield ctx, span_attrs
        except Exception as exc:
            status = "ERROR"
            error_msg = f"{type(exc).__name__}: {str(exc)[:256]}"
            raise
        finally:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            end_utc = datetime.now(timezone.utc).isoformat()
            _CURRENT_TRACE.reset(token)

            redacted = redact_span_attributes(span_attrs)
            record = SpanRecord(
                name=name,
                trace_id=ctx.trace_id,
                span_id=ctx.span_id,
                parent_span_id=parent_span_id,
                stage=stage,
                start_time_utc=start_utc,
                end_time_utc=end_utc,
                duration_ms=duration_ms,
                status=status,
                error=error_msg,
                attributes=redacted,
            )
            self._spans.append(record)
            if stage:
                if stage not in self._stage_latencies:
                    self._stage_latencies[stage] = deque(maxlen=1000)
                self._stage_latencies[stage].append(duration_ms)
            self._maybe_export_otlp(record)

    def _maybe_export_otlp(self, record: SpanRecord) -> None:
        endpoint = self.otlp_endpoint
        if not endpoint:
            return
        try:
            payload = json.dumps({
                "resourceSpans": [{
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "seraph"}}]},
                    "scopeSpans": [{
                        "scope": {"name": "seraph.otel_tracing"},
                        "spans": [{
                            "traceId": record.trace_id,
                            "spanId": record.span_id,
                            "parentSpanId": record.parent_span_id or "",
                            "name": record.name,
                            "attributes": [
                                {"key": k, "value": {"stringValue": str(v)}}
                                for k, v in record.attributes.items()
                            ],
                        }],
                    }],
                }]
            }).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=0.5):
                pass
        except Exception:
            logger.debug("Optional OTLP span export skipped/failed for %s", record.name)

    def get_recent_spans(self, *, trace_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        items = list(self._spans)
        if trace_id:
            items = [s for s in items if s.trace_id == trace_id]
        return [s.to_dict() for s in items[-max(1, limit):]]

    def get_stage_latency_stats(self) -> Dict[str, Dict[str, Any]]:
        stats: Dict[str, Dict[str, Any]] = {}
        for stage, samples in self._stage_latencies.items():
            vals = sorted(samples)
            stats[stage] = {
                "count": len(vals),
                "p50_ms": _percentile(vals, 50.0),
                "p95_ms": _percentile(vals, 95.0),
                "p99_ms": _percentile(vals, 99.0),
                "max_ms": round(vals[-1], 3) if vals else 0.0,
            }
        return stats

    def clear(self) -> None:
        self._spans.clear()
        for q in self._stage_latencies.values():
            q.clear()


seraph_tracer = SeraphTracer()
