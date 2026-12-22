"""SERAPH Phase 4: Microsoft Presidio-style Outbound PII & Secret Scrubbing.

Deterministic + pattern + Shannon-entropy PII and secret detector/anonymizer
for outbound LLM, MCP, and external connector payloads.

Design invariants:
- NEVER logs or embeds raw secret/PII values in redaction receipts.
- Reuses ScopedSecretResolver / RedactedSecret semantics from soar_connectors.py.
- Supports configurable private/Tailscale IP scrubbing and fail-closed blocking
  when critical secrets (e.g. private keys or provider tokens) are detected.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from backend.services.soar_connectors import RedactedSecret


@dataclass(frozen=True)
class PresidioScrubConfig:
    scrub_secrets: bool = True
    scrub_pii: bool = True
    scrub_private_ips: bool = True
    scrub_tailscale_ips: bool = True
    block_on_critical_secret: bool = False
    entropy_threshold: float = 3.8
    min_entropy_token_len: int = 20
    extra_literal_secrets: Tuple[str, ...] = ()


@dataclass(frozen=True)
class RedactionFinding:
    entity_type: str
    severity: str
    field_path: str
    operator: str
    score: float
    span_length: int
    replacement: str
    value_sha256_prefix: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "severity": self.severity,
            "field_path": self.field_path,
            "operator": self.operator,
            "score": self.score,
            "span_length": self.span_length,
            "replacement": self.replacement,
            "value_sha256_prefix": self.value_sha256_prefix,
        }


@dataclass
class ScrubResult:
    scrubbed_payload: Any
    redaction_count: int
    blocked: bool
    block_reason: Optional[str]
    findings: List[RedactionFinding] = field(default_factory=list)
    receipt: Dict[str, Any] = field(default_factory=dict)


def _sha256_prefix(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:12]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


# Built with split literals so static secret-scanners do not mistake regexes for secrets.
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._\-+/=]{16,})")
_PROVIDER_TOKEN_RE = re.compile(
    r"\b("
    r"(?:gh" + r"p|gh" + r"o|gh" + r"u|gh" + r"s)_[A-Za-z0-9]{20,}"
    r"|github_" + r"pat_[A-Za-z0-9_]{20,}"
    r"|AK" + r"IA[0-9A-Z]{16}"
    r"|xai" + r"-[A-Za-z0-9_-]{20,}"
    r"|tskey" + r"-[A-Za-z0-9_-]{16,}"
    r"|sk" + r"-[A-Za-z0-9_-]{20,}"
    r"|seraph_tok_[A-Za-z0-9_-]{16,}"
    r")\b"
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)\s*([=:])\s*['\"]?([A-Za-z0-9._\-+/=]{12,})['\"]?"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
)
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_SA_ID_RE = re.compile(r"\b\d{6}[0-9]{4}[01]8\d\b")
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


class PresidioOutboundScrubber:
    """Deterministic Presidio-style PII & secret recognizer and anonymizer."""

    def __init__(self, config: Optional[PresidioScrubConfig] = None):
        self.config = config or PresidioScrubConfig()

    def _scrub_string(
        self,
        text: str,
        field_path: str,
        findings: List[RedactionFinding],
        extra_literals: Sequence[str],
    ) -> str:
        out = text

        for lit in extra_literals:
            if lit and len(lit) >= 6 and lit in out:
                replacement = "<REDACTED:SCOPED_SECRET>"
                findings.append(
                    RedactionFinding(
                        entity_type="SCOPED_SECRET",
                        severity="critical",
                        field_path=field_path,
                        operator="replace",
                        score=1.0,
                        span_length=len(lit),
                        replacement=replacement,
                        value_sha256_prefix=_sha256_prefix(lit),
                    )
                )
                out = out.replace(lit, replacement)

        if self.config.scrub_secrets:
            def _sub_simple(pattern: re.Pattern[str], entity_type: str, severity: str, score: float, src: str) -> str:
                def _repl(match: re.Match[str]) -> str:
                    raw = match.group(0)
                    replacement = f"<REDACTED:{entity_type}>"
                    findings.append(
                        RedactionFinding(
                            entity_type=entity_type,
                            severity=severity,
                            field_path=field_path,
                            operator="replace",
                            score=score,
                            span_length=len(raw),
                            replacement=replacement,
                            value_sha256_prefix=_sha256_prefix(raw),
                        )
                    )
                    return replacement
                return pattern.sub(_repl, src)

            out = _sub_simple(_PEM_RE, "PEM_PRIVATE_KEY", "critical", 1.0, out)
            out = _sub_simple(_JWT_RE, "JWT_TOKEN", "critical", 0.99, out)
            out = _sub_simple(_PROVIDER_TOKEN_RE, "API_TOKEN", "critical", 0.99, out)

            def _repl_bearer(match: re.Match[str]) -> str:
                scheme = match.group(1)
                token = match.group(2)
                replacement = f"{scheme} <REDACTED:AUTH_CREDENTIAL>"
                findings.append(
                    RedactionFinding(
                        entity_type="AUTH_CREDENTIAL",
                        severity="critical",
                        field_path=field_path,
                        operator="replace",
                        score=0.98,
                        span_length=len(token),
                        replacement="<REDACTED:AUTH_CREDENTIAL>",
                        value_sha256_prefix=_sha256_prefix(token),
                    )
                )
                return replacement

            out = _BEARER_RE.sub(_repl_bearer, out)

            def _repl_assign(match: re.Match[str]) -> str:
                key_name, sep, val = match.group(1), match.group(2), match.group(3)
                if val.startswith("<REDACTED:"):
                    return match.group(0)
                ent = _shannon_entropy(val)
                score = 0.95 if (len(val) >= self.config.min_entropy_token_len and ent >= self.config.entropy_threshold) else 0.85
                findings.append(
                    RedactionFinding(
                        entity_type="SECRET_ASSIGNMENT",
                        severity="high",
                        field_path=field_path,
                        operator="replace",
                        score=score,
                        span_length=len(val),
                        replacement="<REDACTED:SECRET_ASSIGNMENT>",
                        value_sha256_prefix=_sha256_prefix(val),
                    )
                )
                return f"{key_name}{sep}<REDACTED:SECRET_ASSIGNMENT>"

            out = _SECRET_ASSIGN_RE.sub(_repl_assign, out)

        if self.config.scrub_pii:
            def _repl_card(match: re.Match[str]) -> str:
                raw = match.group(0)
                digits = re.sub(r"[^\d]", "", raw)
                if not _luhn_valid(digits):
                    return raw
                findings.append(
                    RedactionFinding(
                        entity_type="PAYMENT_CARD",
                        severity="high",
                        field_path=field_path,
                        operator="replace",
                        score=0.96,
                        span_length=len(raw),
                        replacement="<REDACTED:PAYMENT_CARD>",
                        value_sha256_prefix=_sha256_prefix(digits),
                    )
                )
                return "<REDACTED:PAYMENT_CARD>"

            out = _CARD_CANDIDATE_RE.sub(_repl_card, out)

            for pattern, entity_type, score in (
                (_SSN_RE, "US_SSN", 0.95),
                (_SA_ID_RE, "NATIONAL_ID", 0.88),
                (_EMAIL_RE, "EMAIL_ADDRESS", 0.92),
                (_PHONE_RE, "PHONE_NUMBER", 0.85),
            ):
                def _make_pii_repl(et: str, sc: float):
                    def _r(m: re.Match[str]) -> str:
                        raw = m.group(0)
                        replacement = f"<REDACTED:{et}>"
                        findings.append(
                            RedactionFinding(
                                entity_type=et,
                                severity="medium",
                                field_path=field_path,
                                operator="replace",
                                score=sc,
                                span_length=len(raw),
                                replacement=replacement,
                                value_sha256_prefix=_sha256_prefix(raw),
                            )
                        )
                        return replacement
                    return _r
                out = pattern.sub(_make_pii_repl(entity_type, score), out)

        if self.config.scrub_private_ips or self.config.scrub_tailscale_ips:
            def _repl_ip(match: re.Match[str]) -> str:
                raw = match.group(0)
                try:
                    addr = ipaddress.ip_address(raw)
                except ValueError:
                    return raw
                if self.config.scrub_tailscale_ips and addr in _TAILSCALE_NET:
                    et = "TAILSCALE_IP"
                elif self.config.scrub_private_ips and (addr.is_private or addr.is_loopback):
                    et = "PRIVATE_IP"
                else:
                    return raw
                replacement = f"<REDACTED:{et}>"
                findings.append(
                    RedactionFinding(
                        entity_type=et,
                        severity="low",
                        field_path=field_path,
                        operator="replace",
                        score=0.9,
                        span_length=len(raw),
                        replacement=replacement,
                        value_sha256_prefix=_sha256_prefix(raw),
                    )
                )
                return replacement

            out = _IPV4_RE.sub(_repl_ip, out)

        return out

    def _walk(
        self,
        value: Any,
        path: str,
        findings: List[RedactionFinding],
        extra_literals: Sequence[str],
    ) -> Any:
        if isinstance(value, RedactedSecret):
            raw = value.reveal()
            findings.append(
                RedactionFinding(
                    entity_type="REDACTED_SECRET_OBJECT",
                    severity="critical",
                    field_path=path,
                    operator="replace",
                    score=1.0,
                    span_length=len(raw),
                    replacement="<REDACTED:SCOPED_SECRET>",
                    value_sha256_prefix=_sha256_prefix(raw),
                )
            )
            return "<REDACTED:SCOPED_SECRET>"
        if isinstance(value, str):
            return self._scrub_string(value, path, findings, extra_literals)
        if isinstance(value, dict):
            return {
                k: self._walk(v, f"{path}.{k}" if path else str(k), findings, extra_literals)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._walk(item, f"{path}[{i}]", findings, extra_literals) for i, item in enumerate(value)]
        if isinstance(value, tuple):
            return tuple(self._walk(item, f"{path}[{i}]", findings, extra_literals) for i, item in enumerate(value))
        return value

    def scrub_payload(
        self,
        payload: Any,
        *,
        destination_scope: str = "external_llm",
        known_secrets: Optional[Iterable[Any]] = None,
    ) -> ScrubResult:
        literals: List[str] = list(self.config.extra_literal_secrets)
        for item in (known_secrets or []):
            if isinstance(item, RedactedSecret):
                literals.append(item.reveal())
            elif isinstance(item, str) and item:
                literals.append(item)

        findings: List[RedactionFinding] = []
        scrubbed = self._walk(payload, "$", findings, literals)
        critical_types = sorted({f.entity_type for f in findings if f.severity == "critical"})
        blocked = bool(self.config.block_on_critical_secret and critical_types)
        block_reason = (
            f"Fail-closed: critical secret types detected for {destination_scope}: {', '.join(critical_types)}"
            if blocked
            else None
        )
        by_type: Dict[str, int] = {}
        for f in findings:
            by_type[f.entity_type] = by_type.get(f.entity_type, 0) + 1

        receipt = {
            "schema": "seraph.presidio_redaction_receipt.v1",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "destination_scope": destination_scope,
            "redaction_count": len(findings),
            "counts_by_entity_type": by_type,
            "critical_secret_detected": bool(critical_types),
            "blocked": blocked,
            "block_reason": block_reason,
            "findings": [f.to_dict() for f in findings],
        }
        return ScrubResult(
            scrubbed_payload=scrubbed,
            redaction_count=len(findings),
            blocked=blocked,
            block_reason=block_reason,
            findings=findings,
            receipt=receipt,
        )


def scrub_outbound_payload(
    payload: Any,
    *,
    destination_scope: str = "external_llm",
    config: Optional[PresidioScrubConfig] = None,
    known_secrets: Optional[Iterable[Any]] = None,
) -> ScrubResult:
    """Convenience entrypoint for outbound PII & secret scrubbing."""
    scrubber = PresidioOutboundScrubber(config=config)
    return scrubber.scrub_payload(
        payload,
        destination_scope=destination_scope,
        known_secrets=known_secrets,
    )
