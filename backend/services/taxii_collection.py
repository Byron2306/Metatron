"""SERAPH Phase 4: Read-Only TLP-Gated TAXII 2.1 Collection Seam.

Exposes a read-only TAXII 2.1 discovery / API-root / collection / objects
interface backed by Phase 3's OpenCTI-style STIX 2.1 world graph
(backend/services/stix_world_graph.py).

Design invariants:
- Strictly read-only (mutations raise TaxiiReadOnlyError).
- Fail-closed TLP/PAP enforcement via check_sharing_allowed().
- Bi-temporal filtering via is_bitemporally_valid().
- Deterministic cursor pagination (more + next token).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from backend.services.stix_world_graph import (
    check_sharing_allowed,
    is_bitemporally_valid,
)

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"


class TaxiiReadOnlyError(PermissionError):
    """Raised when a caller attempts to mutate a read-only TAXII 2.1 collection."""


def _parse_iso(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _entity_to_stix_dict(obj: Any) -> Dict[str, Any]:
    if isinstance(obj, dict):
        d = dict(obj)
    elif hasattr(obj, "model_dump"):
        d = obj.model_dump(mode="json")
    else:
        d = dict(vars(obj))

    stix_id = d.get("standard_id") or d.get("id") or "x-seraph-entity--unknown"
    stix_type = d.get("stix_type") or d.get("type") or (stix_id.split("--")[0] if "--" in str(stix_id) else "x-seraph-entity")
    return {
        "type": str(stix_type),
        "spec_version": "2.1",
        "id": str(stix_id),
        "name": d.get("name") or d.get("label") or str(stix_id),
        "created": d.get("created") or d.get("first_seen") or datetime.now(timezone.utc).isoformat(),
        "modified": d.get("modified") or d.get("last_seen") or d.get("created") or datetime.now(timezone.utc).isoformat(),
        "valid_from": d.get("valid_from"),
        "valid_until": d.get("valid_until"),
        "confidence": d.get("confidence", 50),
        "object_marking_refs": list(d.get("object_marking_refs") or d.get("marking_refs") or []),
        "x_seraph_source": d.get("source") or "seraph_world_model",
    }


class ReadOnlyTaxiiCollectionService:
    """Read-only TLP/PAP-gated TAXII 2.1 collection exporter."""

    def __init__(
        self,
        *,
        collection_id: str = "seraph-world-graph-v1",
        title: str = "SERAPH Sovereign STIX 2.1 World Graph (Read-Only)",
        api_root: str = "/taxii2/seraph/",
    ):
        self.collection_id = collection_id
        self.title = title
        self.api_root = api_root

    def get_discovery(self) -> Dict[str, Any]:
        return {
            "title": "SERAPH TAXII 2.1 Server",
            "description": "Read-only TLP/PAP-gated STIX 2.1 threat intelligence seam",
            "default": self.api_root,
            "api_roots": [self.api_root],
        }

    def get_api_root(self) -> Dict[str, Any]:
        return {
            "title": "SERAPH TAXII 2.1 API Root",
            "versions": [TAXII_MEDIA_TYPE],
            "max_content_length": 10 * 1024 * 1024,
        }

    def list_collections(self) -> Dict[str, Any]:
        return {
            "collections": [
                {
                    "id": self.collection_id,
                    "title": self.title,
                    "can_read": True,
                    "can_write": False,
                    "media_types": ["application/stix+json;version=2.1"],
                }
            ]
        }

    def add_objects(self, *_args: Any, **_kwargs: Any) -> None:
        raise TaxiiReadOnlyError("SERAPH TAXII 2.1 collection is strictly read-only (can_write=False)")

    def export_objects(
        self,
        entities: Sequence[Any],
        *,
        destination_scope: str = "community",
        action_class: str = "passive_read",
        limit: int = 50,
        next_cursor: Optional[str] = None,
        types: Optional[Sequence[str]] = None,
        added_after: Optional[datetime] = None,
        as_of: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        page_size = max(1, min(int(limit), 500))
        offset = 0
        if next_cursor is not None:
            try:
                offset = max(0, int(next_cursor))
            except ValueError as exc:
                raise ValueError(f"Invalid TAXII pagination cursor: {next_cursor!r}") from exc

        type_filter = {t.strip().lower() for t in (types or []) if t and t.strip()}
        eval_as_of = as_of or datetime.now(timezone.utc)

        eligible: List[Dict[str, Any]] = []
        denied_count = 0

        for ent in entities:
            stix_obj = _entity_to_stix_dict(ent)
            marks = stix_obj.get("object_marking_refs") or []
            decision = check_sharing_allowed(
                marks,
                destination_scope=destination_scope,
                action_class=action_class,
            )
            if not decision.allowed:
                denied_count += 1
                continue

            if type_filter and stix_obj["type"].lower() not in type_filter:
                continue

            vf = _parse_iso(stix_obj.get("valid_from"))
            vu = _parse_iso(stix_obj.get("valid_until"))
            if vf is not None or vu is not None:
                if not is_bitemporally_valid(vf, vu, as_of=eval_as_of):
                    continue

            if added_after is not None:
                mod_dt = _parse_iso(stix_obj.get("modified"))
                if mod_dt is not None and mod_dt <= added_after:
                    continue

            eligible.append(stix_obj)

        # Deterministic ordering by STIX ID
        eligible.sort(key=lambda o: o["id"])

        page = eligible[offset : offset + page_size]
        has_more = (offset + page_size) < len(eligible)
        envelope: Dict[str, Any] = {
            "more": has_more,
            "objects": page,
            "x_seraph_denied_count": denied_count,
            "x_seraph_total_eligible": len(eligible),
            "x_seraph_destination_scope": destination_scope,
        }
        if has_more:
            envelope["next"] = str(offset + page_size)
        return envelope
