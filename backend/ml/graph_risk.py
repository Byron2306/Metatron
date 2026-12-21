"""Deterministic graph-risk primitives for the world model.

The public helpers intentionally accept a small canonical mapping shape rather
than pretending to support arbitrary graph libraries:
{"nodes": {"asset-id": {"criticality": "critical"}},
 "edges": [{"source": "a", "target": "b"}]}
Edges are treated as undirected for reachability/centrality because the current
world graph represents relationships, not guaranteed attack direction.
"""

from collections import deque
from typing import Any, Dict, Iterable, List, Mapping, Set

try:
    from backend.services.world_events import emit_world_event
except Exception:
    emit_world_event = None


def _graph_parts(graph: Any):
    if not isinstance(graph, Mapping):
        raise TypeError("graph must be a mapping with nodes and edges")
    raw_nodes = graph.get("nodes", {})
    if isinstance(raw_nodes, Mapping):
        nodes = {str(key): dict(value or {}) for key, value in raw_nodes.items()}
    elif isinstance(raw_nodes, list):
        nodes = {
            str(node.get("id")): dict(node)
            for node in raw_nodes
            if isinstance(node, Mapping) and node.get("id") is not None
        }
    else:
        raise TypeError("graph nodes must be a mapping or list")
    raw_edges = graph.get("edges", [])
    if not isinstance(raw_edges, list):
        raise TypeError("graph edges must be a list")
    adjacency: Dict[str, Set[str]] = {node: set() for node in nodes}
    for edge in raw_edges:
        if not isinstance(edge, Mapping):
            continue
        source = edge.get("source", edge.get("src", edge.get("from")))
        target = edge.get("target", edge.get("dst", edge.get("to")))
        if source is None or target is None:
            continue
        source, target = str(source), str(target)
        if source not in nodes or target not in nodes or source == target:
            continue
        adjacency[source].add(target)
        adjacency[target].add(source)
    return nodes, adjacency


def _is_crown_jewel(attributes: Mapping[str, Any]) -> bool:
    return bool(attributes.get("crown_jewel")) or str(
        attributes.get("criticality", "")
    ).lower() in {"crown_jewel", "crown-jewel", "critical"}


def crown_jewel_distance(graph: Any, node: str) -> int:
    """Shortest undirected hop distance to a crown jewel; -1 if unknown/unreachable."""
    nodes, adjacency = _graph_parts(graph)
    start = str(node)
    if start not in nodes:
        return -1
    targets = {key for key, attrs in nodes.items() if _is_crown_jewel(attrs)}
    if not targets:
        return -1
    if start in targets:
        return 0
    queue = deque([(start, 0)])
    seen = {start}
    while queue:
        current, distance = queue.popleft()
        for neighbor in adjacency[current]:
            if neighbor in seen:
                continue
            if neighbor in targets:
                return distance + 1
            seen.add(neighbor)
            queue.append((neighbor, distance + 1))
    return -1


def compute_centrality(graph: Any) -> Dict[str, float]:
    """Return normalized degree centrality for every node (deterministic ordering)."""
    nodes, adjacency = _graph_parts(graph)
    denominator = max(1, len(nodes) - 1)
    return {
        node: len(adjacency[node]) / denominator
        for node in sorted(nodes)
    }


def propagate_trust_collapse(graph: Any, start: str, max_depth: int = 8) -> List[str]:
    """Return the connected nodes exposed by a trust collapse at ``start``.

    The result includes the start node when it exists and is stable-sorted for
    reproducible evidence. This is blast-radius context, not proof of compromise.
    """
    nodes, adjacency = _graph_parts(graph)
    root = str(start)
    if root not in nodes:
        return []
    seen = {root}
    queue = deque([(root, 0)])
    while queue:
        current, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for neighbor in adjacency[current]:
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append((neighbor, depth + 1))
    return sorted(seen)


async def emit_graph_risk_snapshot(db: Any, scope: str, payload: dict):
    """Emit canonical risk snapshot events for downstream Triune consumption."""
    if emit_world_event is None or db is None:
        return
    try:
        await emit_world_event(
            db,
            event_type="ml_graph_risk_snapshot",
            entity_refs=[scope],
            payload=payload,
            trigger_triune=False,
            source="ml.graph_risk",
        )
    except Exception:
        pass
