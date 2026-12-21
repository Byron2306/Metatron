import pytest

from backend.ml.graph_risk import (
    compute_centrality,
    crown_jewel_distance,
    propagate_trust_collapse,
)


def test_graph_risk_helpers_compute_distance_centrality_and_blast_radius():
    graph = {
        "nodes": {
            "edge": {"criticality": "low"},
            "hub": {},
            "database": {"crown_jewel": True},
            "isolated": {},
        },
        "edges": [
            {"source": "edge", "target": "hub"},
            {"source": "hub", "target": "database"},
        ],
    }
    assert crown_jewel_distance(graph, "edge") == 2
    assert crown_jewel_distance(graph, "isolated") == -1
    assert crown_jewel_distance(graph, "database") == 0
    assert compute_centrality(graph)["hub"] == pytest.approx(2 / 3)
    assert propagate_trust_collapse(graph, "edge") == ["edge", "hub", "database"]
    assert propagate_trust_collapse(graph, "missing") == []


def test_graph_risk_rejects_ambiguous_container_shapes():
    with pytest.raises(TypeError):
        compute_centrality(None)
