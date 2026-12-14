"""Build a local evidence co-occurrence graph with conservative anchor rules."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from typing import Any


def _entity_id(entity_type: str, value: str) -> str:
    material = (entity_type + "\0" + value).encode("utf-8")
    return "ent_" + hashlib.sha256(material).hexdigest()


def build_entity_graph(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Link exact typed identifiers that co-occur in the same supplied event.

    Edges mean co-occurrence only. They do not assert that two entities belong
    to the same person or that the underlying event is true.
    """
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    event_count = 0

    for index, event in enumerate(events, 1):
        if not isinstance(event, Mapping):
            continue
        event_count += 1
        event_id_value = event.get("event_id")
        event_id = str(event_id_value).strip() if event_id_value is not None else ""
        if not event_id:
            event_id = f"event-{index}"

        evidence_value = event.get("evidence_hash") or event.get("evidence_ref")
        evidence_ref = str(evidence_value).strip() if evidence_value is not None else ""
        entities = event.get("entities")
        if not isinstance(entities, list):
            continue

        event_entity_ids: set[str] = set()
        for entity in entities:
            if not isinstance(entity, Mapping):
                continue
            raw_type = entity.get("type")
            raw_value = entity.get("value")
            if not isinstance(raw_type, str) or not isinstance(raw_value, str):
                continue
            entity_type = raw_type.strip().casefold()
            value = raw_value.strip()
            if not entity_type or not value or len(entity_type) > 80 or len(value) > 512:
                continue

            identifier = _entity_id(entity_type, value)
            node = nodes.setdefault(identifier, {
                "entity_id": identifier,
                "entity_type": entity_type,
                "value": value,
                "event_ids": set(),
                "evidence_refs": set(),
            })
            node["event_ids"].add(event_id)
            if evidence_ref:
                node["evidence_refs"].add(evidence_ref)
            event_entity_ids.add(identifier)

        ordered_ids = sorted(event_entity_ids)
        for left_index, left_id in enumerate(ordered_ids):
            for right_id in ordered_ids[left_index + 1:]:
                edge = edges.setdefault((left_id, right_id), {
                    "source": left_id,
                    "target": right_id,
                    "relation": "co_occurs",
                    "event_ids": set(),
                    "evidence_refs": set(),
                })
                edge["event_ids"].add(event_id)
                if evidence_ref:
                    edge["evidence_refs"].add(evidence_ref)

    rendered_nodes = []
    for identifier in sorted(nodes):
        node = nodes[identifier]
        rendered_nodes.append({
            **{key: value for key, value in node.items() if key not in {"event_ids", "evidence_refs"}},
            "event_ids": sorted(node["event_ids"]),
            "evidence_refs": sorted(node["evidence_refs"]),
        })

    rendered_edges = []
    for key in sorted(edges):
        edge = edges[key]
        rendered_edges.append({
            **{name: value for name, value in edge.items() if name not in {"event_ids", "evidence_refs"}},
            "event_ids": sorted(edge["event_ids"]),
            "evidence_refs": sorted(edge["evidence_refs"]),
        })

    return {
        "nodes": rendered_nodes,
        "edges": rendered_edges,
        "event_count": event_count,
        "limitations": [
            "Correspondência usa tipo e valor exatos após remoção de espaços externos.",
            "Arestas indicam coocorrência no mesmo evento, não identidade ou causalidade.",
            "Valores são preservados localmente para revisão; não há consulta externa ou enriquecimento automático.",
        ],
    }


def find_anchors(graph: Mapping[str, Any], minimum_evidence: int = 2) -> list[dict[str, Any]]:
    """Return candidate anchors appearing in distinct evidence artifacts.

    Repeated events from one artifact count once. The result is a review aid,
    not a calibrated probability or an identity assertion.
    """
    if isinstance(minimum_evidence, bool) or not isinstance(minimum_evidence, int) or minimum_evidence < 1:
        raise ValueError("minimum_evidence must be a positive integer")

    raw_nodes = graph.get("nodes", [])
    if not isinstance(raw_nodes, list):
        raise ValueError("graph nodes must be a list")

    anchors = []
    for node in raw_nodes:
        if not isinstance(node, Mapping):
            continue
        refs = node.get("evidence_refs", [])
        if not isinstance(refs, list):
            continue
        distinct_refs = sorted({ref.strip() for ref in refs if isinstance(ref, str) and ref.strip()})
        if len(distinct_refs) < minimum_evidence:
            continue
        anchors.append({
            "entity_id": node.get("entity_id"),
            "entity_type": node.get("entity_type"),
            "value": node.get("value"),
            "supporting_evidence_count": len(distinct_refs),
            "supporting_evidence_refs": distinct_refs,
            "interpretation": (
                "Candidato a âncora: aparece em artefatos distintos. "
                "Revisar a independência das fontes e explicações alternativas."
            ),
        })

    anchors.sort(key=lambda item: (
        -item["supporting_evidence_count"],
        str(item.get("entity_type") or ""),
        str(item.get("value") or ""),
    ))
    return anchors
