"""Build an explainable, privacy-minimized graph from AURION JSONL events."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.risk-graph.v1"
MAX_LINE_BYTES = 1024 * 1024
MAX_EVENTS = 100_000


def _id(kind: str, value: str) -> str:
    digest = hashlib.sha256((kind + "\0" + value).encode("utf-8", "replace")).hexdigest()[:20]
    return f"{kind}:{digest}"


def _basename(value: Any) -> str:
    raw = str(value or "").replace("\\", "/")
    return raw.rsplit("/", 1)[-1][:180]


def build_graph(events: list[dict[str, Any]], case_id: str = "UNASSIGNED") -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    risk_by_node: Counter[str] = Counter()
    event_types: Counter[str] = Counter()

    def node(kind: str, key: str, label: str, **attrs: Any) -> str:
        identifier = _id(kind, key)
        if identifier not in nodes:
            nodes[identifier] = {"id": identifier, "type": kind, "label": label[:180], **attrs}
        return identifier

    def edge(source: str, target: str, relation: str, score: int = 0) -> None:
        key = (source, target, relation)
        if key not in edges:
            edges[key] = {"source": source, "target": target, "relation": relation,
                          "events": 0, "risk_score": 0}
        edges[key]["events"] += 1
        edges[key]["risk_score"] = max(edges[key]["risk_score"], min(100, max(0, score)))

    for event in events:
        kind = str(event.get("type", "unknown"))[:64]
        event_types[kind] += 1
        assessment = event.get("assessment") if isinstance(event.get("assessment"), dict) else {}
        score = max(0, min(100, int(event.get("risk_score", assessment.get("risk_score", 0)) or 0)))
        timestamp = str(event.get("timestamp_utc", assessment.get("timestamp", "")))[:40]
        process_name = str(event.get("process_name") or "")[:128]
        parent_name = str(event.get("parent_name") or "")[:128]
        asset_name = str(event.get("asset") or "endpoint")[:128]

        asset = node("endpoint", asset_name, asset_name)
        process = None
        if process_name:
            process_key = f"{asset_name}:{process_name}"
            process = node("process", process_key, process_name)
            edge(asset, process, "observed_process", score)
            if parent_name:
                parent = node("process", f"{asset_name}:{parent_name}", parent_name)
                edge(parent, process, "spawned", score)

        path_name = _basename(event.get("path"))
        hashes = event.get("hashes") if isinstance(event.get("hashes"), dict) else {}
        sha256 = str(hashes.get("sha256") or "")[:64]
        file_node = None
        if sha256 or path_name:
            file_key = "sha256:" + sha256 if sha256 else f"name:{asset_name}:{path_name}"
            file_node = node("file", file_key, path_name or sha256[:16],
                             **({"sha256": sha256} if sha256 else {}))
            if process:
                edge(process, file_node, "associated_with", score)
            else:
                edge(asset, file_node, "analyzed", score)

        findings = event.get("findings")
        if not isinstance(findings, list):
            findings = assessment.get("signals", []) if isinstance(assessment, dict) else []
        for finding in findings[:100]:
            if not isinstance(finding, dict):
                continue
            category = str(finding.get("category") or "unclassified")[:100]
            finding_score = max(0, min(100, int(finding.get("score", finding.get("risk_score", score)) or 0)))
            finding_node = node("finding", category, category)
            origin = process or (file_node if sha256 else asset)
            edge(origin, finding_node, "triggered", finding_score)
            risk_by_node[finding_node] = max(risk_by_node[finding_node], finding_score)

        if process and score:
            risk_by_node[process] = max(risk_by_node[process], score)
        if sha256 and score:
            risk_by_node[file_node] = max(risk_by_node[file_node], score)

    for identifier, value in risk_by_node.items():
        nodes[identifier]["risk_score"] = value
    ordered_nodes = sorted(nodes.values(), key=lambda item: (item["type"], item["label"], item["id"]))
    ordered_edges = sorted(edges.values(), key=lambda item: (item["relation"], item["source"], item["target"]))
    scores = [item.get("risk_score", 0) for item in ordered_nodes]
    return {
        "schema": SCHEMA,
        "case_id": str(case_id)[:100],
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "events": sum(event_types.values()),
            "nodes": len(ordered_nodes),
            "relationships": len(ordered_edges),
            "event_types": dict(sorted(event_types.items())),
            "highest_node_risk": max(scores, default=0),
            "high_risk_nodes": sum(value >= 60 for value in scores),
        },
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "limitations": [
            "Grafo de correlação heurística, não prova de causalidade ou comprometimento.",
            "Processos são agrupados por nome e endpoint; PID não é tratado como identidade permanente.",
            "Caminhos completos, argumentos de processo e conteúdo de arquivos não são exportados.",
        ],
    }


def read_jsonl(path: Path) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    malformed = 0
    with path.open("rb") as stream:
        for raw in stream:
            if not raw.strip():
                continue
            if len(raw) > MAX_LINE_BYTES or len(events) >= MAX_EVENTS:
                malformed += 1
                continue
            try:
                value = json.loads(raw)
                if isinstance(value, dict):
                    events.append(value)
                else:
                    malformed += 1
            except (UnicodeDecodeError, json.JSONDecodeError):
                malformed += 1
    return events, malformed


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gera grafo de risco explicável a partir do barramento AURION.")
    parser.add_argument("--input", type=Path, required=True, help="Barramento JSONL local.")
    parser.add_argument("--output", type=Path, required=True, help="Novo arquivo JSON; não sobrescreve.")
    parser.add_argument("--case-id", default="UNASSIGNED")
    args = parser.parse_args(argv)
    try:
        events, malformed = read_jsonl(args.input)
        result = build_graph(events, args.case_id)
        result["summary"]["malformed_lines"] = malformed
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha ao gerar Risk Graph: {error}\n")
    print(json.dumps({"output": str(args.output), **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
