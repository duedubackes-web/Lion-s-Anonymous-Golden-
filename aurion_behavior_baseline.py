"""AURION offline behavior baseline: explainable drift detection, not ML verdicts.

Learns aggregate process/event frequencies from an operator-selected reference
JSONL and compares a later authorized collection. No paths, arguments, PIDs,
network payloads or user identifiers are retained in the model or report.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.behavior-baseline.v1"
REPORT_SCHEMA = "aurion.behavior-drift-report.v1"
MAX_LINE_BYTES = 1_000_000
MAX_EVENTS = 100_000


def _token(value: Any, limit: int = 128) -> str:
    return value.strip().lower()[:limit] if isinstance(value, str) else ""


def read_events(path: str | Path) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    malformed = 0
    with Path(path).open("rb") as stream:
        for raw in stream:
            if not raw.strip():
                continue
            if len(raw) > MAX_LINE_BYTES or len(events) >= MAX_EVENTS:
                malformed += 1
                continue
            try:
                item = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                malformed += 1
                continue
            if isinstance(item, dict):
                events.append(item)
            else:
                malformed += 1
    return events, malformed


def _features(events: list[dict[str, Any]]) -> tuple[Counter, Counter, Counter]:
    types: Counter = Counter()
    processes: Counter = Counter()
    parent_child: Counter = Counter()
    for event in events:
        kind = _token(event.get("type")) or "unknown"
        process = _token(event.get("process_name"))
        parent = _token(event.get("parent_name"))
        types[kind] += 1
        if process:
            processes[process] += 1
        if process and parent:
            parent_child[f"{parent} -> {process}"] += 1
    return types, processes, parent_child


def train_baseline(events: list[dict[str, Any]], label: str = "reference") -> dict[str, Any]:
    if len(events) < 5:
        raise ValueError("A linha de base exige pelo menos 5 eventos válidos.")
    types, processes, pairs = _features(events)
    return {
        "schema": SCHEMA,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "label": str(label)[:80],
        "event_count": len(events),
        "event_types": dict(sorted(types.items())),
        "processes": dict(sorted(processes.items())),
        "parent_child_pairs": dict(sorted(pairs.items())),
        "privacy": "Somente frequências agregadas; sem caminhos, PIDs, argumentos ou conteúdo.",
        "limitations": [
            "Linha de base representa apenas a coleta fornecida pelo operador.",
            "Mudança ou raridade não prova atividade maliciosa.",
            "Revisar atualizações, tarefas agendadas e mudanças legítimas do ambiente.",
        ],
    }


def compare_to_baseline(baseline: dict[str, Any], events: list[dict[str, Any]],
                        malformed: int = 0) -> dict[str, Any]:
    if baseline.get("schema") != SCHEMA:
        raise ValueError("Formato de linha de base incompatível.")
    if not isinstance(baseline.get("event_types"), dict) or not isinstance(baseline.get("processes"), dict):
        raise ValueError("Linha de base incompleta.")
    base_types = baseline["event_types"]
    base_processes = baseline["processes"]
    base_pairs = baseline.get("parent_child_pairs", {})
    types, processes, pairs = _features(events)
    findings = []

    def add(category: str, key: str, observed: int, reference: int, score: int, reason: str):
        findings.append({
            "category": category, "entity": key[:180],
            "observed_count": observed, "baseline_count": reference,
            "score": score, "severity": "high" if score >= 60 else "medium" if score >= 35 else "low",
            "reason": reason, "action": "review_required",
        })

    for key, count in sorted(processes.items()):
        reference = int(base_processes.get(key, 0) or 0)
        if reference == 0:
            add("new_process", key, count, 0, 35,
                "Processo não observado na linha de base fornecida.")
        elif count >= max(5, reference * 4) and count - reference >= 5:
            add("process_frequency_drift", key, count, reference, 25,
                "Frequência do processo aumentou significativamente frente à referência.")

    for key, count in sorted(pairs.items()):
        reference = int(base_pairs.get(key, 0) or 0)
        if reference == 0:
            add("new_parent_child_pair", key, count, 0, 45,
                "Relação pai-filho não observada na linha de base fornecida.")

    for key, count in sorted(types.items()):
        reference = int(base_types.get(key, 0) or 0)
        if reference == 0:
            add("new_event_type", key, count, 0, 20,
                "Tipo de evento não observado na linha de base fornecida.")

    findings.sort(key=lambda item: (-item["score"], item["category"], item["entity"]))
    return {
        "schema": REPORT_SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_label": str(baseline.get("label", "reference"))[:80],
        "summary": {
            "events_analyzed": len(events), "malformed_records": malformed,
            "findings": len(findings),
            "high": sum(item["severity"] == "high" for item in findings),
            "medium": sum(item["severity"] == "medium" for item in findings),
            "low": sum(item["severity"] == "low" for item in findings),
        },
        "findings": findings,
        "disclaimer": "Detecção de desvio estatístico; não confirma invasão nem malware.",
    }


def _write_new(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION baseline comportamental offline.")
    sub = parser.add_subparsers(dest="command", required=True)
    train = sub.add_parser("train", help="Cria uma linha de base a partir de JSONL autorizado.")
    train.add_argument("input", type=Path)
    train.add_argument("--output", type=Path, required=True)
    train.add_argument("--label", default="reference")
    score = sub.add_parser("score", help="Compara eventos com uma linha de base.")
    score.add_argument("baseline", type=Path)
    score.add_argument("input", type=Path)
    score.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        events, malformed = read_events(args.input)
        if args.command == "train":
            result = train_baseline(events, args.label)
        else:
            baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
            result = compare_to_baseline(baseline, events, malformed)
        _write_new(args.output, result)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.exit(1, f"Falha na linha de base comportamental: {error}\n")
    print(json.dumps(result.get("summary", {
        "baseline_events": result.get("event_count", 0),
        "output": str(args.output),
    }), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
