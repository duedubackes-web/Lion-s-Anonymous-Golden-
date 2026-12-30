"""LIONS Guardian Intelligence Orchestrator.

Combines existing explainable AURION engines into one bounded triage report.
This is deterministic defensive analysis, not an autonomous AI verdict.
It never kills processes, blocks network traffic, edits or quarantines files.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from aurion_quantum_correlator import correlate
from aurion_ransomware_sentry import detect as detect_ransomware
from aurion_risk_graph import build_graph

SCHEMA = "lions.guardian.orchestration.v1"
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_EVENTS = 100_000


def evaluate(events: Iterable[dict[str, Any]], *, case_id: str = "UNASSIGNED",
             window_seconds: int = 300) -> dict[str, Any]:
    """Fuse engine outputs without treating agreement as independent proof."""
    rows: list[dict[str, Any]] = []
    for index, event in enumerate(events):
        if index >= MAX_EVENTS:
            raise ValueError(f"Entrada excede o limite de {MAX_EVENTS} eventos.")
        if not isinstance(event, dict):
            raise ValueError(f"Evento inválido no índice {index}: esperado objeto JSON.")
        rows.append(event)

    qic = correlate(rows, window_seconds=window_seconds)
    ransomware = detect_ransomware(rows, mode="monitor")
    graph = build_graph(rows, case_id=case_id)

    qic_score = max((int(item.get("risk_score", 0)) for item in qic["clusters"]), default=0)
    ransomware_score = int(ransomware.get("score", 0))
    overall = max(qic_score, ransomware_score)
    engines_with_signal = sum((
        bool(qic["clusters"]),
        bool(ransomware.get("signals")),
    ))
    agreement = engines_with_signal == 2

    if overall >= 65:
        priority = "urgent_review"
        severity = "high"
        recommendation = "Preservar evidências e solicitar revisão humana prioritária."
    elif overall >= 40:
        priority = "prompt_review"
        severity = "medium"
        recommendation = "Inspecionar os eventos correlacionados e coletar contexto adicional."
    elif overall >= 18:
        priority = "watch"
        severity = "low"
        recommendation = "Manter observação e procurar sinais independentes adicionais."
    else:
        priority = "routine"
        severity = "informational"
        recommendation = "Nenhum sinal forte foi observado nesta entrada; manter monitoramento."

    return {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": str(case_id)[:100],
        "mode": "explainable_monitor_only",
        "read_only": True,
        "events_received": len(rows),
        "assessment": {
            "risk_score": overall,
            "severity": severity,
            "priority": priority,
            "engine_agreement": agreement,
            "engines_with_signal": engines_with_signal,
            "score_semantics": "heuristic_priority_not_probability",
            "explanation": [
                f"QIC score: {qic_score}.",
                f"R-Sentry score: {ransomware_score}.",
                "A pontuação consolidada usa o maior score para evitar somar sinais possivelmente duplicados.",
                "Concordância entre mecanismos é contexto, não prova independente de ameaça.",
            ],
            "recommendation": recommendation,
            "automatic_action": "none",
            "containment_authorized": False,
        },
        "engines": {
            "qic": {
                "events_received": qic.get("events_received", 0),
                "clusters": len(qic.get("clusters", [])),
                "highest_risk_score": qic_score,
                "risk_labels": sorted({x.get("risk_label", "unknown") for x in qic.get("clusters", [])}),
            },
            "ransomware_sentry": {
                "score": ransomware_score,
                "decision": ransomware.get("decision", "monitor"),
                "surfaces_with_signals": ransomware.get("surfaces_with_signals", []),
            },
            "risk_graph": graph.get("summary", {}),
        },
        "evidence": {
            "qic_clusters": qic.get("clusters", [])[:100],
            "ransomware_signals": ransomware.get("signals", [])[:100],
        },
        "limitations": [
            "Análise determinística e heurística; não é IA treinada nem probabilidade calibrada.",
            "Os mecanismos podem analisar os mesmos eventos; concordância não equivale a fontes independentes.",
            "Telemetria ausente, permissões e janelas de amostragem podem ocultar atividade.",
            "Nenhuma contenção, remoção, bloqueio ou alteração do endpoint é executada.",
            "Resultado baixo não comprova que o dispositivo esteja livre de malware.",
        ],
    }


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"Entrada excede {MAX_INPUT_BYTES} bytes.")
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            if len(events) >= MAX_EVENTS:
                raise ValueError(f"Arquivo excede o limite de {MAX_EVENTS} eventos.")
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"JSON inválido na linha {line_number}: {error.msg}") from error
            if not isinstance(item, dict):
                raise ValueError(f"JSON da linha {line_number} não é um objeto.")
            events.append(item)
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="LIONS Guardian: orquestração explicável de motores defensivos."
    )
    parser.add_argument("input", type=Path, help="Barramento JSONL local.")
    parser.add_argument("--case-id", default="UNASSIGNED")
    parser.add_argument("--window", type=int, default=300)
    parser.add_argument("--output", type=Path, required=True,
                        help="Relatório JSON novo; nunca sobrescreve.")
    args = parser.parse_args(argv)
    try:
        report = evaluate(load_jsonl(args.input), case_id=args.case_id,
                          window_seconds=args.window)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(2, f"Falha no Guardian: {type(error).__name__}: {error}\n")
    print(json.dumps(report["assessment"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
