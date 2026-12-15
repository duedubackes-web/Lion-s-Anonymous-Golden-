"""Hybrid R-Sentry: five-surface ransomware behavior triage.

Monitor is always the default. This detector emits recommendations only; it
never kills, blocks, quarantines, deletes, or modifies endpoint state.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SURFACES = ("file_activity", "process_lineage", "memory_pressure",
            "filesystem_pressure", "network_activity")


def detect(events: list[dict[str, Any]], mode: str = "monitor") -> dict[str, Any]:
    if mode not in {"monitor", "enforce"}:
        raise ValueError("mode deve ser monitor ou enforce")
    # Enforce is recorded as an explicit requested policy mode, but this
    # detector still cannot execute endpoint actions.
    signals: list[dict[str, Any]] = []
    file_events = [e for e in events if e.get("type") in {
        "file_rename", "file_write", "file_delete", "file_encrypt"
    }]
    rename_count = sum(e.get("type") == "file_rename" for e in file_events)
    delete_count = sum(e.get("type") == "file_delete" for e in file_events)
    entropy_hits = sum(
        isinstance(e.get("entropy"), (int, float)) and not isinstance(e.get("entropy"), bool)
        and e.get("entropy") >= 7.5 for e in file_events
    )
    if rename_count >= 20 or delete_count >= 10 or entropy_hits >= 8:
        signals.append({"surface": "file_activity", "score": 35,
                        "reason": "Rajada de renomeações/exclusões ou arquivos com entropia elevada.",
                        "features": {"rename_count": rename_count, "delete_count": delete_count,
                                     "high_entropy_count": entropy_hits}})

    lineage = [e for e in events if e.get("type") == "process_start"]
    suspicious_children = sum(
        str(e.get("parent_name", "")).lower() in {"nginx", "apache2", "httpd", "php-fpm"}
        and str(e.get("process_name", "")).lower() in {"sh", "bash", "dash", "zsh"}
        for e in lineage
    )
    if suspicious_children:
        signals.append({"surface": "process_lineage", "score": 30,
                        "reason": "Serviço exposto iniciou processo de shell.",
                        "features": {"suspicious_child_count": suspicious_children}})

    memory = [e for e in events if e.get("type") == "memory_pressure"]
    if any(isinstance(e.get("used_percent"), (int, float)) and e["used_percent"] >= 90 for e in memory):
        signals.append({"surface": "memory_pressure", "score": 10,
                        "reason": "Pressão elevada de memória; sinal contextual, não prova de ransomware.",
                        "features": {"samples": len(memory)}})

    disk = [e for e in events if e.get("type") == "filesystem_pressure"]
    if any(isinstance(e.get("used_percent"), (int, float)) and e["used_percent"] >= 90 for e in disk):
        signals.append({"surface": "filesystem_pressure", "score": 15,
                        "reason": "Partição com pouco espaço livre; pode acompanhar atividade de alto volume.",
                        "features": {"samples": len(disk)}})

    network = [e for e in events if e.get("type") in {"network_connect", "network_listener"}]
    suspicious_network = sum(bool(e.get("rare_destination") or e.get("unexpected_listener")) for e in network)
    if suspicious_network:
        signals.append({"surface": "network_activity", "score": 20,
                        "reason": "Conexão ou listener marcado como inesperado pelo sensor de origem.",
                        "features": {"suspicious_network_events": suspicious_network}})

    score = min(100, sum(x["score"] for x in signals))
    confidence = min(0.99, round(score / 100, 2))
    return {
        "schema": "aurion.hybrid-r-sentry.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "effective_action": "recommend_only",
        "surfaces_evaluated": list(SURFACES),
        "surfaces_with_signals": [x["surface"] for x in signals],
        "score": score,
        "confidence_heuristic": confidence,
        "signals": signals,
        "decision": "human_review_required" if score >= 30 else "monitor",
        "limitations": [
            "Eventos dependem dos sensores e permissões disponíveis; ausência de evento não significa ausência de ameaça.",
            "Limiares são experimentais e não foram calibrados em corpus de ransomware.",
            "Modo Enforce não executa contenção: este módulo somente detecta e recomenda.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Hybrid R-Sentry em modo seguro.")
    parser.add_argument("events", type=Path)
    parser.add_argument("--mode", choices=("monitor", "enforce"), default="monitor")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        events = []
        with args.events.open("r", encoding="utf-8") as stream:
            for index, line in enumerate(stream):
                if index >= 100000:
                    break
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        events.append(item)
                except json.JSONDecodeError:
                    continue
        report = detect(events, args.mode)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha no R-Sentry: {error}\n")
    print(json.dumps({"score": report["score"], "decision": report["decision"],
                      "effective_action": report["effective_action"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
