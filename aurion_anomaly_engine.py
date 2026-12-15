"""AURION local explainable anomaly engine for normalized JSONL events.

This is deterministic statistical triage, not a trained neural network or a verdict.
It never executes samples, changes the endpoint, or exports command arguments.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_LINE_BYTES = 1_000_000
MAX_EVENTS = 100_000


def _read_events(path: str | Path) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    malformed = 0
    with Path(path).open("rb") as stream:
        for raw in stream:
            if len(raw) > MAX_LINE_BYTES:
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
            if len(events) >= MAX_EVENTS:
                break
    return events, malformed


def _text(value: Any, limit: int = 120) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def analyze_events(events: list[dict[str, Any]], malformed: int = 0) -> dict[str, Any]:
    """Score rarity and explicit risk signals with human-readable reasons."""
    process_counts = Counter(
        _text(e.get("process_name")).lower()
        for e in events if _text(e.get("process_name"))
    )
    type_counts = Counter(_text(e.get("type")).lower() for e in events)
    total = len(events)
    findings = []

    for index, event in enumerate(events):
        process = _text(event.get("process_name"))
        event_type = _text(event.get("type")).lower()
        asset = _text(event.get("asset"), 80)
        score = 0
        reasons = []

        if process:
            frequency = process_counts[process.lower()]
            if total >= 8 and frequency == 1:
                score += 18
                reasons.append("processo observado uma única vez nesta coleta")
            elif total >= 8 and frequency / max(1, sum(process_counts.values())) <= 0.05:
                score += 8
                reasons.append("processo pouco frequente nesta coleta")

        risk = event.get("risk_score")
        if isinstance(risk, (int, float)) and not isinstance(risk, bool):
            if risk >= 80:
                score += 45
                reasons.append("evento de origem já classificado com risco alto")
            elif risk >= 50:
                score += 20
                reasons.append("evento de origem já classificado com risco moderado")

        assessment = event.get("assessment")
        if isinstance(assessment, dict):
            assessed = assessment.get("risk_score")
            if isinstance(assessed, (int, float)) and not isinstance(assessed, bool):
                if assessed >= 80:
                    score += 35
                    reasons.append("avaliação comportamental de risco alto")
                elif assessed >= 50:
                    score += 15
                    reasons.append("avaliação comportamental de risco moderado")

        if event_type in {"ransomware_indicator", "credential_dump_indicator"}:
            score += 40
            reasons.append("tipo de evento sensível requer validação prioritária")

        score = min(100, score)
        if score >= 18:
            identity = json.dumps(
                [index, asset, event_type, process, event.get("timestamp_utc")],
                ensure_ascii=False, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
            findings.append({
                "id": hashlib.sha256(identity).hexdigest()[:16],
                "event_index": index,
                "asset": asset or "unknown",
                "event_type": event_type or "unknown",
                "process_name": process or None,
                "score": score,
                "severity": "high" if score >= 60 else "medium" if score >= 35 else "low",
                "reasons": reasons,
                "action": "review_required",
            })

    findings.sort(key=lambda item: (-item["score"], item["event_index"]))
    return {
        "schema": "aurion.anomaly-report.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "method": "deterministic_frequency_and_signal_scoring",
        "disclaimer": "Anomalia estatística não comprova atividade maliciosa; validar contexto e origem.",
        "summary": {
            "events_analyzed": total,
            "malformed_records": malformed,
            "events_flagged": len(findings),
            "high": sum(x["severity"] == "high" for x in findings),
            "medium": sum(x["severity"] == "medium" for x in findings),
            "low": sum(x["severity"] == "low" for x in findings),
        },
        "findings": findings,
    }


def analyze_file(source: str | Path) -> dict[str, Any]:
    events, malformed = _read_events(source)
    return analyze_events(events, malformed)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Triagem estatística local AURION.")
    parser.add_argument("input", type=Path, help="Barramento JSONL local")
    parser.add_argument("--output", type=Path, required=True, help="Novo arquivo JSON; não sobrescreve")
    args = parser.parse_args(argv)
    try:
        report = analyze_file(args.input)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha na análise: {error}\n")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
