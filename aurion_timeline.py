"""AURION Timeline Intelligence: privacy-minimized chronological case timeline.

Correlates supplied local reports by source reference and timestamp only. It does
not infer causality, access endpoints, or perform response actions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_EVENTS = 100_000
MAX_LINE_BYTES = 1_000_000


class TimelineError(ValueError):
    pass


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise TimelineError(f"Arquivo excede {MAX_FILE_BYTES} bytes: {path.name}")
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise TimelineError(f"Arquivo excede {MAX_FILE_BYTES} bytes: {path.name}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise TimelineError(f"Não foi possível ler {path.name}: {exc}") from exc
    if not isinstance(value, dict):
        raise TimelineError(f"Relatório JSON inválido: {path.name}")
    return value


def _parse_time(value: Any) -> tuple[str | None, float | None]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            dt = datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None, None
        return dt.isoformat().replace("+00:00", "Z"), dt.timestamp()
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return None, None
            dt = dt.astimezone(timezone.utc)
            return dt.isoformat().replace("+00:00", "Z"), dt.timestamp()
        except ValueError:
            return None, None
    return None, None


def _safe(value: Any, limit: int = 140) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    return cleaned[:limit] if cleaned else None


def build_timeline(events: list[dict[str, Any]], source_sha256: str,
                   anomalies: dict[str, Any] | None = None,
                   android: dict[str, Any] | None = None,
                   case_id: str = "UNASSIGNED") -> dict[str, Any]:
    anomaly_by_index: dict[int, list[dict[str, Any]]] = {}
    if isinstance(anomalies, dict) and isinstance(anomalies.get("findings"), list):
        for finding in anomalies["findings"]:
            if isinstance(finding, dict) and isinstance(finding.get("event_index"), int):
                anomaly_by_index.setdefault(finding["event_index"], []).append(finding)

    timeline: list[dict[str, Any]] = []
    unknown_time = 0
    for index, event in enumerate(events):
        timestamp, epoch = _parse_time(event.get("timestamp_utc", event.get("timestamp")))
        if timestamp is None:
            unknown_time += 1
        assessment = event.get("assessment") if isinstance(event.get("assessment"), dict) else {}
        risk = event.get("risk_score", assessment.get("risk_score"))
        if not isinstance(risk, (int, float)) or isinstance(risk, bool):
            risk = None
        matches = anomaly_by_index.get(index, [])
        timeline.append({
            "id": hashlib.sha256(f"{source_sha256}:{index}".encode()).hexdigest()[:20],
            "timestamp_utc": timestamp,
            "_sort_epoch": epoch,
            "source": "event_bus",
            "source_record": index,
            "event_type": _safe(event.get("type"), 64) or "unknown",
            "asset": _safe(event.get("asset"), 100),
            "process": _safe(event.get("process_name"), 100),
            "risk_score": max(0, min(100, int(risk))) if risk is not None else None,
            "anomaly_references": [
                {"finding_id": _safe(item.get("id"), 64), "score": item.get("score"),
                 "severity": _safe(item.get("severity"), 20)}
                for item in matches[:20]
            ],
            "confidence_note": "Registro de origem; correlação por índice, sem inferência causal.",
        })

    if android:
        for indicator in android.get("security_indicators", []) if isinstance(android.get("security_indicators"), list) else []:
            if not isinstance(indicator, dict):
                continue
            timeline.append({
                "id": hashlib.sha256(f"{android.get('source_sha256','android')}:{indicator.get('id','signal')}".encode()).hexdigest()[:20],
                "timestamp_utc": None,
                "_sort_epoch": None,
                "source": "android_bugreport",
                "source_record": _safe(indicator.get("id"), 80),
                "event_type": "android_security_indicator",
                "asset": None,
                "process": None,
                "risk_score": None,
                "anomaly_references": [],
                "indicator": _safe(indicator.get("id"), 80),
                "severity": _safe(indicator.get("severity"), 20),
                "evidence_summary": _safe(indicator.get("evidence"), 140),
                "confidence_note": "O relatório Android não forneceu horário confiável para este indicador.",
            })

    timeline.sort(key=lambda item: (
        item["_sort_epoch"] is None,
        item["_sort_epoch"] if item["_sort_epoch"] is not None else 0,
        item["source"], item["source_record"] if isinstance(item["source_record"], int) else str(item["source_record"])
    ))
    for item in timeline:
        item.pop("_sort_epoch", None)

    return {
        "schema": "aurion.timeline.v1",
        "case_id": _safe(case_id, 100) or "UNASSIGNED",
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "method": "timestamp_sort_and_explicit_source_reference_correlation",
        "source_integrity": {
            "event_bus_sha256": source_sha256,
            "anomaly_report_sha256": anomalies.get("_source_sha256") if anomalies else None,
            "android_report_sha256": android.get("_source_sha256") if android else None,
        },
        "summary": {
            "entries": len(timeline),
            "timestamped_entries": sum(item["timestamp_utc"] is not None for item in timeline),
            "entries_without_reliable_time": sum(item["timestamp_utc"] is None for item in timeline),
            "event_bus_entries": len(events),
            "android_indicators": sum(item["source"] == "android_bugreport" for item in timeline),
            "anomaly_references": sum(len(item["anomaly_references"]) for item in timeline),
        },
        "entries": timeline,
        "limitations": [
            "Ordenação cronológica usa somente horários explícitos e interpretáveis; entradas sem horário ficam ao final.",
            "Referências de anomalia usam event_index do relatório de anomalias e índice do mesmo barramento.",
            "Indicadores Android sem horário confiável não recebem horário artificial.",
            "Correlação temporal não comprova causalidade, autoria, invasão ou comprometimento.",
            "O relatório minimiza dados e não exporta caminhos completos, argumentos ou conteúdo de arquivos.",
        ],
    }


def create_timeline(event_path: str | Path, output_path: str | Path,
                    case_id: str = "UNASSIGNED", anomaly_path: str | Path | None = None,
                    android_path: str | Path | None = None) -> dict[str, Any]:
    source = Path(event_path)
    if source.stat().st_size > MAX_FILE_BYTES:
        raise TimelineError("Barramento excede 64 MiB.")
    source_hash = _sha256(source)
    events: list[dict[str, Any]] = []
    malformed = 0
    with source.open("rb") as stream:
        for raw in stream:
            if not raw.strip():
                continue
            if len(raw) > MAX_LINE_BYTES or len(events) >= MAX_EVENTS:
                malformed += 1
                continue
            try:
                item = json.loads(raw)
                if isinstance(item, dict):
                    events.append(item)
                else:
                    malformed += 1
            except (UnicodeDecodeError, json.JSONDecodeError):
                malformed += 1

    anomaly = _load_json(Path(anomaly_path)) if anomaly_path else None
    android = _load_json(Path(android_path)) if android_path else None
    if anomaly is not None:
        anomaly["_source_sha256"] = _sha256(Path(anomaly_path))
    if android is not None:
        android["_source_sha256"] = _sha256(Path(android_path))
    result = build_timeline(events, source_hash, anomaly, android, case_id)
    result["summary"]["malformed_event_lines"] = malformed
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Timeline Intelligence — cronologia local de investigação")
    parser.add_argument("--events", required=True, type=Path, help="Barramento JSONL")
    parser.add_argument("--output", required=True, type=Path, help="Novo JSON de saída")
    parser.add_argument("--case-id", default="UNASSIGNED")
    parser.add_argument("--anomalies", type=Path, help="Relatório AURION Anomaly Engine")
    parser.add_argument("--android", type=Path, help="Relatório AURION Android Forensics")
    args = parser.parse_args(argv)
    try:
        result = create_timeline(args.events, args.output, args.case_id, args.anomalies, args.android)
    except (OSError, TimelineError) as exc:
        parser.exit(1, f"Falha na Timeline Intelligence: {exc}\n")
    print(json.dumps({"output": str(args.output), **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
