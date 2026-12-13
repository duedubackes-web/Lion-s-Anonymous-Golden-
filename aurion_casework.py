#!/usr/bin/env python3
"""Normalize authorized JSON/CSV forensic exports into an Aurion case timeline."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_BYTES = 25 * 1024 * 1024
MAX_ROWS = 100_000
ALIASES = {
    "timestamp": ("timestamp", "time", "date", "datetime", "created_at", "event_time"),
    "source": ("source", "origin", "device", "asset", "hostname", "application"),
    "event_type": ("event_type", "type", "category", "event", "action"),
    "description": ("description", "details", "message", "summary", "value", "content"),
    "reference": ("reference", "record_id", "id", "case_ref", "artifact_id"),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_time(value: Any) -> str | None:
    if value is None or not str(value).strip():
        return None
    raw = str(value).strip()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except ValueError:
        return None


def pick(row: dict, aliases: tuple[str, ...]) -> Any:
    normalized = {str(key).strip().lower().replace(" ", "_"): value for key, value in row.items()}
    for alias in aliases:
        if alias in normalized and normalized[alias] not in (None, ""):
            return normalized[alias]
    return None


def normalize_row(row: dict, source_name: str, row_number: int) -> dict:
    timestamp = pick(row, ALIASES["timestamp"])
    return {
        "event_id": f"{sha256_bytes((source_name + ':' + str(row_number) + ':' + json.dumps(row, sort_keys=True, ensure_ascii=False, default=str)).encode())[:16]}",
        "timestamp": parse_time(timestamp),
        "source": str(pick(row, ALIASES["source"]) or source_name)[:300],
        "event_type": str(pick(row, ALIASES["event_type"]) or "unclassified")[:160],
        "description": str(pick(row, ALIASES["description"]) or "")[:4000],
        "reference": str(pick(row, ALIASES["reference"]) or "")[:300],
        "source_row": row_number,
        "timestamp_parse_status": "parsed" if parse_time(timestamp) else "missing_or_unparsed",
    }


def load_rows(path: Path) -> tuple[list[dict], dict]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("A entrada deve ser um arquivo regular, não um link simbólico.")
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise ValueError(f"Arquivo excede o limite de {MAX_BYTES} bytes.")
    digest = sha256_bytes(data)
    suffix = path.suffix.lower()
    text = data.decode("utf-8-sig")
    if suffix == ".json":
        parsed = json.loads(text)
        rows = parsed if isinstance(parsed, list) else parsed.get("events", parsed.get("records")) if isinstance(parsed, dict) else None
        if not isinstance(rows, list):
            raise ValueError("JSON deve ser uma lista ou conter a lista 'events'/'records'.")
    elif suffix in (".csv", ".tsv"):
        delimiter = "\t" if suffix == ".tsv" else ","
        rows = list(csv.DictReader(text.splitlines(), delimiter=delimiter))
    elif suffix == ".jsonl":
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        raise ValueError("Formato não suportado. Use JSON, JSONL, CSV ou TSV exportado.")
    if len(rows) > MAX_ROWS:
        raise ValueError(f"Export excede o limite de {MAX_ROWS} registros.")
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("Cada registro importado precisa ser um objeto.")
    return rows, {"name": path.name, "size": len(data), "sha256": digest, "format": suffix[1:], "records": len(rows)}


def build_case(case_id: str, operator: str, input_paths: list[Path]) -> dict:
    evidence, events = [], []
    for path in input_paths:
        rows, metadata = load_rows(path)
        evidence.append(metadata)
        events.extend(normalize_row(row, path.name, number) for number, row in enumerate(rows, 1))
    events.sort(key=lambda event: (event["timestamp"] is None, event["timestamp"] or "", event["event_id"]))
    return {
        "schema": "aurion.casework",
        "version": 1,
        "case_id": case_id,
        "operator": operator,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "ingestion_mode": "read-only-export-normalization",
        "evidence": evidence,
        "timeline": events,
        "summary": {
            "evidence_files": len(evidence),
            "events": len(events),
            "events_with_timestamp": sum(event["timestamp"] is not None for event in events),
            "events_without_timestamp": sum(event["timestamp"] is None for event in events),
        },
        "limitations": [
            "Importa somente exportações JSON/JSONL/CSV/TSV; não abre UFDR ou formatos proprietários diretamente.",
            "Não extrai dados de dispositivos, não desbloqueia aparelhos e não valida a autenticidade do export.",
            "O hash comprova a identidade dos bytes recebidos nesta importação, não a origem nem a integridade anterior.",
            "Revise fuso horário, semântica dos campos e contexto antes de interpretar a linha do tempo.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path, help="Exportações autorizadas JSON, JSONL, CSV ou TSV.")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--operator", required=True)
    parser.add_argument("--output", "-o", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        case = build_case(args.case_id, args.operator, args.inputs)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(case, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        print(json.dumps({"case_id": args.case_id, **case["summary"], "output": str(args.output)}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        print(f"aurion-casework: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
