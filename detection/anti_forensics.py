"""Heurísticas conservadoras para triagem de possíveis sinais anti-forenses.

Este módulo analisa metadados já adquiridos pelo investigador. Ele não acessa
discos brutos, não recupera arquivos apagados e não determina intenção.
"""
from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any


def _finite_timestamp(value: Any) -> float | None:
    """Return a finite epoch timestamp, or None for missing/invalid values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    result = float(value)
    return result if math.isfinite(result) else None


def detect_timestamp_order(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Flag mtime < ctime as a low-severity review indicator.

    The meaning of ctime differs by operating system and filesystem. On Unix-like
    systems it normally means inode/status-change time, not file creation time.
    """
    findings: list[dict[str, Any]] = []
    for index, record in enumerate(records, 1):
        if not isinstance(record, Mapping):
            continue
        mtime = _finite_timestamp(record.get("mtime"))
        ctime = _finite_timestamp(record.get("ctime"))
        if mtime is None or ctime is None or mtime >= ctime:
            continue

        locator = record.get("path") or record.get("record_id") or f"record-{index}"
        findings.append({
            "record_id": str(locator),
            "indicator": "mtime_before_ctime",
            "severity": "low",
            "mtime": mtime,
            "ctime": ctime,
            "delta_seconds": round(ctime - mtime, 6),
            "interpretation": (
                "A ordem temporal merece revisão; cópia de arquivos, extração, "
                "restauração ou alteração legítima de metadados também podem "
                "produzir esse padrão."
            ),
        })
    return findings


def detect_unallocated_references(
    records: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Flag an explicit conflict between an unallocated state and a reference.

    The allocation state must come from a separate, trusted filesystem parser.
    This function does not inspect or parse a filesystem free list itself.
    """
    findings: list[dict[str, Any]] = []
    for index, record in enumerate(records, 1):
        if not isinstance(record, Mapping):
            continue
        state = record.get("allocation_state")
        if not isinstance(state, str) or state.strip().casefold() not in {"free", "unallocated"}:
            continue
        if record.get("referenced") is not True:
            continue

        locator = record.get("path") or record.get("record_id") or f"record-{index}"
        findings.append({
            "record_id": str(locator),
            "indicator": "referenced_unallocated_record",
            "severity": "review",
            "allocation_state": state.strip().casefold(),
            "interpretation": (
                "O registro foi marcado como não alocado, mas também como referenciado. "
                "Confirme o formato da imagem, o parser e a proveniência antes de concluir."
            ),
        })
    return findings


def analyze_anti_forensics(records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Run conservative metadata checks over a supplied collection."""
    materialized = list(records)
    timestamp_findings = detect_timestamp_order(materialized)
    allocation_findings = detect_unallocated_references(materialized)
    findings = timestamp_findings + allocation_findings
    return {
        "records_received": len(materialized),
        "findings": findings,
        "summary": {
            "timestamp_order_indicators": len(timestamp_findings),
            "unallocated_reference_indicators": len(allocation_findings),
            "total_indicators": len(findings),
        },
        "limitations": [
            "Indicadores são heurísticas para revisão, não prova de adulteração ou intenção.",
            "ctime possui semântica dependente do sistema operacional e do sistema de arquivos.",
            "A ferramenta não lê discos brutos nem interpreta estruturas internas de sistemas de arquivos.",
            "Referências a blocos livres só são avaliadas quando fornecidas explicitamente por um parser externo.",
        ],
    }
