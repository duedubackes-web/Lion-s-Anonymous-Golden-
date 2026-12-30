"""Conservative collection-coverage assessment for Lions Sentinel reports.

Coverage describes what the collector could observe, not whether a host is safe.
This module is offline, read-only, and never changes the input report.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_SAMPLES = 2000

_LIMIT_FLAGS = (
    "process_limit_reached",
    "fd_limit_reached",
    "tcp_limit_reached",
)
_INACCESSIBLE_COUNTERS = (
    "process_entries_inaccessible",
    "process_fd_directories_inaccessible",
    "tcp_table_files_inaccessible",
)


def assess_sample(sample: dict[str, Any]) -> dict[str, Any]:
    """Classify one Sentinel sample without interpreting missing data as clean."""
    metrics = sample.get("collection_metrics")
    if not isinstance(metrics, dict):
        return {
            "status": "unknown",
            "reasons": ["Métricas de coleta ausentes ou inválidas."],
            "complete": False,
        }

    reasons: list[str] = []
    for key in _LIMIT_FLAGS:
        if metrics.get(key) is True:
            reasons.append(f"Limite de coleta atingido: {key}.")
    for key in _INACCESSIBLE_COUNTERS:
        value = metrics.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            reasons.append(f"Contador ausente ou inválido: {key}.")
        elif value:
            reasons.append(f"Leituras inacessíveis em {key}: {value}.")

    required_counts = (
        "processes_collected",
        "process_entries_examined",
        "tcp_entries_examined",
    )
    for key in required_counts:
        value = metrics.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            reasons.append(f"Contador ausente ou inválido: {key}.")

    if reasons:
        return {"status": "partial", "reasons": reasons, "complete": False}
    return {
        "status": "observed",
        "reasons": ["Nenhuma limitação declarada nas métricas disponíveis."],
        "complete": True,
    }


def assess_report(report: dict[str, Any]) -> dict[str, Any]:
    """Summarize per-sample coverage; never infer that no threats exist."""
    samples = report.get("samples")
    if not isinstance(samples, list) or not samples or len(samples) > MAX_SAMPLES:
        raise ValueError("O relatório deve conter entre 1 e 2000 amostras.")

    assessments = [
        assess_sample(sample if isinstance(sample, dict) else {})
        for sample in samples
    ]
    partial = sum(item["status"] == "partial" for item in assessments)
    unknown = sum(item["status"] == "unknown" for item in assessments)
    observed = len(assessments) - partial - unknown
    status = "partial" if partial else ("unknown" if unknown else "observed")
    return {
        "schema": "lions.sentinel.coverage.v1",
        "status": status,
        "samples_total": len(assessments),
        "samples_observed": observed,
        "samples_partial": partial,
        "samples_unknown": unknown,
        "sample_assessments": assessments,
        "interpretation": (
            "Cobertura observacional não comprova ausência de ameaças. "
            "Amostragem, permissões e eventos breves podem ocultar atividade."
        ),
        "read_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Avalia a cobertura declarada de um relatório Lions Sentinel."
    )
    parser.add_argument("report", type=Path, help="JSON criado pelo aurion_sentinel.py")
    parser.add_argument("--output", type=Path, help="Arquivo JSON de saída (não sobrescreve).")
    args = parser.parse_args(argv)
    try:
        if args.report.stat().st_size > MAX_REPORT_BYTES:
            parser.error("Relatório excede o limite de 8 MiB.")
        with args.report.open("r", encoding="utf-8") as stream:
            report = json.load(stream)
        if not isinstance(report, dict):
            parser.error("A raiz do relatório deve ser um objeto JSON.")
        result = assess_report(report)
        rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(rendered)
        else:
            print(rendered, end="")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        parser.exit(2, f"Falha na avaliação: {type(error).__name__}: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
