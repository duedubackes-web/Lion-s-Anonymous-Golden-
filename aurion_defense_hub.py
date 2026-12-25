"""AURION Defense Hub: one-command, read-only orchestration of local scanners.

The hub delegates file triage and endpoint inventory to the existing Full Scan
engine, then produces a normalized executive summary. It never executes samples,
deletes/quarantines files, kills processes, or uploads telemetry.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aurion_full_scan import MAX_FILES, run_full_scan

SCHEMA = "aurion.defense-hub.v1"


def engine_inventory() -> list[dict[str, Any]]:
    """Report capability availability without claiming that tools scanned anything."""
    import importlib.util

    return [
        {"engine": "AURION Intelligence Core", "available": True,
         "role": "triagem estática integrada ao Full Scan"},
        {"engine": "AURION Endpoint Inventory", "available": True,
         "role": "snapshot de processos, RAM, sockets LISTEN e sistemas de arquivos"},
        {"engine": "YARA", "available": importlib.util.find_spec("yara") is not None,
         "role": "regras locais; só executado quando --rules é informado"},
        {"engine": "ClamAV", "available": shutil.which("clamscan") is not None,
         "role": "scanner externo opcional; não é acionado automaticamente pelo Hub"},
        {"engine": "Android ADB", "available": shutil.which("adb") is not None,
         "role": "ponte opcional; requer aparelho autorizado e coleta separada"},
        {"engine": "SMART / smartctl", "available": shutil.which("smartctl") is not None,
         "role": "diagnóstico de armazenamento separado; não executado pelo Full Scan"},
    ]


def build_report(roots: list[Path], rules: str | None = None,
                 max_files: int = MAX_FILES) -> dict[str, Any]:
    """Run the existing integrated scanner and normalize its results."""
    scan = run_full_scan(roots, rules_path=rules, max_files=max_files)
    findings = scan.get("file_findings", [])
    severity_counts: Counter[str] = Counter()
    category_counts: Counter[str] = Counter()
    for item in findings:
        for finding in item.get("findings", []):
            severity_counts[str(finding.get("severity", "unknown"))] += 1
            category_counts[str(finding.get("category", "uncategorized"))] += 1

    summary = scan.get("summary", {})
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "product": "Lion's Anonymous Golden — AURION Defense Hub",
        "mode": "read_only_local",
        "status": "review_required" if findings or scan.get("warnings") else "completed_no_findings",
        "engines": engine_inventory(),
        "summary": {
            **summary,
            "files_with_findings": len(findings),
            "finding_count": sum(severity_counts.values()),
            "findings_by_severity": dict(sorted(severity_counts.items())),
            "findings_by_category": dict(sorted(category_counts.items())),
        },
        "scan": scan,
        "interpretation": [
            "Ausência de achados não prova que o dispositivo esteja livre de malware.",
            "Heurísticas e regras YARA podem gerar falsos positivos; valide contexto e procedência.",
            "Ferramentas listadas como disponíveis não foram necessariamente executadas.",
            "Nenhum arquivo foi executado, removido, colocado em quarentena ou enviado pela rede.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Lion's Anonymous Golden: central defensiva de varredura local.")
    parser.add_argument("roots", nargs="+", type=Path,
                        help="Arquivos/pastas autorizados para examinar.")
    parser.add_argument("--rules", help="Arquivo YARA local revisado pelo operador.")
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--output", type=Path,
                        help="Novo JSON de relatório; nunca sobrescreve.")
    args = parser.parse_args(argv)
    if not 1 <= args.max_files <= MAX_FILES:
        parser.error(f"--max-files deve estar entre 1 e {MAX_FILES}")
    try:
        report = build_report(args.roots, args.rules, args.max_files)
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(payload)
            print(f"Relatório salvo em: {args.output.resolve()}")
        else:
            sys.stdout.write(payload)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha na varredura: {type(error).__name__}: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
