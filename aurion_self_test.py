"""AURION local self-test: verify scanner and endpoint inventory safely.

Creates a tiny synthetic file in a temporary directory, checks one expected
heuristic, and takes a read-only endpoint snapshot. No real user files are read.
"""
from __future__ import annotations

import argparse
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aurion_endpoint_scan import scan_endpoint
from aurion_file_scanner import scan_file

SCHEMA = "aurion.self-test.v1"


def run_self_test() -> dict[str, Any]:
    checks = []
    with tempfile.TemporaryDirectory(prefix="aurion-self-test-") as temporary:
        sample = Path(temporary) / "synthetic-document.pdf"
        sample.write_bytes(b"\\x7fELF" + b"AURION-SYNTHETIC-TEST" * 8)
        result = scan_file(sample)
        rule_ids = {item.get("rule_id") for item in result.get("findings", [])}
        checks.append({
            "id": "file_scanner_detects_synthetic_mismatch",
            "passed": result.get("status") == "scanned" and "AUR-FMT-002" in rule_ids,
            "detail": "Arquivo sintético ELF com extensão PDF; nenhum executável foi iniciado.",
        })

    endpoint = scan_endpoint()
    metrics = endpoint.get("metrics", {})
    checks.append({
        "id": "endpoint_inventory_returns_process_metric",
        "passed": isinstance(metrics.get("process_count"), int) and metrics["process_count"] >= 0,
        "detail": "Inventário pontual somente leitura; nenhum processo foi alterado.",
    })
    checks.append({
        "id": "endpoint_inventory_is_read_only",
        "passed": endpoint.get("read_only") is True,
        "detail": "O sensor declarou explicitamente o modo somente leitura.",
    })

    passed = sum(bool(item["passed"]) for item in checks)
    return {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "passed" if passed == len(checks) else "needs_attention",
        "summary": {"checks": len(checks), "passed": passed, "failed": len(checks) - passed},
        "checks": checks,
        "safety": {
            "real_user_files_scanned": 0,
            "network_requests": 0,
            "processes_modified": 0,
            "files_deleted": 0,
            "temporary_test_files_removed": True,
        },
        "limitations": [
            "Self-test valida somente os caminhos exercitados; não prova ausência de malware.",
            "Não substitui a suíte de testes, YARA, assinaturas atualizadas ou EDR.",
            "O inventário de endpoint é um snapshot e depende das permissões do usuário.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Autoteste local seguro do AURION.")
    parser.add_argument("--output", type=Path, help="Novo arquivo JSON; nunca sobrescreve.")
    args = parser.parse_args(argv)
    report = run_self_test()
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\\n"
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(payload)
        except OSError as error:
            parser.exit(1, f"Não foi possível criar o relatório: {error}\\n")
    else:
        print(payload, end="")
    return 0 if report["status"] == "passed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
