"""AURION Security Center: one-command, local, read-only diagnostic bundle.

The cloud dashboard is a static viewer. This collector runs on the device and
writes a JSON report locally; it never uploads the report or sends telemetry.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aurion_device_health import inspect_android, inspect_linux
from aurion_endpoint_scan import scan_endpoint
from aurion_full_scan import MAX_FILES, run_full_scan
from aurion_hardware_health import build_report, inspect_smart

SCHEMA = "aurion.security-center.bundle.v1"
DEFAULT_MAX_FILES = 500


def build_bundle(
    roots: list[Path] | None = None,
    *,
    include_android: bool = False,
    include_smart: bool = False,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Collect one bounded snapshot; all device access stays local."""
    if platform.system() != "Linux":
        raise RuntimeError(
            "Esta versão coleta o computador Linux. Para Windows/macOS será necessário um agente nativo próprio."
        )
    if not 1 <= max_files <= MAX_FILES:
        raise ValueError(f"max_files deve ficar entre 1 e {MAX_FILES}.")

    endpoint = scan_endpoint()
    hardware = build_report()
    battery = inspect_linux()
    full_scan = None
    if roots:
        full_scan = run_full_scan(roots, workers=1, max_files=max_files)

    if include_smart:
        device_names = [
            item.get("name")
            for item in hardware.get("storage", {}).get("block_devices", [])
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        ]
        smart = inspect_smart(device_names)
        hardware["smart"] = smart
        by_name = {item.get("device"): item for item in smart}
        for device in hardware.get("storage", {}).get("block_devices", []):
            if isinstance(device, dict):
                device["smart_status"] = by_name.get(device.get("name"), {}).get(
                    "status", "not_checked"
                )

    android: dict[str, Any] = {
        "requested": include_android,
        "status": "not_requested",
        "report": None,
    }
    warnings: list[str] = []
    if include_android:
        try:
            android["report"] = inspect_android()
            android["status"] = "collected"
        except Exception as error:
            android["status"] = "unavailable"
            android["reason"] = type(error).__name__
            warnings.append(
                "A leitura Android não foi concluída. Verifique cabo, depuração USB e autorização no telefone."
            )

    summary = {
        "files_scanned": (
            full_scan.get("summary", {}).get("files_scanned", 0)
            if isinstance(full_scan, dict)
            else 0
        ),
        "file_findings": (
            full_scan.get("summary", {}).get("files_with_findings", 0)
            if isinstance(full_scan, dict)
            else 0
        ),
        "processes_observed": endpoint.get("metrics", {}).get("process_count", 0),
        "listening_tcp": endpoint.get("metrics", {}).get("listening_tcp_count", 0),
        "ram_used_percent": hardware.get("memory", {}).get("used_percent"),
        "max_temperature_c": max(
            (
                row.get("temperature_c")
                for row in hardware.get("thermal_zones", [])
                if isinstance(row, dict) and isinstance(row.get("temperature_c"), (int, float))
            ),
            default=None,
        ),
        "battery_health": (
            battery.get("batteries", [{}])[0].get("health_assessment")
            if battery.get("batteries")
            else "unknown"
        ),
        "android_status": android["status"],
    }

    return {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": "LOCAL-SNAPSHOT",
        "read_only": True,
        "network_access": False,
        "upload_performed": False,
        "host": {
            "platform": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "summary": summary,
        "reports": {
            "endpoint": endpoint,
            "hardware": hardware,
            "battery": battery,
            "full_scan": full_scan,
            "android": android,
        },
        "collection": {
            "file_scan_requested": bool(roots),
            "file_scan_roots": [str(path.expanduser()) for path in (roots or [])],
            "max_files": max_files if roots else 0,
            "smart_requested": include_smart,
            "android_requested": include_android,
            "guardian_monitoring_started": False,
            "automatic_repair_performed": False,
        },
        "intelligence": {
            "method": "deterministic_rules_and_heuristics",
            "generative_model_connected": False,
            "risk_scores_are_probabilities": False,
            "note": "Achados são pistas para revisão humana; não são prova de malware.",
        },
        "warnings": warnings,
        "limitations": [
            "O relatório é um snapshot; não mantém proteção em tempo real sozinho.",
            "Full Scan examina somente pastas/arquivos informados explicitamente e respeita o limite de arquivos.",
            "Processos são inventariados por metadados; a RAM privada dos processos não é despejada nem analisada byte a byte.",
            "SMART só é consultado com --smart e depende de smartctl, permissões e suporte do controlador.",
            "Android usa ADB autorizado e consulta somente dumpsys battery nesta coleta; não lê arquivos privados nem inspeciona apps.",
            "Windows e macOS ainda precisam de agentes nativos específicos.",
            "A central hospedada é estática: não executa scanners remotamente nem recebe relatórios automaticamente.",
            "Não remove arquivos, encerra processos, bloqueia portas, altera configurações nem instala pacotes.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AURION Security Center: snapshot integrado local para o painel web."
    )
    parser.add_argument(
        "--root", action="append", type=Path,
        help="Pasta/arquivo autorizado para Full Scan. Pode ser repetido; sem --root, não há varredura de arquivos.",
    )
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--android", action="store_true",
                        help="Consultar bateria de um único Android autorizado via ADB.")
    parser.add_argument("--smart", action="store_true",
                        help="Consultar SMART em modo leitura; smartctl pode precisar de privilégios.")
    parser.add_argument("--output", type=Path, required=True,
                        help="Novo JSON local; não sobrescreve relatórios existentes.")
    args = parser.parse_args(argv)

    try:
        report = build_bundle(
            args.root,
            include_android=args.android,
            include_smart=args.smart,
            max_files=args.max_files,
        )
        with args.output.expanduser().open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"Falha no AURION Security Center: {error}\n")

    print(json.dumps({
        "output": args.output.name,
        "schema": report["schema"],
        "summary": report["summary"],
        "read_only": report["read_only"],
        "upload_performed": report["upload_performed"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
