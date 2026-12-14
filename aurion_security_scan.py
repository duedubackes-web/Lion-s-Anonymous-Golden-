#!/usr/bin/env python3
"""Aurion local-first host, Android and antivirus diagnostics."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from detection.antivirus import engine_inventory, scan_with_clamav, scan_with_yara_x
from scanners.android import scan_android
from scanners.host_health import scan_host


def write_report(report: dict[str, Any], output: str | None) -> None:
    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if output:
        destination = Path(output).expanduser()
        destination.write_text(payload, encoding="utf-8")
        print(f"Relatório salvo em: {destination.resolve()}")
    else:
        print(payload, end="")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diagnóstico local somente leitura do Aurion.")
    commands = parser.add_subparsers(dest="command", required=True)

    host = commands.add_parser("host", help="CPU, memória, armazenamento e processos.")
    host.add_argument("--interval", type=float, default=0.2, help="janela de amostragem entre 0.05 e 2 segundos")
    host.add_argument("--output", help="arquivo JSON de saída")

    android = commands.add_parser("android", help="diagnóstico básico de aparelho Android autorizado via ADB.")
    android.add_argument("--serial", help="identificador exato retornado por adb devices")
    android.add_argument("--timeout", type=int, default=10)
    android.add_argument("--output", help="arquivo JSON de saída")

    engines = commands.add_parser("engines", help="inventário local de motores antivírus.")
    engines.add_argument("--output", help="arquivo JSON de saída")

    yara_x = commands.add_parser("yara-x", help="varredura YARA-X não destrutiva com regras locais revisadas.")
    yara_x.add_argument("--rules", required=True, help="arquivo .yar/.yara ou diretório de regras locais")
    yara_x.add_argument("--path", required=True, help="arquivo ou diretório explicitamente selecionado")
    yara_x.add_argument("--timeout", type=int, default=300)
    yara_x.add_argument("--cpu-limit", type=int, default=35)
    yara_x.add_argument("--threads", type=int, default=2)
    yara_x.add_argument("--output", help="arquivo JSON de saída")

    clamav = commands.add_parser("clamav", help="varredura ClamAV não destrutiva de caminho explicitamente escolhido.")
    clamav.add_argument("--path", required=True, help="arquivo ou diretório que você possui ou está autorizado a analisar")
    clamav.add_argument("--timeout", type=int, default=600)
    clamav.add_argument("--output", help="arquivo JSON de saída")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "host":
            report = scan_host(args.interval)
        elif args.command == "android":
            report = scan_android(args.serial, args.timeout)
        elif args.command == "engines":
            report = engine_inventory()
        elif args.command == "clamav":
            report = scan_with_clamav(args.path, args.timeout)
        else:
            report = scan_with_yara_x(args.rules, args.path, args.timeout, args.cpu_limit, args.threads)
        write_report(report, args.output)
        return 1 if report.get("status") == "detection_found" else 0
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(2, f"Falha na análise: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
