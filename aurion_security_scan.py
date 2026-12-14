#!/usr/bin/env python3
"""Aurion local-first host, Android, antivirus and maintenance diagnostics."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from detection.antivirus import engine_inventory, scan_with_clamav, scan_with_yara_x
from maintenance.cleanup import preview_cleanup, quarantine_from_plan, restore_quarantine
from scanners.android import scan_android
from scanners.cpu_optimizer import scan_cpu_performance, set_power_profile
from scanners.device_health import scan_device_health
from scanners.host_health import scan_host


def write_report(report: dict[str, Any], output: str | None) -> None:
    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if output:
        destination = Path(output).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(payload, encoding="utf-8")
        print(f"Relatório salvo em: {destination.resolve()}")
    else:
        print(payload, end="")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diagnóstico, proteção e manutenção local do Aurion.")
    commands = parser.add_subparsers(dest="command", required=True)

    host = commands.add_parser("host", help="CPU, memória, armazenamento e processos.")
    host.add_argument("--interval", type=float, default=0.2, help="janela de amostragem entre 0.05 e 2 segundos")
    host.add_argument("--output", help="arquivo JSON de saída")

    device_health = commands.add_parser(
        "device-health",
        help="saúde SMART de armazenamento e indicadores de bateria, somente leitura.",
    )
    device_health.add_argument("--output", help="arquivo JSON de saída")

    cpu = commands.add_parser("cpu", help="diagnóstico térmico, frequência e perfis de energia.")
    cpu_actions = cpu.add_subparsers(dest="cpu_action", required=True)
    cpu_scan = cpu_actions.add_parser("scan", help="diagnosticar CPU e temperatura sem alterações.")
    cpu_scan.add_argument("--interval", type=float, default=0.25)
    cpu_scan.add_argument("--output", help="arquivo JSON de saída")
    cpu_profile = cpu_actions.add_parser("profile", help="alterar perfil de energia suportado.")
    cpu_profile.add_argument("--set", required=True, choices=["balanced", "power-saver", "performance"])
    cpu_profile.add_argument("--confirm", action="store_true", help="confirma explicitamente a alteração do perfil")
    cpu_profile.add_argument("--output", help="arquivo JSON de saída")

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

    cleanup = commands.add_parser("cleanup", help="prévia, quarentena reversível e restauração de temporários.")
    cleanup_actions = cleanup.add_subparsers(dest="cleanup_action", required=True)
    preview = cleanup_actions.add_parser("preview", help="listar arquivos temporários antigos sem alterar nada.")
    preview.add_argument("--path", help="subdiretório opcional dentro do diretório temporário do usuário")
    preview.add_argument("--older-than-days", type=int, default=30)
    preview.add_argument("--output", default="aurion-cleanup-plan.json", help="arquivo local para gravar o plano")

    quarantine = cleanup_actions.add_parser("quarantine", help="mover arquivos do plano validado para quarentena reversível.")
    quarantine.add_argument("--plan", required=True, help="plano JSON criado por cleanup preview")
    quarantine.add_argument("--quarantine-dir", help="opcional; precisa estar no mesmo sistema de arquivos")
    quarantine.add_argument("--confirm", action="store_true", help="autoriza explicitamente mover os arquivos")
    quarantine.add_argument("--output", help="arquivo JSON de resultado")

    restore = cleanup_actions.add_parser("restore", help="restaurar arquivos de uma quarentena.")
    restore.add_argument("--quarantine-id", required=True, help="identificador retornado pela operação de quarentena")
    restore.add_argument("--quarantine-dir", help="diretório de quarentena personalizado, se utilizado")
    restore.add_argument("--confirm", action="store_true", help="autoriza explicitamente a restauração")
    restore.add_argument("--output", help="arquivo JSON de resultado")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "host":
            report = scan_host(args.interval)
        elif args.command == "device-health":
            report = scan_device_health()
        elif args.command == "cpu" and args.cpu_action == "scan":
            report = scan_cpu_performance(args.interval)
        elif args.command == "cpu" and args.cpu_action == "profile":
            report = set_power_profile(args.set, confirm=args.confirm)
        elif args.command == "android":
            report = scan_android(args.serial, args.timeout)
        elif args.command == "engines":
            report = engine_inventory()
        elif args.command == "clamav":
            report = scan_with_clamav(args.path, args.timeout)
        elif args.command == "yara-x":
            report = scan_with_yara_x(args.rules, args.path, args.timeout, args.cpu_limit, args.threads)
        elif args.command == "cleanup" and args.cleanup_action == "preview":
            report = preview_cleanup(args.path, args.older_than_days)
        elif args.command == "cleanup" and args.cleanup_action == "quarantine":
            report = quarantine_from_plan(args.plan, confirm=args.confirm, quarantine_dir=args.quarantine_dir)
        else:
            report = restore_quarantine(args.quarantine_id, confirm=args.confirm, quarantine_dir=args.quarantine_dir)
        write_report(report, args.output)
        return 1 if report.get("status") == "detection_found" else 0
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(2, f"Falha na análise: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
