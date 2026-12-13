#!/usr/bin/env python3
"""Aurion Scanner: read-only health, hygiene and security inventory.

No files are deleted, no settings are changed, and no remote host is contacted.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_FILES_PER_ROOT = 20000
OLD_DAYS = 7


def run_command(args: list[str], timeout: int = 8) -> str | None:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def memory_info() -> dict[str, Any]:
    if sys.platform.startswith("linux"):
        values: dict[str, int] = {}
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                key, raw = line.split(":", 1)
                if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                    values[key] = int(raw.strip().split()[0]) * 1024
            total = values.get("MemTotal")
            available = values.get("MemAvailable")
            if total:
                return {"total_bytes": total, "available_bytes": available,
                        "used_percent": round((1 - available / total) * 100, 1) if available else None,
                        "swap_total_bytes": values.get("SwapTotal"),
                        "swap_free_bytes": values.get("SwapFree")}
        except (OSError, ValueError, IndexError):
            pass
    try:
        import psutil  # optional dependency
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        return {"total_bytes": mem.total, "available_bytes": mem.available,
                "used_percent": mem.percent, "swap_total_bytes": swap.total,
                "swap_free_bytes": swap.free}
    except ImportError:
        return {"status": "indisponível neste sistema; instale psutil para métricas detalhadas"}


def candidate_roots() -> list[tuple[str, Path]]:
    roots: list[tuple[str, Path]] = [("temporários do sistema", Path(tempfile.gettempdir()))]
    home = Path.home()
    if sys.platform.startswith("win"):
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local"))
        roots.extend([("cache do usuário", local / "Temp"),
                      ("cache de miniaturas", local / "Microsoft/Windows/Explorer")])
    elif sys.platform == "darwin":
        roots.extend([("cache do usuário", home / "Library/Caches")])
    else:
        roots.extend([("cache do usuário", home / ".cache")])
    unique: dict[str, tuple[str, Path]] = {}
    for label, path in roots:
        try:
            resolved = path.expanduser().resolve()
            if resolved.exists() and resolved.is_dir():
                unique[str(resolved)] = (label, resolved)
        except OSError:
            continue
    return list(unique.values())


def inspect_cleanup_candidates() -> list[dict[str, Any]]:
    now = time.time()
    report = []
    for label, root in candidate_roots():
        scanned = old_count = old_bytes = 0
        errors = 0
        try:
            for current, dirs, files in os.walk(root, followlinks=False):
                dirs[:] = [d for d in dirs if not (Path(current) / d).is_symlink()]
                for name in files:
                    path = Path(current) / name
                    try:
                        if path.is_symlink():
                            continue
                        stat = path.stat()
                        scanned += 1
                        if now - stat.st_mtime >= OLD_DAYS * 86400:
                            old_count += 1
                            old_bytes += stat.st_size
                    except OSError:
                        errors += 1
                    if scanned >= MAX_FILES_PER_ROOT:
                        break
                if scanned >= MAX_FILES_PER_ROOT:
                    break
        except OSError:
            errors += 1
        report.append({"area": label, "path": str(root), "files_inspected": scanned,
                       "older_than_days": OLD_DAYS, "old_file_count": old_count,
                       "potential_bytes": old_bytes, "read_errors": errors,
                       "truncated": scanned >= MAX_FILES_PER_ROOT,
                       "action": "revisar; nenhuma exclusão foi realizada"})
    return report


def security_status() -> dict[str, Any]:
    system = platform.system()
    if system == "Windows":
        output = run_command(["powershell", "-NoProfile", "-Command",
                              "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | ConvertTo-Json"])
        if output:
            try:
                return {"provider": "Microsoft Defender", "details": json.loads(output)}
            except json.JSONDecodeError:
                pass
        return {"provider": "Microsoft Defender", "status": "não foi possível consultar; verifique manualmente"}
    if system == "Linux":
        scanner = shutil.which("clamscan")
        return {"provider": "ClamAV", "scanner_installed": bool(scanner),
                "scanner_path": scanner, "note": "A presença do scanner não confirma que as definições estejam atualizadas nem substitui uma varredura."}
    if system == "Darwin":
        return {"provider": "XProtect", "status": "verifique atualizações e proteção nas configurações do macOS"}
    return {"status": "sistema não reconhecido; verifique a proteção instalada"}


def network_diagnostics() -> dict[str, Any]:
    checks = []
    for host, port in [("1.1.1.1", 443), ("8.8.8.8", 443)]:
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=2):
                elapsed = (time.perf_counter() - start) * 1000
            checks.append({"endpoint": f"{host}:{port}", "tcp_connect_ms": round(elapsed, 1), "reachable": True})
        except OSError as exc:
            checks.append({"endpoint": f"{host}:{port}", "reachable": False, "detail": str(exc)})
    return {"checks": checks,
            "note": "Mede apenas conexão TCP até dois destinos; não mede velocidade contratada nem altera a internet."}


def android_diagnostics() -> dict[str, Any]:
    adb = shutil.which("adb")
    if not adb:
        return {"adb_available": False, "note": "Instale Android Platform Tools e autorize o aparelho por USB para inventário."}
    devices = run_command([adb, "devices", "-l"])
    rows = [line.strip() for line in (devices or "").splitlines()[1:] if line.strip()]
    return {"adb_available": True, "devices": rows,
            "note": "Inventário básico. O scanner não lê arquivos pessoais nem limpa dados de aplicativos."}


def build_report() -> dict[str, Any]:
    usage = shutil.disk_usage(Path.home())
    return {
        "product": "Aurion Scanner & Optimizer",
        "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "read-only",
        "device": {"hostname": socket.gethostname(), "system": platform.system(),
                   "release": platform.release(), "version": platform.version(),
                   "machine": platform.machine(), "python": platform.python_version()},
        "memory": memory_info(),
        "storage_home": {"path": str(Path.home()), "total_bytes": usage.total,
                         "used_bytes": usage.used, "free_bytes": usage.free},
        "cleanup_candidates": inspect_cleanup_candidates(),
        "security": security_status(),
        "network": network_diagnostics(),
        "android": android_diagnostics(),
        "limitations": [
            "Não substitui antivírus nem análise forense especializada.",
            "Não apaga arquivos, não encerra processos e não altera configurações.",
            "Não é possível limpar servidor remoto sem agente autorizado e credenciais próprias.",
            "Cache pode conter sessões ou dados importantes; revise antes de qualquer limpeza.",
            "Smartphones exigem permissões do sistema; limpeza de dados de apps deve ser feita pelo proprietário."
        ]
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Scanner local somente leitura do Aurion Cyber")
    parser.add_argument("--output", default="aurion-scan-report.json", help="arquivo JSON de relatório")
    args = parser.parse_args()
    report = build_report()
    output = Path(args.output).expanduser()
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Relatório salvo em: {output.resolve()}")
    print("Modo somente leitura: nenhum arquivo foi apagado ou configuração alterada.")
    print(f"Áreas temporárias inspecionadas: {len(report['cleanup_candidates'])}")
    print(f"Memória: {report['memory'].get('used_percent', 'não disponível')}% utilizada")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
