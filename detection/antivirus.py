"""Local antivirus engine inventory and non-destructive ClamAV scanning."""
from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _version(command: str, timeout: int = 8) -> str | None:
    binary = shutil.which(command)
    if not binary:
        return None
    try:
        result = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "installed; version query failed"
    output = (result.stdout or result.stderr).strip()
    return output.splitlines()[0][:240] if output else "installed; version unavailable"


def engine_inventory() -> dict[str, Any]:
    """Report local tool availability without downloading rules or binaries."""
    engines = {
        "clamav": {"commands": ["clamscan"], "purpose": "signature-based malware scanning"},
        "yara_x": {"commands": ["yr", "yara-x"], "purpose": "pattern matching with YARA-X rules"},
        "yara_legacy": {"commands": ["yara"], "purpose": "legacy YARA rule scanning; compatibility only"},
        "mvt_android": {"commands": ["mvt-android"], "purpose": "consensual mobile forensic triage"},
        "sigma": {"commands": [], "purpose": "generic detection rules for log and SIEM pipelines"},
    }
    for key, item in engines.items():
        found = next((name for name in item["commands"] if shutil.which(name)), None)
        item["available"] = bool(found) if item["commands"] else False
        item["command"] = found
        item["version"] = _version(found) if found else None
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "inventory_only",
        "engines": engines,
        "limitations": [
            "Disponibilidade de um executável não confirma que suas assinaturas ou regras estejam atualizadas.",
            "Sigma é lógica de detecção para eventos e não um antivírus de arquivos.",
            "MVT é ferramenta de perícia móvel consensual, não limpador automático de Android.",
            "YARA/YARA-X precisam de regras confiáveis, revisão de licença e testes contra falsos positivos.",
        ],
    }


MAX_SCAN_FILES = 2000


def _count_regular_files(target: Path, maximum: int = MAX_SCAN_FILES) -> int:
    """Count regular files without following symlinks; refuse oversized folders."""
    if target.is_file():
        return 1
    count = 0
    for current, directories, filenames in os.walk(target, followlinks=False):
        directories[:] = [name for name in directories if not (Path(current) / name).is_symlink()]
        for name in filenames:
            candidate = Path(current) / name
            try:
                if candidate.is_symlink() or not candidate.is_file():
                    continue
            except OSError:
                continue
            count += 1
            if count > maximum:
                raise ValueError(f"A seleção excede o limite de {maximum} arquivos; escolha uma pasta menor.")
    return count


def scan_with_clamav(path: str | Path, timeout: int = 600) -> dict[str, Any]:
    """Scan one explicitly selected file/folder without deleting, quarantining or repairing it."""
    original = Path(path).expanduser()
    if original.is_symlink():
        raise ValueError("Não selecione um link simbólico; informe o arquivo ou diretório real.")
    target = original.resolve(strict=True)
    if not target.is_file() and not target.is_dir():
        raise ValueError("O caminho deve ser um arquivo ou diretório.")
    file_count = _count_regular_files(target)
    binary = shutil.which("clamscan")
    if not binary:
        raise RuntimeError("ClamAV (clamscan) não está instalado neste computador.")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ValueError("timeout must be between 1 and 3600 seconds")

    args = [
        binary,
        "--infected",
        "--no-summary",
        "--max-filesize=25M",
        "--max-scansize=100M",
        "--max-files=2000",
        "--max-recursion=10",
    ]
    if target.is_dir():
        args.append("--recursive")
    args.append(str(target))
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {
            "engine": "ClamAV",
            "status": "timeout",
            "target": str(target),
            "detections": [],
            "errors": ["A varredura excedeu o limite de tempo e foi interrompida."],
        }
    except OSError as error:
        raise RuntimeError(f"Não foi possível iniciar o ClamAV: {error}") from error

    output = (result.stdout or "").splitlines()
    detections = []
    for line in output:
        if line.rstrip().endswith(" FOUND"):
            detections.append(line[-1000:])
    errors = [line[-500:] for line in (result.stderr or "").splitlines() if line.strip()]
    if result.returncode == 0:
        status = "no_detection"
    elif result.returncode == 1:
        status = "detection_found"
    else:
        status = "scan_error"
        if not errors:
            errors.append(f"ClamAV encerrou com código {result.returncode}.")
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine": "ClamAV",
        "status": status,
        "target": str(target),
        "regular_files_selected": file_count,
        "return_code": result.returncode,
        "detections": detections,
        "errors": errors,
        "mode": "non_destructive",
        "limitations": [
            "Nenhum arquivo foi removido, colocado em quarentena ou modificado.",
            "O resultado depende da versão e da atualização das assinaturas locais.",
            "A seleção limita-se a 2.000 arquivos regulares; arquivos acima dos limites de tamanho e profundidade podem ser ignorados.",
            "Ausência de detecção não significa ausência garantida de malware.",
        ],
    }
