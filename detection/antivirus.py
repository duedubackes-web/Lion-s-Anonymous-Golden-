"""Local antivirus engine inventory and non-destructive ClamAV scanning."""
from __future__ import annotations

import json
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
        "yara_x": {"commands": ["yr"], "purpose": "pattern matching with YARA-X rules"},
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


MAX_YARA_RULE_FILES = 200
MAX_YARA_RULE_BYTES = 10 * 1024 * 1024


def _count_yara_rules(rules_path: Path) -> int:
    """Validate a local YARA-X source file or directory and cap its size."""
    allowed_suffixes = {".yar", ".yara"}
    files: list[Path] = []
    if rules_path.is_file():
        if rules_path.suffix.casefold() not in allowed_suffixes:
            raise ValueError("O arquivo de regras deve terminar em .yar ou .yara.")
        files = [rules_path]
    else:
        for current, directories, filenames in os.walk(rules_path, followlinks=False):
            directories[:] = [name for name in directories if not (Path(current) / name).is_symlink()]
            for name in filenames:
                candidate = Path(current) / name
                if candidate.is_symlink() or candidate.suffix.casefold() not in allowed_suffixes:
                    continue
                files.append(candidate)
                if len(files) > MAX_YARA_RULE_FILES:
                    raise ValueError(f"O conjunto excede {MAX_YARA_RULE_FILES} arquivos de regras.")
    if not files:
        raise ValueError("Nenhum arquivo .yar ou .yara foi encontrado.")
    total_bytes = 0
    for file in files:
        try:
            total_bytes += file.stat().st_size
        except OSError as error:
            raise ValueError(f"Não foi possível ler os metadados da regra {file.name}.") from error
    if total_bytes > MAX_YARA_RULE_BYTES:
        raise ValueError("O conjunto de regras excede 10 MiB.")
    return len(files)


def scan_with_yara_x(
    rules: str | Path,
    path: str | Path,
    timeout: int = 300,
    cpu_limit: int = 35,
    threads: int = 2,
) -> dict[str, Any]:
    """Run YARA-X against an explicitly selected target using local rules only."""
    rules_original = Path(rules).expanduser()
    target_original = Path(path).expanduser()
    if rules_original.is_symlink() or target_original.is_symlink():
        raise ValueError("Não selecione links simbólicos; informe caminhos reais.")
    rules_path = rules_original.resolve(strict=True)
    target = target_original.resolve(strict=True)
    if not rules_path.is_file() and not rules_path.is_dir():
        raise ValueError("O caminho de regras deve ser um arquivo ou diretório.")
    if not target.is_file() and not target.is_dir():
        raise ValueError("O caminho de destino deve ser um arquivo ou diretório.")
    rule_count = _count_yara_rules(rules_path)
    file_count = _count_regular_files(target)
    if file_count == 0:
        raise ValueError("A seleção não contém arquivos regulares para analisar.")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise ValueError("timeout must be between 1 and 3600 seconds")
    if isinstance(cpu_limit, bool) or not isinstance(cpu_limit, int) or not 1 <= cpu_limit <= 99:
        raise ValueError("cpu_limit must be between 1 and 99")
    if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 4:
        raise ValueError("threads must be between 1 and 4")

    binary = shutil.which("yr")
    if not binary:
        raise RuntimeError("YARA-X (yr) não está instalado neste computador.")

    args = [
        binary,
        "scan",
        "--output-format",
        "ndjson",
        "--cpu-limit",
        str(cpu_limit),
        "--threads",
        str(threads),
        "--timeout",
        str(timeout),
        "--skip-larger",
        str(25 * 1024 * 1024),
        "--no-mmap",
    ]
    if target.is_dir():
        args.append("--recursive=10")
    args.extend([str(rules_path), str(target)])

    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 10, check=False)
    except subprocess.TimeoutExpired:
        return {
            "engine": "YARA-X",
            "status": "timeout",
            "target": str(target),
            "detections": [],
            "errors": ["A varredura excedeu o limite de tempo e foi interrompida."],
            "mode": "non_destructive",
        }
    except OSError as error:
        raise RuntimeError(f"Não foi possível iniciar o YARA-X: {error}") from error

    detections: list[dict[str, Any]] = []
    parse_errors = 0
    for line in (result.stdout or "").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            parse_errors += 1
            continue
        if not isinstance(row, dict) or not isinstance(row.get("rules"), list):
            continue
        matched_rules = []
        for rule in row["rules"]:
            if not isinstance(rule, dict):
                continue
            identifier = rule.get("identifier")
            if isinstance(identifier, str) and identifier:
                matched_rules.append({
                    "identifier": identifier[:200],
                    "namespace": str(rule.get("namespace") or "")[:120],
                })
        if matched_rules:
            detections.append({
                "path": str(row.get("path") or "")[:1000],
                "rules": matched_rules[:100],
            })

    errors = [line[-500:] for line in (result.stderr or "").splitlines() if line.strip()]
    if parse_errors:
        errors.append(f"{parse_errors} linha(s) da saída NDJSON não puderam ser interpretadas.")
    if result.returncode != 0 or parse_errors:
        status = "scan_error"
        if not errors:
            errors.append(f"YARA-X encerrou com código {result.returncode}.")
    else:
        status = "detection_found" if detections else "no_detection"

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine": "YARA-X",
        "status": status,
        "target": str(target),
        "rules_path": str(rules_path),
        "rule_files_loaded": rule_count,
        "regular_files_selected": file_count,
        "return_code": result.returncode,
        "detections": detections,
        "errors": errors,
        "mode": "non_destructive",
        "limits": {
            "cpu_percent": cpu_limit,
            "threads": threads,
            "timeout_seconds": timeout,
            "max_target_files": MAX_SCAN_FILES,
            "max_file_size_bytes": 25 * 1024 * 1024,
            "max_rule_files": MAX_YARA_RULE_FILES,
            "max_rule_bytes": MAX_YARA_RULE_BYTES,
        },
        "limitations": [
            "YARA-X compara padrões definidos pelas regras; uma correspondência exige validação contextual.",
            "Regras locais podem conter falsos positivos e precisam de origem, autoria, licença e testes.",
            "Arquivos acima do limite de tamanho ou profundidade configurada podem não ser analisados.",
            "Ausência de correspondência não significa ausência garantida de malware.",
            "Nenhum arquivo foi removido, movido ou colocado em quarentena.",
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
