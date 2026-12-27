"""AURION Full Scan: bounded, local, read-only endpoint triage for Linux.

Scans explicitly selected directory trees with the existing static engine and
adds a RAM/process/filesystem snapshot. It never reads raw process memory,
executes samples, deletes files, kills processes, or changes system settings.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aurion_intelligence import MAX_FILE_BYTES, _load_yara, scan_file
from aurion_endpoint_scan import scan_endpoint

SCHEMA = "aurion.full_scan.v1"
MAX_FILES = 10000
SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".cache",
    ".ssh", ".gnupg", ".aws", ".azure", ".config",
    ".mozilla", ".thunderbird", ".pki", ".password-store",
    "keyrings", "credentials", "Login Data",
}
SKIP_MOUNTS = ("/proc", "/sys", "/dev", "/run")
SENSITIVE_NAMES = {
    ".bash_history", ".zsh_history", ".python_history", ".lesshst",
    ".netrc", ".npmrc", ".pypirc", ".git-credentials",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials", "credentials.json", "token", "tokens.json",
    "secrets.json", "Login Data", "Cookies", "Web Data",
}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".kdbx"}


def discover_files(roots: list[Path], max_files: int = MAX_FILES) -> tuple[list[Path], list[str]]:
    """Walk only operator-selected roots; do not follow symlinks or pseudo filesystems."""
    found: list[Path] = []
    warnings: list[str] = []
    sensitive_skipped = 0

    def is_sensitive(path: Path) -> bool:
        nonlocal sensitive_skipped
        name = path.name
        lower = name.lower()
        if name in SENSITIVE_NAMES or path.suffix.lower() in SENSITIVE_SUFFIXES:
            sensitive_skipped += 1
            return True
        if lower == ".env" or lower.startswith(".env.") or lower.endswith(".env"):
            sensitive_skipped += 1
            return True
        return False
    for root in roots:
        try:
            info = root.lstat()
            if stat.S_ISLNK(info.st_mode):
                warnings.append("Raiz simbólica ignorada: " + str(root))
                continue
            if root.is_file():
                if not is_sensitive(root):
                    found.append(root)
                continue
            if not root.is_dir():
                warnings.append("Raiz não é arquivo/pasta regular: " + str(root))
                continue
            for current, dirs, files in os.walk(root, followlinks=False):
                current_path = Path(current)
                dirs[:] = sorted(
                    d for d in dirs
                    if d not in SKIP_DIRS
                    and not d.startswith(".")  # hidden app/config stores are excluded by default
                    and not (current_path / d).is_symlink()
                    and not str(current_path / d).startswith(SKIP_MOUNTS)
                )
                for name in sorted(files):
                    path = current_path / name
                    try:
                        mode = path.lstat().st_mode
                    except OSError:
                        continue
                    if stat.S_ISREG(mode) and not stat.S_ISLNK(mode):
                        if is_sensitive(path):
                            continue
                        found.append(path)
                        if len(found) >= max_files:
                            warnings.append("Limite de arquivos atingido; varredura parcial.")
                            return found, warnings
        except OSError as error:
            warnings.append(f"Raiz inacessível ({type(error).__name__}): {root}")
    # Deduplicate overlapping roots without resolving symlinks.
    unique = {str(path): path for path in found}
    if sensitive_skipped:
        warnings.append(
            f"{sensitive_skipped} arquivo(s) com nome/extensão sensível foram excluídos da análise."
        )
    return [unique[key] for key in sorted(unique)], warnings


def run_full_scan(roots: list[Path], rules_path: str | None = None,
                  workers: int = 4, max_files: int = MAX_FILES) -> dict[str, Any]:
    files, warnings = discover_files(roots, max_files=max_files)
    rules, yara_warning = _load_yara(rules_path)
    results = []
    # Sequential by default to keep memory and disk pressure predictable.
    for path in files:
        results.append(scan_file(path, rules=rules, max_bytes=MAX_FILE_BYTES))
    results.sort(key=lambda item: item.get("path", ""))
    endpoint = scan_endpoint()
    findings = [
        {"path": item.get("path"), "sha256": item.get("hashes", {}).get("sha256"),
         "risk_score": item.get("risk_score", 0), "risk_label": item.get("risk_label"),
         "finding_count": len(item.get("findings", [])),
         "findings": item.get("findings", [])}
        for item in results if item.get("findings")
    ]
    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "read_only_local",
        "engine": "AURION Full Scan",
        "roots": [str(path) for path in roots],
        "summary": {
            "files_discovered": len(files),
            "files_scanned": sum(x.get("status") == "scanned" for x in results),
            "files_skipped": sum(x.get("status") == "skipped" for x in results),
            "files_with_errors": sum(x.get("status") == "error" for x in results),
            "files_with_findings": len(findings),
            "processes_observed": endpoint["metrics"]["process_count"],
            "ram_total_bytes": endpoint["metrics"]["memory_bytes"]["total"],
            "ram_available_bytes": endpoint["metrics"]["memory_bytes"]["available"],
            "filesystems": endpoint["metrics"]["filesystems"],
        },
        "resource_snapshot": endpoint,
        "file_findings": findings,
        "file_results": results,
        "yara_status": yara_warning or "YARA carregado e executado.",
        "warnings": warnings,
        "limitations": [
            "A memória RAM é avaliada por métricas e metadados; memória privada de processos não é despejada nem examinada byte a byte.",
            "A varredura de arquivos é estática, limitada a arquivos de até 32 MiB e no máximo 10.000 arquivos.",
            "Não é proteção em tempo real, não remove malware e não substitui antivírus/EDR com assinaturas atualizadas.",
            "Heurísticas e regras YARA podem gerar falsos positivos; resultados exigem revisão humana.",
            "Históricos de shell, diretórios ocultos de configuração, cofres de credenciais, perfis de navegador e chaves privadas são excluídos por padrão.",
            "Nenhum arquivo é executado, removido, colocado em quarentena ou modificado."
        ],
        "recommended_action": "review_findings_and_preserve_originals"
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION: varredura local somente leitura.")
    parser.add_argument("roots", nargs="+", type=Path, help="Pastas/arquivos autorizados para examinar.")
    parser.add_argument("--rules", help="Arquivo YARA local revisado pelo operador.")
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--output", type=Path, help="Novo JSON; nunca sobrescreve.")
    args = parser.parse_args(argv)
    if not 1 <= args.max_files <= MAX_FILES:
        parser.error(f"--max-files deve estar entre 1 e {MAX_FILES}")
    report = run_full_scan(args.roots, args.rules, max_files=args.max_files)
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(payload)
        except OSError as error:
            parser.exit(1, f"Não foi possível criar relatório: {error}\n")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
