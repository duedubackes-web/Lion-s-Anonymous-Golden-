"""AURION File Scanner: offline, read-only malware triage for Linux.

Never executes scanned content, follows symlinks, deletes files, or sends data
over the network. Heuristic findings are leads for review, not malware verdicts.
Optional YARA support requires yara-python and operator-supplied trusted rules.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.file-scan.v1"
MAX_FILES = 100_000
MAX_FILE_BYTES = 50 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".so", ".bin", ".elf", ".run", ".appimage"}
SCRIPT_SUFFIXES = {".sh", ".bash", ".py", ".pl", ".rb", ".js"}
DOUBLE_EXTENSIONS = {".pdf.exe", ".jpg.exe", ".png.exe", ".doc.exe", ".docx.exe", ".txt.exe", ".pdf.scr"}
MAGIC = ((b"\x7fELF", "ELF"), (b"MZ", "PE_or_DOS"), (b"#!", "script"),
         (b"PK\x03\x04", "ZIP"), (b"%PDF-", "PDF"), (b"\x89PNG\r\n\x1a\n", "PNG"),
         (b"\xff\xd8\xff", "JPEG"), (b"SQLite format 3\x00", "SQLite"))


def _sha256(path: Path) -> tuple[str, int, bytes]:
    digest = hashlib.sha256()
    total = 0
    sample = bytearray()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
            if len(sample) < 65536:
                sample.extend(chunk[:65536 - len(sample)])
            if EICAR in chunk or (len(sample) and EICAR in sample[-128:] + chunk):
                # Detection is repeated on the bounded sample below and by streaming
                # overlap in the caller; this branch intentionally does not store data.
                pass
    return digest.hexdigest(), total, bytes(sample)


def _entropy(data: bytes) -> float | None:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((n / length) * math.log2(n / length) for n in counts.values()), 3)


def _magic(data: bytes) -> str:
    for signature, label in MAGIC:
        if data.startswith(signature):
            return label
    return "unknown"


def _load_yara(rule_path: Path | None):
    if rule_path is None:
        return None, "YARA não configurado; análise heurística básica."
    try:
        import yara  # type: ignore
    except ImportError:
        return None, "yara-python não instalado; regras YARA ignoradas."
    try:
        files = sorted(p for p in rule_path.rglob("*") if p.is_file() and p.suffix.lower() in {".yar", ".yara"})
        if not files:
            return None, "Nenhum arquivo .yar/.yara encontrado."
        return yara.compile(filepaths={f"rule_{i}": str(p) for i, p in enumerate(files)}), None
    except Exception as error:
        return None, f"Falha ao compilar regras YARA: {type(error).__name__}: {str(error)[:200]}"


def _hash_blocklist(path: Path | None) -> set[str]:
    if path is None:
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "aurion.sha256-blocklist.v1" or not isinstance(data.get("sha256"), list):
        raise ValueError("Blocklist inválida; esperado schema aurion.sha256-blocklist.v1.")
    hashes = set()
    for value in data["sha256"]:
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
            raise ValueError("Blocklist contém hash SHA-256 inválido.")
        hashes.add(value.lower())
    return hashes


def scan_file(path: Path, yara_rules=None, blocked_hashes: set[str] | None = None) -> dict[str, Any]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or path.is_symlink():
        raise ValueError("Não é arquivo regular sem link simbólico.")
    if info.st_size > MAX_FILE_BYTES:
        return {"path": str(path), "status": "skipped_size_limit", "size_bytes": info.st_size, "findings": []}
    digest = hashlib.sha256()
    total = 0
    sample = bytearray()
    yara_data = bytearray() if yara_rules is not None else None
    eicar_found = False
    overlap = b""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("Arquivo mudou durante a abertura; ignorado por segurança.")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            while True:
                chunk = stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_FILE_BYTES:
                    return {"path": str(path), "status": "skipped_size_limit", "size_bytes": total, "findings": []}
                digest.update(chunk)
                if len(sample) < 65536:
                    sample.extend(chunk[:65536 - len(sample)])
                if yara_data is not None:
                    yara_data.extend(chunk)
                if EICAR in overlap + chunk:
                    eicar_found = True
                overlap = (overlap + chunk)[-len(EICAR):]
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    sha = digest.hexdigest()
    head = bytes(sample[:4096])
    kind = _magic(head)
    suffix = path.suffix.lower()
    findings = []
    def add(rule, severity, title, evidence, recommendation):
        findings.append({"rule_id": rule, "severity": severity, "title": title,
                         "evidence": evidence, "recommendation": recommendation,
                         "status": "review_required"})
    if eicar_found:
        add("AUR-EICAR-001", "test", "Arquivo de teste EICAR detectado",
            "Sequência de teste antivírus padrão encontrada; não é malware real.",
            "Usar apenas para validar o scanner e remover a amostra de teste manualmente.")
    if blocked_hashes and sha in blocked_hashes:
        add("AUR-HASH-001", "critical", "SHA-256 consta na blocklist local",
            "Correspondência exata com a lista local fornecida pelo operador.",
            "Isolar o dispositivo de rede se houver suspeita e encaminhar para análise especializada; não executar o arquivo.")
    if suffix in EXECUTABLE_SUFFIXES and kind == "unknown":
        add("AUR-FMT-001", "low", "Extensão executável sem cabeçalho reconhecido",
            f"Extensão {suffix} não corresponde a cabeçalho ELF/PE conhecido.",
            "Verificar origem, assinatura e pacote de instalação.")
    if suffix in {".jpg", ".jpeg", ".png", ".pdf", ".txt", ".doc", ".docx"} and kind in {"ELF", "PE_or_DOS"}:
        add("AUR-FMT-002", "high", "Possível extensão disfarçada",
            f"Extensão {suffix} mas assinatura inicial parece {kind}.",
            "Não abrir; verificar origem e assinatura digital.")
    if path.name.lower().endswith(tuple(DOUBLE_EXTENSIONS)):
        add("AUR-NAME-001", "medium", "Dupla extensão frequentemente usada para disfarce",
            "Nome termina com combinação como .pdf.exe ou .jpg.exe.",
            "Confirmar extensão real e origem antes de abrir.")
    entropy = _entropy(bytes(sample))
    if entropy is not None and entropy >= 7.65 and total >= 4096:
        add("AUR-ENT-001", "info", "Alta entropia no início do arquivo",
            f"Entropia amostral {entropy}; pode indicar compressão, criptografia ou empacotamento.",
            "Correlacionar com origem, assinatura e outros indicadores; entropia isolada não prova malware.")
    yara_names = []
    if yara_rules is not None:
        try:
            matches = yara_rules.match(data=bytes(yara_data or b""), timeout=5)
            for match in matches:
                yara_names.append(str(match.rule)[:200])
            for name in yara_names:
                add("AUR-YARA-001", "high", "Regra YARA correspondente",
                    f"Regra local: {name}.",
                    "Revisar regra, metadados e contexto antes de classificar ou conter.")
        except Exception as error:
            add("AUR-YARA-ERR", "low", "Falha ao avaliar regra YARA",
                f"{type(error).__name__}: {str(error)[:160]}",
                "Revisar a regra e repetir em ambiente de teste.")
    return {
        "path": str(path), "status": "scanned", "size_bytes": total,
        "sha256": sha, "file_type_hint": kind, "extension": suffix,
        "entropy_sample": entropy, "yara_matches": yara_names,
        "findings": findings,
    }


def scan_path(target: Path, rules: Path | None = None, blocklist: Path | None = None) -> dict[str, Any]:
    target = target.expanduser()
    if not target.exists() or target.is_symlink():
        raise ValueError("Alvo não existe ou é link simbólico.")
    yara_rules, yara_warning = _load_yara(rules)
    blocked = _hash_blocklist(blocklist)
    results = []
    skipped = Counter()
    if target.is_file():
        paths = [target]
    elif target.is_dir():
        paths = []
        for base, dirs, files in os.walk(target, followlinks=False):
            base_path = Path(base)
            dirs[:] = [d for d in dirs if not (base_path / d).is_symlink()]
            for name in files:
                item = base_path / name
                if item.is_symlink():
                    skipped["symlink"] += 1
                    continue
                paths.append(item)
                if len(paths) >= MAX_FILES:
                    break
            if len(paths) >= MAX_FILES:
                break
    else:
        raise ValueError("Alvo precisa ser arquivo regular ou diretório.")
    started = time.monotonic()
    for item in paths:
        try:
            results.append(scan_file(item, yara_rules, blocked))
        except PermissionError:
            skipped["permission_denied"] += 1
        except (OSError, ValueError):
            skipped["unreadable_or_changed"] += 1
    findings = [finding for result in results for finding in result.get("findings", [])]
    counts = Counter(item["severity"] for item in findings)
    return {
        "schema": SCHEMA, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "target": str(target.resolve()), "mode": "read_only_offline",
        "summary": {"files_scanned": sum(x["status"] == "scanned" for x in results),
                    "files_skipped_size": sum(x["status"] == "skipped_size_limit" for x in results),
                    "findings": len(findings), "critical": counts["critical"], "high": counts["high"],
                    "medium": counts["medium"], "low": counts["low"], "info": counts["info"],
                    "test_indicators": counts["test"], "skipped": dict(skipped),
                    "duration_seconds": round(time.monotonic() - started, 3)},
        "yara_status": yara_warning or ("Regras YARA locais compiladas." if yara_rules else "YARA indisponível."),
        "results": results,
        "disclaimer": "Triagem estática local. Heurísticas podem gerar falsos positivos e não detectam todo malware, rootkits ou ameaças em memória. Ausência de achados não garante segurança.",
        "actions_executed": 0, "network_requests": 0,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Scanner offline AURION para arquivos e diretórios Linux.")
    parser.add_argument("target", type=Path)
    parser.add_argument("--rules", type=Path, help="Diretório de regras YARA confiáveis.")
    parser.add_argument("--blocklist", type=Path, help="JSON local com hashes SHA-256 conhecidos.")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = scan_path(args.target, args.rules, args.blocklist)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.exit(1, f"Falha no scanner AURION: {error}\n")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
