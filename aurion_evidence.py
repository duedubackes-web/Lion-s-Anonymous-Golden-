#!/usr/bin/env python3
"""Create and verify SHA-256 manifests for authorized digital evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

TOOL = "Aurion Forensics Evidence Manifest"
VERSION = 1
CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def collect_files(source: Path, output: Path | None = None) -> list[tuple[str, Path]]:
    if source.is_symlink():
        raise ValueError("A origem não pode ser um link simbólico.")
    if not source.exists():
        raise FileNotFoundError(f"Origem não encontrada: {source}")
    output_resolved = output.resolve() if output else None
    found: list[tuple[str, Path]] = []
    if source.is_file():
        if not _safe_regular_file(source):
            raise ValueError("A origem precisa ser um arquivo regular.")
        if output_resolved != source.resolve():
            found.append((source.name, source))
        return found
    if not source.is_dir():
        raise ValueError("A origem precisa ser um arquivo ou diretório.")
    for current, dirs, files in os.walk(source, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(name for name in dirs if not (base / name).is_symlink())
        for name in sorted(files):
            path = base / name
            if path.is_symlink() or not _safe_regular_file(path):
                continue
            if output_resolved is not None and path.resolve() == output_resolved:
                continue
            relative = path.relative_to(source).as_posix()
            found.append((relative, path))
    return found


def create_manifest(source: Path, output: Path | None = None, case_id: str = "") -> dict:
    entries = []
    for name, path in collect_files(source, output):
        entries.append({
            "name": name,
            "size": path.stat().st_size,
            "sha256": sha256_file(path),
        })
    return {
        "schema": "aurion.evidence-manifest",
        "version": VERSION,
        "algorithm": "SHA-256",
        "tool": TOOL,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "case_id": case_id,
        "source_type": "directory" if source.is_dir() else "file",
        "files": entries,
        "limitations": [
            "O manifesto registra integridade no momento da coleta; não prova autoria ou origem.",
            "O manifesto pode ser alterado. Preserve uma cópia assinada ou armazenada separadamente.",
            "Não substitui cadeia de custódia, autorização, aquisição forense ou bloqueador de escrita.",
        ],
    }


def _validate_manifest(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Manifesto deve ser um objeto JSON.")
    if data.get("schema") != "aurion.evidence-manifest" or data.get("version") != VERSION:
        raise ValueError("Esquema ou versão de manifesto incompatível.")
    if data.get("algorithm") != "SHA-256" or not isinstance(data.get("files"), list):
        raise ValueError("Manifesto sem algoritmo ou lista de arquivos válidos.")
    if len(data["files"]) > 100000:
        raise ValueError("Manifesto excede o limite de 100.000 entradas.")
    seen = set()
    for entry in data["files"]:
        if not isinstance(entry, dict):
            raise ValueError("Entrada inválida no manifesto.")
        name, size, digest = entry.get("name"), entry.get("size"), entry.get("sha256")
        if not isinstance(name, str) or not name or "\\" in name:
            raise ValueError("Nome de arquivo inválido no manifesto.")
        relative = PurePosixPath(name)
        if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
            raise ValueError("Caminho inseguro no manifesto.")
        if name in seen:
            raise ValueError("O manifesto contém caminhos duplicados.")
        seen.add(name)
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError("Tamanho inválido no manifesto.")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower()):
            raise ValueError("Hash SHA-256 inválido no manifesto.")
    return data


def verify_manifest(source: Path, manifest: dict) -> dict:
    _validate_manifest(manifest)
    if source.is_symlink() or not source.exists():
        raise ValueError("A origem não existe ou é um link simbólico.")
    expected = {entry["name"]: entry for entry in manifest["files"]}
    actual = dict(collect_files(source))
    results = []
    for name, entry in expected.items():
        path = actual.get(name)
        if path is None:
            results.append({"name": name, "status": "missing"})
            continue
        try:
            size = path.stat().st_size
            digest = sha256_file(path)
        except OSError as exc:
            results.append({"name": name, "status": "unreadable", "detail": str(exc)})
            continue
        status_name = "ok" if size == entry["size"] and digest == entry["sha256"] else "changed"
        results.append({"name": name, "status": status_name, "actual_size": size, "actual_sha256": digest})
    extras = sorted(set(actual) - set(expected))
    results.extend({"name": name, "status": "unlisted"} for name in extras)
    counts = {key: sum(item["status"] == key for item in results)
              for key in ("ok", "changed", "missing", "unreadable", "unlisted")}
    return {
        "tool": TOOL,
        "manifest_case_id": manifest.get("case_id", ""),
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "source": str(source),
        "counts": counts,
        "results": results,
        "integrity_passed": counts["changed"] == 0 and counts["missing"] == 0 and counts["unreadable"] == 0,
        "limitations": ["A conferência compara bytes e nomes; não autentica o manifesto nem a cadeia de custódia."],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="Gerar manifesto de arquivos locais.")
    create.add_argument("source", type=Path)
    create.add_argument("--output", "-o", type=Path, required=True)
    create.add_argument("--case-id", default="")
    create.add_argument("--force", action="store_true")
    verify = sub.add_parser("verify", help="Conferir arquivos contra um manifesto.")
    verify.add_argument("source", type=Path)
    verify.add_argument("--manifest", "-m", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            if args.output.exists() and not args.force:
                raise FileExistsError("O manifesto de saída já existe; use --force para substituí-lo.")
            manifest = create_manifest(args.source, args.output, args.case_id)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            temporary = args.output.with_name(args.output.name + ".tmp")
            temporary.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            temporary.replace(args.output)
            print(json.dumps({"created": str(args.output), "files": len(manifest["files"]), "case_id": args.case_id}, ensure_ascii=False))
            return 0
        manifest = _validate_manifest(json.loads(args.manifest.read_text(encoding="utf-8")))
        result = verify_manifest(args.source, manifest)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["integrity_passed"] and result["counts"]["unlisted"] == 0 else 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"aurion-forensics: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
