"""AURION Maintenance: conservative Linux cleanup and file-integrity safeguards.

Default operations are read-only. Cleanup plans are limited to old files under
the current user's ~/.cache tree. Applying a plan moves files into a recoverable
quarantine; it never permanently deletes files, follows symlinks, or touches
system directories. Protected-file manifests are explicit operator selections.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.maintenance.v1"
PLAN_SCHEMA = "aurion.cleanup-plan.v1"
MANIFEST_SCHEMA = "aurion.protected-files.v1"
MAX_FILES = 100_000
MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024
EXCLUDED_DIRS = {
    "google-chrome", "chromium", "mozilla", "firefox", "brave",
    "microsoft-edge", "steam", "lutris", "heroic", "wine",
    "keyrings", "gnupg", "password-store", "credentials",
    "huggingface", "torch", "ollama", "models",
}
DEFAULT_QUARANTINE = Path.home() / ".local" / "share" / "aurion-quarantine"


def _cache_root() -> Path:
    configured = os.environ.get("XDG_CACHE_HOME")
    return Path(configured).expanduser() if configured else Path.home() / ".cache"


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def memory_snapshot(proc_root: Path = Path("/proc")) -> dict[str, Any]:
    values: dict[str, int] = {}
    try:
        for line in (proc_root / "meminfo").read_text(encoding="utf-8").splitlines():
            key, _, raw = line.partition(":")
            parts = raw.split()
            if parts:
                try:
                    values[key] = int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
                except ValueError:
                    pass
    except OSError:
        pass
    processes = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            fields = {}
            for line in status.splitlines():
                key, _, value = line.partition(":")
                fields[key] = value.strip()
            rss = int(fields.get("VmRSS", "0 kB").split()[0]) * 1024
            if rss:
                processes.append({"pid": int(entry.name), "name": fields.get("Name", "unknown")[:100],
                                  "rss_bytes": rss})
        except (OSError, ValueError, IndexError):
            continue
    processes.sort(key=lambda item: item["rss_bytes"], reverse=True)
    total, available = values.get("MemTotal"), values.get("MemAvailable")
    return {
        "total_bytes": total, "available_bytes": available,
        "used_percent": round((total - available) / total * 100, 1) if total and available is not None else None,
        "top_processes": processes[:10],
        "note": "Linux usa RAM livre como cache. Não foi executada limpeza artificial de RAM nem escrita em /proc/sys/vm/drop_caches.",
    }


def inspect_system() -> dict[str, Any]:
    root = Path.home()
    usage = shutil.disk_usage(root)
    return {
        "schema": SCHEMA, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "disk": {"home": str(root), "total_bytes": usage.total, "used_bytes": usage.used,
                 "free_bytes": usage.free, "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else 0},
        "memory": memory_snapshot(),
        "cleanup_policy": "read_only_inspection; no files changed",
    }


def build_cleanup_plan(days: int = 30, cache_root: Path | None = None,
                       now: float | None = None) -> dict[str, Any]:
    if days < 7 or days > 3650:
        raise ValueError("A idade mínima é 7 dias e a máxima é 3650 dias.")
    root = (cache_root or _cache_root()).expanduser().resolve()
    if not root.exists() or not root.is_dir() or root == Path("/"):
        raise ValueError("Diretório de cache não existe ou não é seguro.")
    current_uid = os.getuid() if hasattr(os, "getuid") else None
    cutoff = (time.time() if now is None else now) - days * 86400
    candidates = []
    skipped = {"symlink": 0, "ownership": 0, "protected_area": 0, "too_large": 0, "errors": 0}
    for base, dirs, files in os.walk(root, topdown=True, followlinks=False):
        base_path = Path(base)
        kept_dirs = []
        for name in dirs:
            child = base_path / name
            try:
                if child.is_symlink() or name.lower() in EXCLUDED_DIRS:
                    skipped["protected_area"] += 1
                else:
                    kept_dirs.append(name)
            except OSError:
                skipped["errors"] += 1
        dirs[:] = kept_dirs
        for name in files:
            path = base_path / name
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    skipped["symlink"] += 1
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if current_uid is not None and info.st_uid != current_uid:
                    skipped["ownership"] += 1
                    continue
                if info.st_size > MAX_FILE_BYTES:
                    skipped["too_large"] += 1
                    continue
                if info.st_mtime > cutoff or info.st_nlink > 1:
                    continue
                resolved = path.resolve(strict=True)
                if not _inside(resolved, root):
                    skipped["protected_area"] += 1
                    continue
                candidates.append({
                    "path": str(resolved), "size_bytes": info.st_size,
                    "mtime": info.st_mtime, "device": info.st_dev,
                    "inode": info.st_ino, "mtime_ns": info.st_mtime_ns,
                })
                if len(candidates) >= MAX_FILES:
                    break
            except OSError:
                skipped["errors"] += 1
        if len(candidates) >= MAX_FILES:
            break
    candidates.sort(key=lambda item: (item["path"], item["mtime"]))
    return {
        "schema": PLAN_SCHEMA, "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "cache_root": str(root), "minimum_age_days": days,
        "candidate_count": len(candidates),
        "recoverable_bytes_estimate": sum(item["size_bytes"] for item in candidates),
        "candidates": candidates, "skipped": skipped,
        "policy": "Plan only. Browser profiles, game libraries, credentials, model caches, system files, symlinks and hard-linked files are excluded. Review before quarantine.",
    }


def apply_cleanup_plan(plan: dict[str, Any], quarantine: Path | None = None) -> dict[str, Any]:
    if plan.get("schema") != PLAN_SCHEMA or not isinstance(plan.get("candidates"), list):
        raise ValueError("Plano AURION inválido.")
    root = Path(str(plan.get("cache_root", ""))).resolve()
    if root == Path("/") or not root.is_dir():
        raise ValueError("Raiz de cache inválida.")
    target_root = (quarantine or DEFAULT_QUARANTINE).expanduser()
    target_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    target_root = target_root.resolve()
    if _inside(target_root, root) or _inside(root, target_root):
        raise ValueError("Quarentena não pode ficar dentro da árvore de cache.")
    moved, skipped, moved_bytes = [], [], 0
    current_uid = os.getuid() if hasattr(os, "getuid") else None
    for item in plan["candidates"]:
        source = Path(str(item.get("path", "")))
        try:
            if not _inside(source, root):
                skipped.append({"path": str(source), "reason": "outside_cache_root"})
                continue
            info = source.lstat()
            resolved_source = source.resolve(strict=True)
            if (resolved_source != source or not _inside(resolved_source, root)):
                skipped.append({"path": str(source), "reason": "parent_path_changed"})
                continue
            if (not stat.S_ISREG(info.st_mode) or source.is_symlink()
                    or info.st_dev != item.get("device") or info.st_ino != item.get("inode")
                    or info.st_size != item.get("size_bytes") or info.st_mtime_ns != item.get("mtime_ns")
                    or (current_uid is not None and info.st_uid != current_uid)):
                skipped.append({"path": str(source), "reason": "changed_since_plan"})
                continue
            relative = source.relative_to(root)
            destination = target_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if destination.exists() or destination.is_symlink():
                destination = destination.with_name(destination.name + "." + str(info.st_ino))
            os.replace(source, destination)
            moved.append({"from": str(source), "to": str(destination), "size_bytes": info.st_size})
            moved_bytes += info.st_size
        except OSError as error:
            skipped.append({"path": str(source), "reason": type(error).__name__})
    return {
        "schema": "aurion.cleanup-result.v1", "quarantine": str(target_root),
        "moved_count": len(moved), "moved_bytes": moved_bytes,
        "moved": moved, "skipped": skipped,
        "note": "Arquivos foram movidos para quarentena recuperável; nada foi apagado permanentemente.",
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_protected_manifest(paths: list[Path]) -> dict[str, Any]:
    if not paths:
        raise ValueError("Informe ao menos um arquivo explícito para proteger.")
    records = []
    for raw in paths:
        path = raw.expanduser()
        info = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Somente arquivos regulares, sem links simbólicos: {path}")
        if info.st_size > MAX_FILE_BYTES:
            raise ValueError(f"Arquivo excede o limite de 2 GiB: {path}")
        records.append({"path": str(path.resolve()), "size_bytes": info.st_size,
                        "mode": stat.S_IMODE(info.st_mode), "sha256": _sha256(path)})
    return {"schema": MANIFEST_SCHEMA, "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "algorithm": "SHA-256", "records": records,
            "warning": "A referência só é confiável se criada a partir de arquivos conhecidos como íntegros."}


def verify_protected_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    if manifest.get("schema") != MANIFEST_SCHEMA or not isinstance(manifest.get("records"), list):
        raise ValueError("Manifesto de proteção inválido.")
    results = []
    for record in manifest["records"]:
        path = Path(str(record.get("path", "")))
        try:
            info = path.lstat()
            if path.is_symlink() or not stat.S_ISREG(info.st_mode):
                status = "type_changed"
                actual = None
            else:
                actual = _sha256(path)
                status = "intact" if actual == record.get("sha256") and info.st_size == record.get("size_bytes") else "changed"
        except OSError:
            actual, status = None, "missing_or_unreadable"
        results.append({"path": str(path), "status": status,
                        "expected_sha256": record.get("sha256"), "actual_sha256": actual})
    return {"schema": "aurion.integrity-check.v1", "checked": len(results),
            "intact": sum(x["status"] == "intact" for x in results),
            "changed": sum(x["status"] == "changed" for x in results),
            "missing": sum(x["status"] == "missing_or_unreadable" for x in results),
            "results": results}


def _write_new(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION: manutenção Linux conservadora.")
    sub = parser.add_subparsers(dest="command", required=True)
    inspect_cmd = sub.add_parser("inspect", help="Diagnóstico de disco e RAM, somente leitura.")
    inspect_cmd.add_argument("--output", type=Path)
    plan_cmd = sub.add_parser("plan", help="Lista caches antigos; não altera arquivos.")
    plan_cmd.add_argument("--days", type=int, default=30)
    plan_cmd.add_argument("--output", type=Path, required=True)
    apply_cmd = sub.add_parser("apply", help="Move candidatos do plano para quarentena recuperável.")
    apply_cmd.add_argument("plan", type=Path)
    apply_cmd.add_argument("--confirm", choices=["QUARENTENAR"], required=True)
    apply_cmd.add_argument("--quarantine", type=Path, default=DEFAULT_QUARANTINE)
    apply_cmd.add_argument("--output", type=Path, required=True)
    protect_cmd = sub.add_parser("protect", help="Cria manifesto SHA-256 de arquivos escolhidos.")
    protect_cmd.add_argument("files", nargs="+", type=Path)
    protect_cmd.add_argument("--output", type=Path, required=True)
    verify_cmd = sub.add_parser("verify", help="Verifica integridade contra manifesto.")
    verify_cmd.add_argument("manifest", type=Path)
    verify_cmd.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            result = inspect_system()
            if args.output:
                _write_new(args.output, result)
            else:
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return 0
        elif args.command == "plan":
            result = build_cleanup_plan(args.days)
            _write_new(args.output, result)
        elif args.command == "apply":
            plan = json.loads(args.plan.read_text(encoding="utf-8"))
            result = apply_cleanup_plan(plan, args.quarantine)
            _write_new(args.output, result)
        elif args.command == "protect":
            result = create_protected_manifest(args.files)
            _write_new(args.output, result)
        else:
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            result = verify_protected_manifest(manifest)
            _write_new(args.output, result)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.exit(1, f"Falha na manutenção AURION: {error}\n")
    print(json.dumps(result.get("summary", {
        "command": args.command, "output": str(args.output),
        "candidate_count": result.get("candidate_count"),
        "moved_count": result.get("moved_count"),
        "checked": result.get("checked"),
    }), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
