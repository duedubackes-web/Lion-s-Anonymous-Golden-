"""Preview and reversible quarantine for stale files under the OS temp directory.

No permanent deletion is implemented. Cleanup is constrained to the active
user's temporary-directory tree, excludes hidden paths, symlinks, hard links,
foreign-owned files and mounted sub-filesystems, and requires a generated plan
plus explicit confirmation before quarantine.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


PLAN_VERSION = 1
MANIFEST_VERSION = 1
MIN_AGE_DAYS = 7
MAX_AGE_DAYS = 3650
MAX_SCANNED_FILES = 10000
MAX_PLAN_FILES = 1000
QUARANTINE_RELATIVE = Path(".local") / "share" / "aurion" / "quarantine"


def _within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _validated_temp_scope(path: str | Path | None = None) -> Path:
    temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
    requested = Path(path if path is not None else temp_root).expanduser()
    if requested.is_symlink():
        raise ValueError("O diretório de análise não pode ser um link simbólico.")
    root = requested.resolve(strict=True)
    if not _within(root, temp_root):
        raise ValueError("Por segurança, a limpeza só pode atuar dentro do diretório temporário do usuário.")
    if not root.is_dir():
        raise ValueError("O caminho de análise deve ser um diretório.")
    relative = root.relative_to(temp_root)
    current = temp_root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("A árvore temporária contém um link simbólico; análise cancelada.")
    return root


def _safe_relative(value: Any) -> PurePosixPath:
    if not isinstance(value, str) or not value:
        raise ValueError("Caminho relativo ausente no plano.")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise ValueError("Caminho inseguro no plano.")
    if any(part.startswith(".") for part in relative.parts):
        raise ValueError("Arquivos ocultos não podem entrar no plano de limpeza.")
    return relative


def _safe_path(root: Path, relative: PurePosixPath) -> Path:
    current = root
    for part in relative.parts[:-1]:
        current = current / part
        if current.is_symlink():
            raise ValueError("Um diretório da árvore foi substituído por link simbólico.")
    candidate = current / relative.parts[-1]
    if candidate.is_symlink():
        raise ValueError("O arquivo foi substituído por link simbólico.")
    if not _within(candidate, root):
        raise ValueError("Caminho escapou do diretório temporário.")
    return candidate


def _current_uid() -> int | None:
    getter = getattr(os, "getuid", None)
    return int(getter()) if getter else None


def preview_cleanup(
    path: str | Path | None = None,
    older_than_days: int = 30,
) -> dict[str, Any]:
    """Create a read-only cleanup plan; no file is moved or deleted."""
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int) or not MIN_AGE_DAYS <= older_than_days <= MAX_AGE_DAYS:
        raise ValueError(f"older_than_days must be between {MIN_AGE_DAYS} and {MAX_AGE_DAYS}")
    root = _validated_temp_scope(path)
    root_device = root.stat().st_dev
    uid = _current_uid()
    cutoff = datetime.now(timezone.utc).timestamp() - older_than_days * 86400
    files = []
    scanned = 0
    skipped = {"hidden": 0, "symlink_or_non_regular": 0, "foreign_owner": 0, "other_filesystem": 0, "hard_link": 0}
    truncated = False

    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in directories
            if not name.startswith(".")
            and not (current_path / name).is_symlink()
            and (current_path / name).stat().st_dev == root_device
        ]
        for name in filenames:
            scanned += 1
            if scanned > MAX_SCANNED_FILES:
                truncated = True
                break
            candidate = current_path / name
            if name.startswith("."):
                skipped["hidden"] += 1
                continue
            try:
                metadata = candidate.lstat()
            except OSError:
                skipped["symlink_or_non_regular"] += 1
                continue
            if not stat.S_ISREG(metadata.st_mode):
                skipped["symlink_or_non_regular"] += 1
                continue
            if metadata.st_dev != root_device:
                skipped["other_filesystem"] += 1
                continue
            if metadata.st_nlink != 1:
                skipped["hard_link"] += 1
                continue
            if uid is not None and getattr(metadata, "st_uid", uid) != uid:
                skipped["foreign_owner"] += 1
                continue
            if metadata.st_mtime > cutoff:
                continue
            relative = candidate.relative_to(root).as_posix()
            files.append({
                "relative_path": relative,
                "size_bytes": metadata.st_size,
                "mtime_ns": metadata.st_mtime_ns,
                "ctime_ns": metadata.st_ctime_ns,
                "device": metadata.st_dev,
                "inode": metadata.st_ino,
                "owner_uid": getattr(metadata, "st_uid", None),
                "links": metadata.st_nlink,
            })
            if len(files) >= MAX_PLAN_FILES:
                truncated = True
                break
        if truncated:
            break

    files.sort(key=lambda item: (item["relative_path"].casefold(), item["relative_path"]))
    return {
        "product": "Aurion Reversible Cleanup",
        "mode": "preview_only",
        "plan_version": PLAN_VERSION,
        "plan_id": uuid.uuid4().hex,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "older_than_days": older_than_days,
        "scanned_files": min(scanned, MAX_SCANNED_FILES),
        "candidate_files": len(files),
        "estimated_bytes": sum(item["size_bytes"] for item in files),
        "truncated": truncated,
        "files": files,
        "skipped": skipped,
        "limitations": [
            "Somente arquivos regulares e antigos dentro do diretório temporário são considerados.",
            "Arquivos ocultos, links, hard links, arquivos de outros usuários e outros sistemas de arquivos são ignorados.",
            "Pré-visualização não garante que um arquivo esteja sem uso; feche aplicativos antes de aplicar.",
            "O plano precisa ser revalidado e explicitamente confirmado antes da quarentena.",
        ],
    }


def _write_manifest(directory: Path, manifest: dict[str, Any]) -> None:
    target = directory / "manifest.json"
    temporary = directory / ".manifest.tmp"
    temporary.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    os.replace(temporary, target)


def _quarantine_base(path: str | Path | None, root: Path) -> Path:
    requested = Path(path).expanduser() if path is not None else Path.home() / QUARANTINE_RELATIVE
    requested.mkdir(parents=True, exist_ok=True, mode=0o700)
    if requested.is_symlink():
        raise ValueError("O diretório de quarentena não pode ser um link simbólico.")
    base = requested.resolve(strict=True)
    if not base.is_dir():
        raise ValueError("O diretório de quarentena deve ser uma pasta.")
    if _within(base, root) or _within(root, base):
        raise ValueError("A quarentena deve ficar fora da árvore temporária analisada.")
    if base.stat().st_dev != root.stat().st_dev:
        raise ValueError("Quarentena e temporários precisam estar no mesmo sistema de arquivos para movimentação reversível.")
    return base


def quarantine_from_plan(
    plan_path: str | Path,
    confirm: bool = False,
    quarantine_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Move revalidated plan entries into a same-filesystem quarantine."""
    if confirm is not True:
        raise ValueError("A quarentena exige --confirm explícito.")
    source_plan = Path(plan_path).expanduser()
    if source_plan.is_symlink() or not source_plan.is_file():
        raise ValueError("Informe um arquivo de plano regular.")
    if source_plan.stat().st_size > 5 * 1024 * 1024:
        raise ValueError("Plano maior que 5 MiB.")
    try:
        plan = json.loads(source_plan.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Plano inválido: {error}") from error
    if not isinstance(plan, dict) or plan.get("plan_version") != PLAN_VERSION or not isinstance(plan.get("files"), list):
        raise ValueError("Versão ou estrutura do plano incompatível.")
    if len(plan["files"]) > MAX_PLAN_FILES:
        raise ValueError("O plano excede o limite de arquivos.")
    older_than_days = plan.get("older_than_days")
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int) or not MIN_AGE_DAYS <= older_than_days <= MAX_AGE_DAYS:
        raise ValueError("Plano com idade mínima fora dos limites permitidos.")
    root = _validated_temp_scope(plan.get("root"))
    base = _quarantine_base(quarantine_dir, root)
    quarantine_id = uuid.uuid4().hex
    directory = base / quarantine_id
    directory.mkdir(mode=0o700)
    manifest = {
        "manifest_version": MANIFEST_VERSION,
        "quarantine_id": quarantine_id,
        "original_root": str(root),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": [],
    }
    _write_manifest(directory, manifest)

    moved = []
    skipped = []
    cutoff = datetime.now(timezone.utc).timestamp() - older_than_days * 86400
    root_device = root.stat().st_dev
    uid = _current_uid()

    for record in plan["files"]:
        try:
            relative = _safe_relative(record.get("relative_path") if isinstance(record, dict) else None)
            original = _safe_path(root, relative)
            metadata = original.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_dev != root_device or metadata.st_nlink != 1:
                raise ValueError("Arquivo deixou de ser um arquivo regular elegível.")
            if uid is not None and getattr(metadata, "st_uid", uid) != uid:
                raise ValueError("Proprietário do arquivo mudou.")
            expected = ("size_bytes", "mtime_ns", "ctime_ns", "device", "inode", "links")
            actual = (metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_dev, metadata.st_ino, metadata.st_nlink)
            recorded = tuple(record.get(key) for key in expected)
            if actual != recorded:
                raise ValueError("Arquivo mudou desde a pré-visualização; gere um novo plano.")
            if metadata.st_mtime > cutoff:
                raise ValueError("Arquivo já não atende à idade mínima.")
            destination = directory.joinpath(*relative.parts)
            if destination.exists() or destination.is_symlink():
                raise ValueError("Destino já existe na quarentena.")
            destination.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "relative_path": relative.as_posix(),
                "size_bytes": metadata.st_size,
                "mtime_ns": metadata.st_mtime_ns,
                "ctime_ns": metadata.st_ctime_ns,
                "state": "pending",
            }
            manifest["files"].append(entry)
            _write_manifest(directory, manifest)
            os.replace(original, destination)
            entry["state"] = "quarantined"
            _write_manifest(directory, manifest)
            moved.append(relative.as_posix())
        except (OSError, ValueError, TypeError) as error:
            skipped.append({"path": record.get("relative_path") if isinstance(record, dict) else None, "reason": str(error)})

    if not manifest["files"]:
        (directory / "manifest.json").unlink(missing_ok=True)
        directory.rmdir()
        return {
            "status": "nothing_quarantined",
            "quarantine_id": None,
            "moved_files": [],
            "moved_count": 0,
            "skipped": skipped,
        }
    return {
        "status": "quarantined",
        "quarantine_id": quarantine_id,
        "quarantine_path": str(directory),
        "moved_files": moved,
        "moved_count": len(moved),
        "skipped": skipped,
        "reversible": True,
        "restore_command": f"python3 aurion_security_scan.py cleanup restore --quarantine-id {quarantine_id} --confirm",
    }


def restore_quarantine(
    quarantine_id: str,
    confirm: bool = False,
    quarantine_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Restore quarantined files without overwriting any existing destination."""
    if confirm is not True:
        raise ValueError("A restauração exige --confirm explícito.")
    if not isinstance(quarantine_id, str) or len(quarantine_id) != 32 or any(ch not in "0123456789abcdef" for ch in quarantine_id):
        raise ValueError("Identificador de quarentena inválido.")
    base = Path(quarantine_dir).expanduser() if quarantine_dir is not None else Path.home() / QUARANTINE_RELATIVE
    if base.is_symlink() or not base.is_dir():
        raise ValueError("Diretório de quarentena não encontrado ou inválido.")
    base = base.resolve(strict=True)
    directory = base / quarantine_id
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Quarentena não encontrada.")
    manifest_path = directory / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("Manifesto da quarentena ausente ou inválido.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Manifesto inválido: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != MANIFEST_VERSION or manifest.get("quarantine_id") != quarantine_id:
        raise ValueError("Manifesto incompatível.")
    root = _validated_temp_scope(manifest.get("original_root"))
    if root.stat().st_dev != base.stat().st_dev:
        raise ValueError("O destino original e a quarentena não estão mais no mesmo sistema de arquivos.")

    restored = []
    skipped = []
    for entry in manifest.get("files", []):
        if not isinstance(entry, dict) or entry.get("state") == "restored":
            continue
        try:
            relative = _safe_relative(entry.get("relative_path"))
            quarantined = _safe_path(directory, relative)
            if not quarantined.exists():
                skipped.append({"path": relative.as_posix(), "reason": "Arquivo não encontrado na quarentena."})
                continue
            if not stat.S_ISREG(quarantined.lstat().st_mode):
                raise ValueError("O item em quarentena não é um arquivo regular.")
            destination = _safe_path(root, relative)
            if destination.exists() or destination.is_symlink():
                skipped.append({"path": relative.as_posix(), "reason": "O destino original já existe; não será sobrescrito."})
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.replace(quarantined, destination)
            entry["state"] = "restored"
            _write_manifest(directory, manifest)
            restored.append(relative.as_posix())
        except (OSError, ValueError, TypeError) as error:
            skipped.append({"path": entry.get("relative_path"), "reason": str(error)})

    remaining = [entry for entry in manifest.get("files", []) if isinstance(entry, dict) and entry.get("state") != "restored"]
    if not remaining:
        _write_manifest(directory, manifest)
        try:
            manifest_path.unlink()
            directory.rmdir()
        except OSError:
            pass
    return {
        "status": "restored" if restored else "nothing_restored",
        "restored_files": restored,
        "restored_count": len(restored),
        "skipped": skipped,
        "remaining_files": len(remaining),
    }
