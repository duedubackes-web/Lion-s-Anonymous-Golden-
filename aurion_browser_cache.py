"""AURION Browser Cache Care: Linux browser-cache inventory and reversible cleanup.

Only explicitly allowlisted cache directories are eligible. Browser profiles,
cookies, passwords, history, extensions, bookmarks and session data are never
read or moved. Cleanup requires the browser to be closed and explicit approval;
files are moved to a private quarantine, never permanently deleted.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.browser-cache-plan.v1"
MAX_FILES = 50_000
MAX_FILE_BYTES = 512 * 1024 * 1024
BROWSER_DIRS = {
    "google-chrome": (".cache/google-chrome", ".config/google-chrome"),
    "chromium": (".cache/chromium", ".config/chromium"),
    "brave": (".cache/BraveSoftware/Brave-Browser", ".config/BraveSoftware/Brave-Browser"),
    "edge": (".cache/microsoft-edge", ".config/microsoft-edge"),
}
CACHE_NAMES = {"Cache", "Code Cache", "GPUCache", "DawnCache", "GrShaderCache", "ShaderCache"}
PROCESS_NAMES = {"chrome", "chromium", "brave", "msedge"}


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def approved_cache_roots(home: Path | None = None) -> list[tuple[str, Path]]:
    home = (home or Path.home()).expanduser()
    found: list[tuple[str, Path]] = []
    for browser, relatives in BROWSER_DIRS.items():
        cache_base, config_base = (home / relatives[0], home / relatives[1])
        if cache_base.is_dir() and not cache_base.is_symlink():
            found.append((browser, cache_base.resolve()))
        if config_base.is_dir() and not config_base.is_symlink():
            try:
                profiles = sorted(config_base.iterdir(), key=lambda p: p.name)
            except OSError:
                profiles = []
            for profile in profiles:
                if profile.is_symlink() or not profile.is_dir():
                    continue
                for cache_name in sorted(CACHE_NAMES):
                    candidate = profile / cache_name
                    if candidate.is_dir() and not candidate.is_symlink():
                        found.append((browser, candidate.resolve()))
                service_worker = profile / "Service Worker" / "CacheStorage"
                if service_worker.is_dir() and not service_worker.is_symlink():
                    found.append((browser, service_worker.resolve()))
    unique = {(browser, str(root)): (browser, root) for browser, root in found}
    return [unique[key] for key in sorted(unique)]


def running_browsers(proc_root: Path = Path("/proc")) -> list[str]:
    active: set[str] = set()
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            name = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip().lower()
        except OSError:
            continue
        for token in PROCESS_NAMES:
            if token in name:
                active.add(token)
    return sorted(active)


def build_plan(home: Path | None = None, now: float | None = None) -> dict[str, Any]:
    roots = approved_cache_roots(home)
    candidates: list[dict[str, Any]] = []
    skipped = {"symlink": 0, "hardlink": 0, "ownership": 0, "too_large": 0, "errors": 0}
    uid = os.getuid() if hasattr(os, "getuid") else None
    cutoff = time.time() if now is None else now
    for browser, root in roots:
        for base, dirs, files in os.walk(root, topdown=True, followlinks=False):
            base_path = Path(base)
            safe_dirs = []
            for name in dirs:
                child = base_path / name
                if child.is_symlink():
                    skipped["symlink"] += 1
                else:
                    safe_dirs.append(name)
            dirs[:] = safe_dirs
            for name in files:
                path = base_path / name
                try:
                    info = path.lstat()
                    if stat.S_ISLNK(info.st_mode):
                        skipped["symlink"] += 1
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    if uid is not None and info.st_uid != uid:
                        skipped["ownership"] += 1
                        continue
                    if info.st_nlink != 1:
                        skipped["hardlink"] += 1
                        continue
                    if info.st_size > MAX_FILE_BYTES:
                        skipped["too_large"] += 1
                        continue
                    resolved = path.resolve(strict=True)
                    if not _is_inside(resolved, root):
                        skipped["errors"] += 1
                        continue
                    candidates.append({
                        "browser": browser, "cache_root": str(root), "path": str(resolved),
                        "size_bytes": info.st_size, "device": info.st_dev,
                        "inode": info.st_ino, "mtime_ns": info.st_mtime_ns,
                    })
                    if len(candidates) >= MAX_FILES:
                        break
                except OSError:
                    skipped["errors"] += 1
            if len(candidates) >= MAX_FILES:
                break
    candidates.sort(key=lambda x: (x["browser"], x["path"]))
    return {
        "schema": SCHEMA, "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "candidate_count": len(candidates),
        "recoverable_bytes_estimate": sum(x["size_bytes"] for x in candidates),
        "browsers": sorted({x["browser"] for x in candidates}),
        "cache_roots": [{"browser": b, "path": str(p)} for b, p in roots],
        "candidates": candidates, "skipped": skipped,
        "policy": "Cache-only allowlist. No cookies, passwords, history, extensions, bookmarks, sessions or profile databases. Plan is read-only.",
    }


def apply_plan(plan: dict[str, Any], *, confirm: str, quarantine: Path | None = None,
               home: Path | None = None, active_processes: list[str] | None = None) -> dict[str, Any]:
    if confirm != "QUARANTINE_BROWSER_CACHE":
        raise ValueError("Confirmação explícita obrigatória.")
    if plan.get("schema") != SCHEMA or not isinstance(plan.get("candidates"), list):
        raise ValueError("Plano de cache AURION inválido.")
    active = running_browsers() if active_processes is None else active_processes
    if active:
        raise ValueError("Feche completamente os navegadores antes da limpeza: " + ", ".join(active))
    allowed = {str(root): browser for browser, root in approved_cache_roots(home)}
    home_path = (home or Path.home()).expanduser()
    target_root = (quarantine or home_path / ".local/share/aurion-quarantine/browser-cache").expanduser()
    target_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    target_root = target_root.resolve()
    moved: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    moved_bytes = 0
    batch = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for item in plan["candidates"]:
        source = Path(str(item.get("path", "")))
        root = Path(str(item.get("cache_root", "")))
        browser = allowed.get(str(root))
        try:
            if browser is None or browser != item.get("browser") or not _is_inside(source, root):
                skipped.append({"path": str(source), "reason": "outside_allowlist"})
                continue
            info = source.lstat()
            resolved = source.resolve(strict=True)
            if (resolved != source or source.is_symlink() or not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1 or info.st_dev != item.get("device")
                    or info.st_ino != item.get("inode") or info.st_size != item.get("size_bytes")
                    or info.st_mtime_ns != item.get("mtime_ns")):
                skipped.append({"path": str(source), "reason": "changed_since_plan"})
                continue
            relative = source.relative_to(root)
            destination = target_root / batch / browser / relative
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if destination.exists() or destination.is_symlink():
                skipped.append({"path": str(source), "reason": "quarantine_collision"})
                continue
            os.replace(source, destination)
            moved.append({"from": str(source), "to": str(destination), "size_bytes": info.st_size})
            moved_bytes += info.st_size
        except OSError as error:
            skipped.append({"path": str(source), "reason": type(error).__name__})
    return {
        "schema": "aurion.browser-cache-cleanup.v1", "quarantine": str(target_root / batch),
        "moved_count": len(moved), "moved_bytes": moved_bytes,
        "moved": moved, "skipped": skipped,
        "note": "Itens movidos para quarentena recuperável; nenhuma exclusão permanente.",
    }


def _write_new(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Browser Cache Care — somente caches permitidos.")
    sub = parser.add_subparsers(dest="command", required=True)
    plan_cmd = sub.add_parser("plan", help="Inventaria caches permitidos sem alterar arquivos.")
    plan_cmd.add_argument("--output", type=Path, required=True)
    apply_cmd = sub.add_parser("apply", help="Move caches para quarentena recuperável.")
    apply_cmd.add_argument("plan", type=Path)
    apply_cmd.add_argument("--confirm", required=True, choices=["QUARANTINE_BROWSER_CACHE"])
    apply_cmd.add_argument("--output", type=Path, required=True)
    apply_cmd.add_argument("--quarantine", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            result = build_plan()
        else:
            result = apply_plan(json.loads(args.plan.read_text(encoding="utf-8")),
                                confirm=args.confirm, quarantine=args.quarantine)
        _write_new(args.output, result)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.exit(1, f"Falha no Browser Cache Care: {error}\n")
    print(json.dumps({"output": args.output.name, "schema": result["schema"],
                      "candidate_count": result.get("candidate_count", result.get("moved_count", 0))},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
