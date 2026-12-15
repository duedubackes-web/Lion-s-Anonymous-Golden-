"""AURION Guardian: bounded polling monitor for operator-selected folders.

Detects new/changed regular files and runs static triage. Writes local JSONL
alerts only. No deletion, quarantine, process termination, network blocking,
startup persistence or background installation.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from aurion_intelligence import MAX_FILE_BYTES, _load_yara, scan_file

MAX_FILES = 10000
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".cache", ".local/share/Trash"}


def discover(roots: Iterable[Path], limit: int = MAX_FILES) -> list[Path]:
    found: list[Path] = []
    for raw in roots:
        root = raw.expanduser()
        try:
            info = root.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode):
            continue
        if stat.S_ISREG(info.st_mode):
            found.append(root)
        elif stat.S_ISDIR(info.st_mode):
            for current, dirs, files in os.walk(root, followlinks=False):
                base = Path(current)
                dirs[:] = [name for name in dirs if name not in SKIP_DIRS
                           and not (base / name).is_symlink()]
                for name in files:
                    candidate = base / name
                    try:
                        item = candidate.lstat()
                    except OSError:
                        continue
                    if stat.S_ISREG(item.st_mode) and not stat.S_ISLNK(item.st_mode):
                        found.append(candidate)
                        if len(found) >= limit:
                            return sorted(set(found))
    return sorted(set(found))[:limit]


def _fingerprint(path: Path) -> tuple[int, int, int, int] | None:
    try:
        info = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            return None
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    except OSError:
        return None


def _publish(bus: Path, event: dict[str, Any]) -> None:
    bus.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(bus, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        with os.fdopen(fd, "ab", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)


def monitor(roots: list[Path], bus: Path, *, interval: float = 10.0,
            duration: float = 3600.0, max_files: int = MAX_FILES,
            rules_path: str | None = None) -> dict[str, Any]:
    if interval < 3 or duration <= 0 or duration > 7 * 86400:
        raise ValueError("interval mínimo 3s; duração máxima 7 dias")
    if not 1 <= max_files <= MAX_FILES:
        raise ValueError(f"max_files deve ficar entre 1 e {MAX_FILES}")
    rules, warning = _load_yara(rules_path)
    seen: dict[str, tuple[int, int, int, int]] = {}
    scanned = alerts = cycles = 0
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        cycles += 1
        files = discover(roots, max_files)
        current_keys = set()
        for path in files:
            key = str(path)
            current_keys.add(key)
            fingerprint = _fingerprint(path)
            if fingerprint is None or seen.get(key) == fingerprint:
                continue
            seen[key] = fingerprint
            result = scan_file(path, rules=rules, max_bytes=MAX_FILE_BYTES)
            scanned += result.get("status") == "scanned"
            risk = result.get("risk_score", 0)
            event = {
                "schema": "aurion.guardian.event.v1",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "event": "file_added_or_changed",
                "path": key,
                "file_size": fingerprint[2],
                "status": result.get("status"),
                "sha256": result.get("hashes", {}).get("sha256"),
                "risk_score": risk,
                "risk_label": result.get("risk_label", "unknown"),
                "findings": result.get("findings", []),
                "action": "alert_and_recommend_review" if risk >= 30 else "record_observation",
                "execution_performed": False,
            }
            _publish(bus, event)
            alerts += risk >= 30
        # Forget vanished paths so a later reappearance is re-examined.
        for key in set(seen) - current_keys:
            seen.pop(key, None)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(interval, remaining))
    return {"schema": "aurion.guardian.summary.v1", "cycles": cycles,
            "files_scanned": scanned, "alerts": alerts, "event_bus": str(bus),
            "yara_status": warning or "YARA carregado.",
            "mode": "monitor_only", "actions_executed": 0,
            "limitations": ["Polling não é proteção instantânea; arquivos criados e removidos entre ciclos podem não ser vistos.",
                            "Somente arquivos regulares até 32 MiB são analisados.",
                            "Diretórios precisam ser selecionados explicitamente pelo operador."]}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION Guardian: monitor local de arquivos em modo observação.")
    parser.add_argument("roots", nargs="+", type=Path)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--duration", type=float, default=3600.0)
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--rules")
    parser.add_argument("--bus", type=Path, default=Path("caso/guardian-events.jsonl"))
    args = parser.parse_args(argv)
    try:
        result = monitor(args.roots, args.bus, interval=args.interval,
                         duration=args.duration, max_files=args.max_files,
                         rules_path=args.rules)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Guardian interrompido: {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
