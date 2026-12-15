"""AURION watcher: conservative process-start polling fallback.

Uses psutil when available, otherwise Linux /proc. It does not capture command
lines, packet contents, keystrokes or file contents and never stops processes.
"""
from __future__ import annotations
import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def snapshot() -> dict[int, dict[str, Any]]:
    try:
        import psutil
        result = {}
        for process in psutil.process_iter(attrs=["pid", "ppid", "name", "exe"]):
            try:
                info = process.info
                result[int(info["pid"])] = {
                    "pid": int(info["pid"]), "ppid": int(info.get("ppid") or 0),
                    "name": str(info.get("name") or "")[:128],
                    "exe": str(info.get("exe") or "")[:512],
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return result
    except ImportError:
        return _proc_snapshot()


def _proc_snapshot(proc_root: Path = Path("/proc")) -> dict[int, dict[str, Any]]:
    result = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return result
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            fields = {}
            for line in (entry / "status").read_text(encoding="utf-8", errors="replace").splitlines():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key] = value.strip()
            pid = int(entry.name)
            ppid = int(fields.get("PPid", "0"))
            name = fields.get("Name", "unknown")[:128]
            try:
                exe = os.readlink(entry / "exe")[:512]
            except OSError:
                exe = ""
            result[pid] = {"pid": pid, "ppid": ppid, "name": name, "exe": exe}
        except (OSError, ValueError):
            continue
    return result


def watch(interval: float = 5.0, duration: float = 60.0):
    previous = snapshot()
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        time.sleep(max(0.5, interval))
        current = snapshot()
        now = datetime.now(timezone.utc).isoformat()
        for pid in sorted(current.keys() - previous.keys()):
            item = current[pid]
            parent = current.get(item["ppid"], previous.get(item["ppid"], {}))
            yield {
                "schema": "aurion.event.v1", "timestamp_utc": now,
                "type": "process_start", "pid": pid, "ppid": item["ppid"],
                "process_name": item["name"], "parent_name": parent.get("name", ""),
                "path": item["exe"], "collector": "psutil" if _has_psutil() else "proc_polling",
                "action": "observe_and_alert",
            }
        previous = current


def _has_psutil() -> bool:
    try:
        import psutil  # noqa: F401
        return True
    except ImportError:
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Monitoramento de processos AURION, somente observação.")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--output", type=Path, help="Novo arquivo JSONL; não sobrescreve.")
    args = parser.parse_args(argv)
    if args.interval < 0.5 or args.duration <= 0 or args.duration > 86400:
        parser.error("intervalo mínimo 0,5s; duração entre 0 e 86400s")
    stream = args.output.open("x", encoding="utf-8") if args.output else None
    try:
        for event in watch(args.interval, args.duration):
            line = json.dumps(event, ensure_ascii=False)
            if stream:
                stream.write(line + "\n")
                stream.flush()
            else:
                print(line, flush=True)
    finally:
        if stream:
            stream.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
