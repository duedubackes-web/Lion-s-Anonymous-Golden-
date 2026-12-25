"""AURION orchestration: scan scheduling and a local append-only event bus."""
from __future__ import annotations
import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from aurion_intelligence import BehaviorEngine, scan_paths
from aurion_watcher import watch as watch_processes
from aurion_network_guard import collect_network

MAX_DISCOVERED_FILES = 10000


def discover_files(inputs: Iterable[str | Path], limit: int = MAX_DISCOVERED_FILES) -> list[Path]:
    found = []
    for raw in inputs:
        path = Path(raw)
        if path.is_symlink():
            continue
        if path.is_file():
            found.append(path)
        elif path.is_dir():
            for root, dirs, files in os.walk(path, followlinks=False):
                dirs[:] = [name for name in dirs if not (Path(root) / name).is_symlink()]
                for name in files:
                    candidate = Path(root) / name
                    if candidate.is_symlink():
                        continue
                    found.append(candidate)
                    if len(found) >= limit:
                        return sorted(found)
    return sorted(set(found))[:limit]


def publish(bus: str | Path, event: dict) -> None:
    path = Path(bus)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        written = os.write(descriptor, payload)
        if written != len(payload):
            raise OSError("Escrita incompleta no barramento de eventos.")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def run_scan(paths: Iterable[str | Path], bus: str | Path,
             rules: str | None = None, workers: int = 4) -> dict:
    files = discover_files(paths)
    report = scan_paths(files, rules_path=rules, workers=workers)
    for item in report["results"]:
        publish(bus, {
            "schema": "aurion.event.v1",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "type": "file_triage",
            "asset": os.uname().nodename,
            "path": item.get("path"),
            "status": item.get("status"),
            "hashes": item.get("hashes"),
            "risk_score": item.get("risk_score", 0),
            "risk_label": item.get("risk_label", "unknown"),
            "findings": item.get("findings", []),
            "action": "observe_and_alert",
        })
    return report


def run_watch(bus: str | Path, interval: float = 5.0,
              duration: float = 60.0) -> int:
    engine = BehaviorEngine()
    count = 0
    for event in watch_processes(interval=interval, duration=duration):
        normalized = {
            "timestamp": datetime.now(timezone.utc).timestamp(),
            "type": event.get("type"),
            "process_name": event.get("process_name"),
            "parent_name": event.get("parent_name"),
            "path": event.get("path"),
        }
        assessment = engine.ingest(normalized)
        publish(bus, {"schema": "aurion.event.v1", **event,
                      "assessment": assessment})
        count += 1
    return count


def run_network_snapshot(bus: str | Path) -> dict:
    """Collect a point-in-time, read-only network snapshot and append it locally."""
    report = collect_network()
    publish(bus, {
        "schema": "aurion.event.v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "type": "network_snapshot",
        "asset": os.uname().nodename,
        "source": "aurion_network_guard",
        "summary": report.get("summary", {}),
        "signals": report.get("signals", []),
        "data": report,
        "action": "observe_and_alert",
    })
    return report


def schedule_scans(paths: Iterable[str | Path], bus: str | Path,
                   interval: float, duration: float,
                   rules: str | None = None, workers: int = 4) -> int:
    if interval < 60 or duration <= 0:
        raise ValueError("interval deve ser >= 60 segundos e duration > 0")
    deadline = time.monotonic() + duration
    runs = 0
    while time.monotonic() < deadline:
        run_scan(paths, bus, rules, workers)
        runs += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(interval, remaining))
    return runs


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Orquestrador local AURION.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Executa triagem pontual e publica no barramento.")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("--bus", type=Path, default=Path("aurion-events.jsonl"))
    scan.add_argument("--rules")
    scan.add_argument("--workers", type=int, default=4)
    network = sub.add_parser("network", help="Registra inventário de rede somente leitura no barramento local.")
    network.add_argument("--bus", type=Path, default=Path("aurion-events.jsonl"))
    watcher = sub.add_parser("watch", help="Observa novos processos e correlaciona sinais.")
    watcher.add_argument("--bus", type=Path, default=Path("aurion-events.jsonl"))
    watcher.add_argument("--interval", type=float, default=5.0)
    watcher.add_argument("--duration", type=float, default=60.0)
    scheduled = sub.add_parser("schedule", help="Repete triagem em intervalos definidos.")
    scheduled.add_argument("paths", nargs="+", type=Path)
    scheduled.add_argument("--bus", type=Path, default=Path("aurion-events.jsonl"))
    scheduled.add_argument("--interval", type=float, default=86400.0)
    scheduled.add_argument("--duration", type=float, default=172800.0)
    scheduled.add_argument("--rules")
    scheduled.add_argument("--workers", type=int, default=4)
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            report = run_scan(args.paths, args.bus, args.rules, args.workers)
            print(json.dumps({"scanned": report["scanned"], "skipped": report["skipped"],
                              "bus": str(args.bus)}, ensure_ascii=False))
        elif args.command == "network":
            report = run_network_snapshot(args.bus)
            print(json.dumps({"network": report.get("summary", {}),
                              "signals": len(report.get("signals", [])),
                              "bus": str(args.bus)}, ensure_ascii=False))
        elif args.command == "watch":
            if args.interval < 0.5 or args.duration <= 0:
                parser.error("interval >= 0,5 e duration > 0")
            print(json.dumps({"events": run_watch(args.bus, args.interval, args.duration),
                              "bus": str(args.bus)}, ensure_ascii=False))
        else:
            if args.workers < 1 or args.workers > 16:
                parser.error("workers deve estar entre 1 e 16")
            runs = schedule_scans(args.paths, args.bus, args.interval, args.duration,
                                  args.rules, args.workers)
            print(json.dumps({"runs": runs, "bus": str(args.bus)}, ensure_ascii=False))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha no orquestrador: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
