"""Lions Sentinel: opt-in, read-only Linux endpoint observation.

This module reads public /proc metadata only. It does not inspect command lines,
read process memory, execute samples, block traffic, kill processes, or persist
as a background service. Monitoring is bounded and started only by the operator.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from itertools import islice
from typing import Any

from aurion_intelligence import BehaviorEngine
from aurion_quantum_correlator import correlate

MAX_PROCESSES = 20000
MAX_FDS_PER_PROCESS = 4096
MAX_CONNECTIONS = 50000


def _read_text(path: Path, limit: int = 4096) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit).strip()
    except (OSError, PermissionError):
        return ""


def _read_process_start_ticks(proc_entry: Path) -> int | None:
    """Read Linux /proc/<pid>/stat field 22 without splitting comm incorrectly."""
    raw = _read_text(proc_entry / "stat", 8192)
    closing = raw.rfind(")")
    if closing < 0:
        return None
    fields = raw[closing + 1:].split()
    try:
        return int(fields[19])  # fields start at proc stat field 3 (state)
    except (IndexError, ValueError):
        return None


def _is_new_process_instance(previous: dict[str, Any] | None,
                             current: dict[str, Any]) -> bool:
    if previous is None:
        return True
    old_ticks, new_ticks = previous.get("start_time_ticks"), current.get("start_time_ticks")
    return old_ticks is not None and new_ticks is not None and old_ticks != new_ticks


def _process_inventory(proc_root: Path) -> tuple[dict[int, dict[str, Any]], int, bool, int]:
    processes: dict[int, dict[str, Any]] = {}
    inaccessible = 0
    entries_examined = 0
    limit_reached = False
    try:
        with os.scandir(proc_root) as entries:
            for item in entries:
                if not item.name.isdigit():
                    continue
                if entries_examined >= MAX_PROCESSES:
                    limit_reached = True
                    break
                entries_examined += 1
                pid = int(item.name)
                entry = Path(item.path)
                comm = _read_text(entry / "comm", 256)
                if not comm:
                    inaccessible += 1
                    continue
                uid = None
                for line in _read_text(entry / "status", 8192).splitlines():
                    if line.startswith("Uid:"):
                        try:
                            uid = int(line.split()[1])
                        except (IndexError, ValueError):
                            pass
                        break
                try:
                    executable = os.readlink(entry / "exe")
                    executable_path = executable.removesuffix(" (deleted)")
                except OSError:
                    executable_path = ""
                processes[pid] = {
                    "pid": pid,
                    "name": comm[:128],
                    "uid": uid,
                    "start_time_ticks": _read_process_start_ticks(entry),
                    "executable": Path(executable_path).name if executable_path else None,
                    "_executable_path": executable_path,
                }
    except OSError:
        inaccessible += 1
    return processes, inaccessible, limit_reached, entries_examined

def _decode_address(raw: str, ipv6: bool) -> str:
    packed = bytes.fromhex(raw)
    if ipv6:
        packed = b"".join(packed[index:index + 4][::-1] for index in range(0, 16, 4))
        return str(ipaddress.IPv6Address(packed))
    return socket.inet_ntop(socket.AF_INET, packed[::-1])


def _read_tcp_table_result(path: Path, ipv6: bool = False,
                          max_rows: int = MAX_CONNECTIONS) -> tuple[list[dict[str, Any]], bool, bool, int]:
    """Read at most max_rows TCP records and report truncation/read failures."""
    rows: list[dict[str, Any]] = []
    limit_reached = False
    inaccessible = False
    examined = 0
    try:
        with path.open("r", encoding="ascii", errors="replace") as stream:
            next(stream, None)  # header
            for line in stream:
                if examined >= max_rows:
                    limit_reached = True
                    break
                examined += 1
                fields = line.split()
                if len(fields) < 10:
                    continue
                try:
                    local_ip, local_port = fields[1].split(":")
                    remote_ip, remote_port = fields[2].split(":")
                    rows.append({
                        "protocol": "tcp6" if ipv6 else "tcp",
                        "local_address": _decode_address(local_ip, ipv6),
                        "local_port": int(local_port, 16),
                        "remote_address": _decode_address(remote_ip, ipv6),
                        "remote_port": int(remote_port, 16),
                        "state": fields[3],
                        "inode": fields[9],
                    })
                except (ValueError, OSError):
                    continue
    except OSError:
        inaccessible = True
    return rows, limit_reached, inaccessible, examined


def _read_tcp_table(path: Path, ipv6: bool = False) -> list[dict[str, Any]]:
    """Compatibility wrapper returning parsed rows only."""
    rows, _, _, _ = _read_tcp_table_result(path, ipv6)
    return rows


def _socket_owners(proc_root: Path, processes: dict[int, dict[str, Any]]) -> tuple[dict[str, int], int, bool]:
    owners: dict[str, int] = {}
    inaccessible = 0
    limit_reached = False
    for pid in processes:
        fd_dir = proc_root / str(pid) / "fd"
        try:
            descriptors = list(islice(fd_dir.iterdir(), MAX_FDS_PER_PROCESS + 1))
        except OSError:
            inaccessible += 1
            continue
        if len(descriptors) > MAX_FDS_PER_PROCESS:
            limit_reached = True
            descriptors = descriptors[:MAX_FDS_PER_PROCESS]
        for descriptor in descriptors:
            try:
                target = os.readlink(descriptor)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                owners.setdefault(target[8:-1], pid)
    return owners, inaccessible, limit_reached


def _normalized_qic_event(event: dict[str, Any], *, asset: str, pid: int,
                          process_name: str, path: str = "",
                          process_start_ticks: int | None = None,
                          remote_address: str = "", remote_port: int | None = None) -> dict[str, Any]:
    """Convert one BehaviorEngine observation into a local QIC event."""
    timestamp = event.get("timestamp")
    findings = [
        {"category": item.get("category", ""),
         "description": item.get("explanation", "")}
        for item in event.get("signals", [])
        if isinstance(item, dict) and item.get("category")
    ]
    record = {
        "asset": asset or "unknown",
        "hostname": asset or "unknown",
        "timestamp_utc": timestamp,
        "type": event.get("event_type", "endpoint_observation"),
        "pid": pid,
        "process_start_ticks": process_start_ticks,
        "process_name": process_name[:128],
        "path": path[:512],
        "findings": findings,
        "source": "lions_sentinel",
    }
    if remote_address:
        record["remote_ip"] = remote_address
    if isinstance(remote_port, int):
        record["remote_port"] = remote_port
    return record


def collect_snapshot(proc_root: str | Path = "/proc") -> dict[str, Any]:
    root = Path(proc_root)
    processes, process_denied, process_limit_reached, process_entries_examined = _process_inventory(root)
    owners, fd_denied, fd_limit_reached = _socket_owners(root, processes)
    tcp_rows, tcp_limit, tcp_denied, tcp_examined = _read_tcp_table_result(
        root / "net" / "tcp", max_rows=MAX_CONNECTIONS
    )
    remaining = max(0, MAX_CONNECTIONS - len(tcp_rows))
    tcp6_rows, tcp6_limit, tcp6_denied, tcp6_examined = _read_tcp_table_result(
        root / "net" / "tcp6", ipv6=True, max_rows=remaining
    )
    connections = tcp_rows + tcp6_rows
    tcp_limit_reached = tcp_limit or tcp6_limit
    tcp_denied_count = int(tcp_denied) + int(tcp6_denied)
    tcp_entries_examined = tcp_examined + tcp6_examined
    for item in connections:
        pid = owners.get(item["inode"])
        process = processes.get(pid) if pid is not None else None
        item["pid"] = pid
        item["process"] = process["name"] if process else None
        item["uid"] = process["uid"] if process else None
        item.pop("inode", None)
    return {
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "process_count": len(processes),
        "tcp_connection_count": len(connections),
        "collection_metrics": {
            "processes_collected": len(processes),
            "process_entries_examined": process_entries_examined,
            "process_entries_inaccessible": process_denied,
            "process_limit_reached": process_limit_reached,
            "process_fd_directories_inaccessible": fd_denied,
            "fd_limit_reached": fd_limit_reached,
            "process_fd_directories_examined": len(processes),
            "tcp_entries_examined": tcp_entries_examined,
            "tcp_table_files_inaccessible": tcp_denied_count,
            "tcp_limit_reached": tcp_limit_reached,
        },
        "connections": connections,
        "warnings": [
            warning for warning, condition in (
                ("Parte dos processos não pôde ser lida por permissões ou encerramento durante a coleta.", process_denied),
                ("Parte dos descritores de arquivo não pôde ser lida; alguns sockets podem não ter proprietário identificado.", fd_denied),
                ("O limite de processos foi atingido; a cobertura desta amostra é parcial.", process_limit_reached),
                ("O limite de descritores por processo foi atingido; alguns sockets podem não ter proprietário identificado.", fd_limit_reached),
                ("O limite global de conexões TCP foi atingido; a lista de conexões é parcial.", tcp_limit_reached),
                ("Uma ou mais tabelas TCP não puderam ser lidas.", tcp_denied_count),
            ) if condition
        ],
        "_processes": processes,
    }


def run_sentinel(*, proc_root: str | Path = "/proc", watch_seconds: int = 0,
                 interval_seconds: float = 2.0) -> dict[str, Any]:
    if not isinstance(watch_seconds, int) or isinstance(watch_seconds, bool) or not 0 <= watch_seconds <= 3600:
        raise ValueError("watch_seconds deve estar entre 0 e 3600")
    if not isinstance(interval_seconds, (int, float)) or not 0.5 <= interval_seconds <= 60:
        raise ValueError("interval_seconds deve estar entre 0.5 e 60")
    engine = BehaviorEngine(window_seconds=max(60, watch_seconds + 5))
    first = collect_snapshot(proc_root)
    previous_processes: dict[int, dict[str, Any]] = {}
    previous_connections = set()
    alerts = []
    events: list[dict[str, Any]] = []
    asset = platform.node() or "unknown"
    samples = [first]

    def observe(snapshot: dict[str, Any], baseline: bool = False) -> None:
        current = snapshot.pop("_processes")
        for pid, process in current.items():
            if not baseline and _is_new_process_instance(previous_processes.get(pid), process):
                event = engine.ingest({
                    "type": "process_start",
                    "process_name": process["name"],
                    "path": process["_executable_path"],
                })
                events.append(_normalized_qic_event(
                    event, asset=asset, pid=pid, process_name=process["name"],
                    path=process["_executable_path"],
                    process_start_ticks=process["start_time_ticks"],
                ))
                if event["signals"]:
                    alerts.append({"pid": pid, **event})
        current_connections = set()
        for connection in snapshot["connections"]:
            key = (connection["protocol"], connection["local_address"], connection["local_port"],
                   connection["remote_address"], connection["remote_port"], connection["pid"])
            current_connections.add(key)
            if key in previous_connections:
                continue
            if connection["pid"] is not None:
                event = engine.ingest({
                    "type": "network_connect",
                    "process_name": connection["process"] or "",
                    "destination": f'{connection["remote_address"]}:{connection["remote_port"]}',
                })
                events.append(_normalized_qic_event(
                    event, asset=asset, pid=connection["pid"],
                    process_name=connection["process"] or "",
                    process_start_ticks=(current.get(connection["pid"]) or {}).get("start_time_ticks"),
                    remote_address=connection["remote_address"],
                    remote_port=connection["remote_port"],
                ))
                if event["signals"]:
                    alerts.append({"pid": connection["pid"], **event})
        previous_connections.clear()
        previous_connections.update(current_connections)
        previous_processes.clear()
        previous_processes.update(current)

    observe(first, baseline=True)
    started = time.monotonic()
    while watch_seconds and time.monotonic() - started < watch_seconds:
        remaining = watch_seconds - (time.monotonic() - started)
        time.sleep(min(interval_seconds, max(0, remaining)))
        sample = collect_snapshot(proc_root)
        observe(sample)
        sample.pop("_processes", None)
        samples.append(sample)
    qic_report = correlate(events)
    return {
        "schema": "lions.sentinel.report.v1",
        "mode": "bounded_read_only_watch" if watch_seconds else "read_only_snapshot",
        "watch_seconds_requested": watch_seconds,
        "samples": samples,
        "alerts": alerts,
        "events": events,
        "qic_correlation": qic_report,
        "summary": {
            "samples": len(samples),
            "processes_last_sample": samples[-1]["process_count"],
            "tcp_connections_last_sample": samples[-1]["tcp_connection_count"],
            "alerts": len(alerts),
        },
        "limitations": [
            "Somente metadados expostos pelo /proc; permissões podem ocultar processos e sockets.",
            "Amostragem pode não observar conexões muito breves entre intervalos.",
            "Conexão de shell é um sinal para revisão, não prova de invasão.",
            "Nenhum bloqueio, encerramento, quarentena ou alteração do sistema é executado.",
            "Não é serviço persistente: encerra ao concluir o período ou ao interromper o comando.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Lions Sentinel - observação defensiva Linux, somente leitura")
    parser.add_argument("--watch-seconds", type=int, default=0,
                        help="Duração opcional da observação (0 a 3600; padrão: captura única).")
    parser.add_argument("--interval", type=float, default=2.0,
                        help="Intervalo entre amostras em segundos (0.5 a 60).")
    parser.add_argument("--output", type=Path, default=Path.home() / "lions-sentinel-report.json")
    args = parser.parse_args(argv)
    try:
        report = run_sentinel(watch_seconds=args.watch_seconds, interval_seconds=args.interval)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(2, f"Falha no Sentinel: {type(error).__name__}: {error}\n")
    print(json.dumps(report["summary"], ensure_ascii=False))
    print(f"Relatório local: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
