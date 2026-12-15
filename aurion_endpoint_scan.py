"""AURION endpoint inventory: read-only Linux diagnostics.

This module inventories process metadata, memory, filesystems and listening TCP
ports. It does not kill processes, change settings, clean caches or access user
file contents. Results are indicators for human review, not a malware verdict.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA = "aurion.endpoint.scan.v1"


def _read_text(path: Path, limit: int = 4096) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except (OSError, PermissionError):
        return ""


def _parse_meminfo(proc_root: Path) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in _read_text(proc_root / "meminfo", 65536).splitlines():
        key, sep, raw = line.partition(":")
        if not sep:
            continue
        parts = raw.strip().split()
        if not parts:
            continue
        try:
            amount = int(parts[0])
        except ValueError:
            continue
        values[key] = amount * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
    return values


def _process_inventory(proc_root: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return items
    for entry in entries:
        if not entry.name.isdigit():
            continue
        status = _read_text(entry / "status", 16384)
        fields: dict[str, str] = {}
        for line in status.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                fields[key] = value.strip()
        try:
            pid = int(entry.name)
        except ValueError:
            continue
        try:
            exe = os.readlink(entry / "exe")
        except OSError:
            exe = None
        try:
            uid = int(fields.get("Uid", "0").split()[0])
        except (ValueError, IndexError):
            uid = None
        try:
            ppid = int(fields.get("PPid", "0"))
        except ValueError:
            ppid = None
        name = fields.get("Name") or _read_text(entry / "comm", 256).strip() or "unknown"
        items.append({
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "name": name[:256],
            "exe": exe[:1024] if exe else None,
            "state": fields.get("State", "")[:64],
        })
    return sorted(items, key=lambda item: item["pid"])


def _parse_proc_net_tcp(proc_root: Path) -> list[dict[str, Any]]:
    """Return listening TCP sockets; no remote traffic or payload is inspected."""
    found: list[dict[str, Any]] = []
    for table in ("net/tcp", "net/tcp6"):
        lines = _read_text(proc_root / table, 2_000_000).splitlines()[1:]
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":  # TCP_LISTEN
                continue
            try:
                address, port_hex = fields[1].rsplit(":", 1)
                port = int(port_hex, 16)
            except (ValueError, IndexError):
                continue
            found.append({
                "table": "tcp6" if table.endswith("tcp6") else "tcp",
                "local_address_hex": address,
                "port": port,
                "state": "LISTEN",
            })
    return sorted(found, key=lambda item: (item["table"], item["port"], item["local_address_hex"]))


def _filesystem_inventory(mounts_file: Path = Path("/proc/self/mounts")) -> list[dict[str, Any]]:
    """Inventory mounted local disk filesystems; ignore pseudo and network mounts."""
    local_types = {
        "ext2", "ext3", "ext4", "btrfs", "xfs", "vfat", "exfat",
        "ntfs", "ntfs3", "fuseblk", "zfs",
    }
    mounts: set[str] = set()
    try:
        for line in mounts_file.read_text(encoding="utf-8", errors="replace").splitlines():
            fields = line.split()
            if len(fields) < 3 or fields[2] not in local_types:
                continue
            mount = (fields[1].replace("\\040", " ")
                     .replace("\\011", "\\t").replace("\\134", "\\\\"))
            mounts.add(mount)
    except OSError:
        mounts.update(m for m in ("/", "/home", "/tmp", "/var") if os.path.exists(m))
    items: list[dict[str, Any]] = []
    for mount in sorted(mounts):
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        percent = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
        items.append({
            "mountpoint": mount,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "used_percent": percent,
        })
    return items


def scan_endpoint(proc_root: Path = Path("/proc")) -> dict[str, Any]:
    """Collect a read-only snapshot. proc_root is injectable for deterministic tests."""
    memory = _parse_meminfo(proc_root)
    processes = _process_inventory(proc_root)
    listeners = _parse_proc_net_tcp(proc_root)
    filesystems = _filesystem_inventory()

    signals: list[dict[str, Any]] = []
    total = memory.get("MemTotal")
    available = memory.get("MemAvailable")
    if total and available is not None:
        used_percent = round((total - available) / total * 100, 1)
        if used_percent >= 90:
            signals.append({
                "category": "memory_pressure",
                "severity": "medium",
                "title": "Uso de memória elevado",
                "detail": {"used_percent": used_percent},
            })
    for fs in filesystems:
        if fs["used_percent"] >= 90:
            signals.append({
                "category": "filesystem_pressure",
                "severity": "medium",
                "title": "Partição com pouco espaço livre",
                "detail": {"mountpoint": fs["mountpoint"], "used_percent": fs["used_percent"]},
            })
    missing_exe = [p["pid"] for p in processes if not p["exe"]]
    if missing_exe:
        signals.append({
            "category": "process_executable_unavailable",
            "severity": "info",
            "title": "Executável de processo não pôde ser consultado",
            "detail": {"pids": missing_exe[:50], "count": len(missing_exe)},
        })

    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "metrics": {
            "process_count": len(processes),
            "listening_tcp_count": len(listeners),
            "filesystems": filesystems,
            "memory_bytes": {
                "total": total,
                "available": available,
                "cached": memory.get("Cached"),
                "buffers": memory.get("Buffers"),
            },
        },
        "processes": processes,
        "listening_tcp": listeners,
        "signals": signals,
        "limitations": [
            "Inventário pontual; não é monitoramento contínuo.",
            "Não substitui EDR, análise YARA, eBPF ou antivírus comercial.",
            "Portas listadas não são classificadas como maliciosas por si só.",
            "Permissões do usuário podem ocultar metadados de processos.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION: diagnóstico Linux somente leitura.")
    parser.add_argument("command", choices=("scan",), nargs="?", default="scan")
    parser.add_argument("--output", help="arquivo JSON de saída; omita para stdout")
    args = parser.parse_args(argv)
    report = scan_endpoint()
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        destination = Path(args.output)
        if destination.exists():
            parser.error(f"o arquivo já existe; escolha outro caminho: {destination}")
        try:
            destination.write_text(payload, encoding="utf-8")
        except OSError as error:
            parser.exit(1, f"falha ao gravar relatório: {error}\n")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
