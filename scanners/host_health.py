"""Read-only host health and CPU diagnostics; no cleanup actions are performed."""
from __future__ import annotations

import os
import platform
import time
from pathlib import Path
from typing import Any


def _linux_cpu_times() -> tuple[int, int] | None:
    try:
        values = [int(value) for value in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
        if len(values) < 4:
            return None
        return sum(values), values[3] + (values[4] if len(values) > 4 else 0)
    except (OSError, ValueError, IndexError):
        return None


def _linux_memory() -> dict[str, Any]:
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, raw = line.split(":", 1)
            if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                values[key] = int(raw.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return {"status": "unavailable"}
    total = values.get("MemTotal")
    available = values.get("MemAvailable")
    if not total:
        return {"status": "unavailable"}
    return {
        "total_bytes": total,
        "available_bytes": available,
        "used_percent": round((1 - available / total) * 100, 1) if available is not None else None,
        "swap_total_bytes": values.get("SwapTotal"),
        "swap_free_bytes": values.get("SwapFree"),
    }


def _linux_process_snapshot() -> dict[int, dict[str, Any]]:
    snapshot: dict[int, dict[str, Any]] = {}
    proc = Path("/proc")
    try:
        entries = list(proc.iterdir())
    except OSError:
        return snapshot
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text()
            closing = raw.rfind(")")
            if closing < 0:
                continue
            name = raw[raw.find("(") + 1:closing]
            fields = raw[closing + 2:].split()
            # fields starts at proc stat field 3 (state); utime/stime are 14/15.
            ticks = int(fields[11]) + int(fields[12])
            rss = 0
            for line in (entry / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
                    break
            snapshot[int(entry.name)] = {"name": name[:120], "ticks": ticks, "rss_bytes": rss}
        except (OSError, ValueError, IndexError, PermissionError):
            continue
    return snapshot


def _linux_process_usage(interval: float) -> list[dict[str, Any]]:
    before = _linux_process_snapshot()
    time.sleep(interval)
    after = _linux_process_snapshot()
    ticks_per_second = os.sysconf("SC_CLK_TCK")
    cores = max(os.cpu_count() or 1, 1)
    rows = []
    for pid, current in after.items():
        previous = before.get(pid)
        if previous is None:
            cpu_percent = 0.0
        else:
            delta = max(current["ticks"] - previous["ticks"], 0)
            cpu_percent = round((delta / ticks_per_second) / interval / cores * 100, 1)
        rows.append({
            "pid": pid,
            "name": current["name"],
            "cpu_percent": cpu_percent,
            "rss_bytes": current["rss_bytes"],
        })
    return sorted(rows, key=lambda item: (-item["cpu_percent"], -item["rss_bytes"], item["pid"]))[:10]


def _psutil_snapshot(interval: float) -> dict[str, Any]:
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        return {"cpu_percent": None, "memory": {"status": "psutil unavailable"}, "top_processes": []}

    cpu_percent = psutil.cpu_percent(interval=interval)
    try:
        memory = psutil.virtual_memory()
        memory_report = {
            "total_bytes": memory.total,
            "available_bytes": memory.available,
            "used_percent": memory.percent,
        }
    except (OSError, AttributeError):
        memory_report = {"status": "unavailable"}

    processes = []
    try:
        for process in psutil.process_iter(["pid", "name", "memory_info"]):
            try:
                info = process.info
                rss = getattr(info.get("memory_info"), "rss", 0) or 0
                processes.append({
                    "pid": int(info["pid"]),
                    "name": str(info.get("name") or "unknown")[:120],
                    "rss_bytes": int(rss),
                })
            except (psutil.Error, KeyError, TypeError, ValueError):
                continue
    except (psutil.Error, OSError):
        pass
    processes.sort(key=lambda item: (-item["rss_bytes"], item["pid"]))
    return {"cpu_percent": round(float(cpu_percent), 1), "memory": memory_report, "top_processes": processes[:10]}


def scan_host(interval: float = 0.2) -> dict[str, Any]:
    """Collect bounded, read-only resource diagnostics for the current computer."""
    if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not 0.05 <= interval <= 2:
        raise ValueError("interval must be between 0.05 and 2 seconds")

    cpu_percent = None
    top_processes: list[dict[str, Any]] = []
    if platform.system() == "Linux":
        first = _linux_cpu_times()
        before_processes = _linux_process_snapshot()
        time.sleep(float(interval))
        second = _linux_cpu_times()
        after_processes = _linux_process_snapshot()
        if first and second:
            total_delta = max(second[0] - first[0], 0)
            idle_delta = max(second[1] - first[1], 0)
            cpu_percent = round((1 - idle_delta / total_delta) * 100, 1) if total_delta else None
        hz = os.sysconf("SC_CLK_TCK")
        cores = max(os.cpu_count() or 1, 1)
        rows = []
        for pid, current in after_processes.items():
            previous = before_processes.get(pid)
            delta = max(current["ticks"] - previous["ticks"], 0) if previous else 0
            rows.append({
                "pid": pid,
                "name": current["name"],
                "cpu_percent": round((delta / hz) / float(interval) / cores * 100, 1),
                "rss_bytes": current["rss_bytes"],
            })
        top_processes = sorted(rows, key=lambda item: (-item["cpu_percent"], -item["rss_bytes"], item["pid"]))[:10]
        memory = _linux_memory()
    else:
        snapshot = _psutil_snapshot(float(interval))
        cpu_percent = snapshot["cpu_percent"]
        memory = snapshot["memory"]
        top_processes = snapshot["top_processes"]

    try:
        load_average = [round(value, 2) for value in os.getloadavg()]
    except (AttributeError, OSError):
        load_average = None

    try:
        home = Path.home()
        usage = os.statvfs(home)
        total_bytes = usage.f_blocks * usage.f_frsize
        free_bytes = usage.f_bavail * usage.f_frsize
        storage = {
            "path": str(home),
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
            "used_percent": round((1 - free_bytes / total_bytes) * 100, 1) if total_bytes else None,
        }
    except (OSError, AttributeError):
        storage = {"status": "unavailable"}

    recommendations = []
    if cpu_percent is not None and cpu_percent >= 85:
        recommendations.append("CPU está sob carga elevada nesta amostra; confira os processos listados e repita a medição após alguns minutos.")
    if memory.get("used_percent") is not None and memory["used_percent"] >= 90:
        recommendations.append("Memória está muito ocupada; feche aplicativos que você reconhece e não utiliza.")
    if storage.get("used_percent") is not None and storage["used_percent"] >= 90:
        recommendations.append("Armazenamento está quase cheio; revise arquivos grandes e caches antes de remover qualquer item.")
    if not recommendations:
        recommendations.append("Nenhuma condição crítica foi identificada nesta amostra. Isso não substitui uma avaliação contínua.")
    return {
        "product": "Aurion Host Health Scanner",
        "mode": "read-only",
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": platform.python_version()},
        "cpu": {"usage_percent": cpu_percent, "logical_cores": os.cpu_count(), "load_average": load_average},
        "memory": memory,
        "storage": storage,
        "top_processes": top_processes,
        "recommendations": recommendations,
        "limitations": [
            "A CPU não é limpa por software; o scanner identifica carga e possíveis causas.",
            "Nenhum processo é encerrado e nenhum arquivo, cache ou aplicativo é removido.",
            "A lista de processos não inclui argumentos de linha de comando nem nomes de usuário.",
            "A amostra é pontual; temperatura e saúde física do cooler exigem sensores suportados pelo hardware.",
        ],
    }
