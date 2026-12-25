"""AURION Performance Advisor: read-only CPU, memory and thermal telemetry.

This module measures and recommends; it never changes CPU governors, clocks,
voltage, power profiles, processes, kernel caches or security settings.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _cpu_counters(proc_root: Path) -> tuple[int, int] | None:
    try:
        fields = (proc_root / "stat").read_text(encoding="ascii").splitlines()[0].split()
        if fields[0] != "cpu":
            return None
        values = [int(value) for value in fields[1:]]
        total = sum(values)
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return total, idle
    except (OSError, ValueError, IndexError):
        return None


def _process_counters(proc_root: Path) -> dict[int, tuple[str, int, int]]:
    found: dict[int, tuple[str, int, int]] = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            end = raw.rfind(")")
            if end < 0:
                continue
            name = raw[raw.find("(") + 1:end][:100]
            fields = raw[end + 1:].split()
            ticks = int(fields[11]) + int(fields[12])
            rss_pages = max(0, int(fields[21]))
            found[int(entry.name)] = (name, ticks, rss_pages * os.sysconf("SC_PAGE_SIZE"))
        except (OSError, ValueError, IndexError):
            continue
    return found


def _memory(proc_root: Path) -> dict[str, int | float | None]:
    values: dict[str, int] = {}
    try:
        for line in (proc_root / "meminfo").read_text(encoding="ascii").splitlines():
            key, _, raw = line.partition(":")
            parts = raw.split()
            if parts:
                values[key] = int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
    except (OSError, ValueError):
        pass
    total, available = values.get("MemTotal"), values.get("MemAvailable")
    return {
        "total_bytes": total, "available_bytes": available,
        "used_percent": round((total - available) / total * 100, 1)
        if total and available is not None else None,
    }


def _cpu_frequency(sys_root: Path) -> dict[str, Any]:
    rows = []
    base = sys_root / "devices/system/cpu"
    try:
        cpus = sorted(base.glob("cpu[0-9]*"), key=lambda p: p.name)
    except OSError:
        cpus = []
    for cpu in cpus:
        freq = cpu / "cpufreq/scaling_cur_freq"
        governor = cpu / "cpufreq/scaling_governor"
        try:
            khz = int(freq.read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            khz = None
        try:
            mode = governor.read_text(encoding="ascii").strip()[:40]
        except OSError:
            mode = None
        if khz is not None or mode is not None:
            rows.append({"cpu": cpu.name, "current_mhz": round(khz / 1000, 1) if khz else None,
                         "governor": mode})
    return {"available": bool(rows), "cores": rows[:128]}


def recommendations(cpu_percent: float | None, memory_percent: float | None,
                    load_average: list[float] | None, logical_cpus: int | None) -> list[dict[str, str]]:
    advice = []
    if cpu_percent is not None and cpu_percent >= 90:
        advice.append({"priority": "high", "area": "CPU",
                       "action": "Identifique o processo responsável e verifique se a carga é esperada; não encerre processos automaticamente."})
    if memory_percent is not None and memory_percent >= 90:
        advice.append({"priority": "high", "area": "RAM",
                       "action": "Revise os maiores consumidores e feche apenas aplicativos que você reconhece; não force a limpeza de cache do kernel."})
    if load_average and logical_cpus and load_average[0] > logical_cpus * 1.5:
        advice.append({"priority": "medium", "area": "Carga",
                       "action": "A carga média está elevada para a quantidade de CPUs; verifique tarefas em segundo plano e temperatura."})
    if not advice:
        advice.append({"priority": "info", "area": "Sistema",
                       "action": "Nenhuma pressão crítica detectada nesta amostra; mantenha atualizações e monitore tendências."})
    return advice


def inspect_performance(proc_root: Path = Path("/proc"),
                        sys_root: Path = Path("/sys"),
                        interval: float = 0.5) -> dict[str, Any]:
    if interval < 0.1 or interval > 5:
        raise ValueError("Intervalo deve ficar entre 0,1 e 5 segundos.")
    before = _cpu_counters(proc_root)
    processes_before = _process_counters(proc_root)
    time.sleep(interval)
    after = _cpu_counters(proc_root)
    processes_after = _process_counters(proc_root)
    cpu_percent = None
    if before and after:
        delta_total = after[0] - before[0]
        delta_idle = after[1] - before[1]
        if delta_total > 0:
            cpu_percent = round(max(0.0, min(100.0, (delta_total - delta_idle) / delta_total * 100)), 1)
    total_delta = (after[0] - before[0]) if before and after else 0
    logical = os.cpu_count()
    process_rows = []
    if total_delta > 0:
        for pid, (name, ticks, rss) in processes_after.items():
            old = processes_before.get(pid)
            if old:
                delta = max(0, ticks - old[1])
                process_rows.append({"pid": pid, "name": name,
                                     "cpu_percent": round(delta / total_delta * (logical or 1) * 100, 1),
                                     "rss_bytes": rss})
    process_rows.sort(key=lambda row: (row["cpu_percent"], row["rss_bytes"]), reverse=True)
    memory = _memory(proc_root)
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except (AttributeError, OSError):
        load = None
    advice = recommendations(cpu_percent, memory.get("used_percent"), load, logical)
    return {
        "schema": "aurion.performance-advisor.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.system(), "logical_cpus": logical,
        "cpu_percent_sample": cpu_percent, "load_average_1_5_15": load,
        "memory": memory, "cpu_frequency": _cpu_frequency(sys_root),
        "top_processes_by_sampled_cpu": process_rows[:10],
        "recommendations": advice,
        "actions_performed": [],
        "policy": "read_only_measurement; no overclock, undervolt, process termination, governor changes or cache dropping",
        "note": "Uma amostra curta não substitui análise de tendência; frequências e sensores podem não estar disponíveis.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Performance Advisor — diagnóstico sem alterações.")
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = inspect_performance(interval=args.interval)
        if args.output:
            with args.output.expanduser().open("x", encoding="utf-8") as stream:
                json.dump(report, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha no Performance Advisor: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
