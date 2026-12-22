"""AURION Hardware Health: local, read-only Linux hardware triage."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.hardware-health.v1"
VIRTUAL_DISKS = ("loop", "ram", "zram", "dm-", "md")


def _read_int(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError, UnicodeError):
        return None


def inspect_memory(proc_root: Path = Path("/proc")) -> dict[str, Any]:
    values: dict[str, int] = {}
    try:
        for line in (proc_root / "meminfo").read_text(encoding="ascii").splitlines():
            key, _, raw = line.partition(":")
            parts = raw.split()
            if parts:
                try:
                    values[key] = int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
                except ValueError:
                    pass
    except OSError:
        pass
    total, available = values.get("MemTotal"), values.get("MemAvailable")
    swap_total, swap_free = values.get("SwapTotal"), values.get("SwapFree")
    used = total - available if total is not None and available is not None else None
    swap_used = swap_total - swap_free if swap_total is not None and swap_free is not None else None
    return {
        "total_bytes": total, "available_bytes": available, "used_bytes": used,
        "used_percent": round(used / total * 100, 1) if total and used is not None else None,
        "swap_total_bytes": swap_total, "swap_used_bytes": swap_used,
        "swap_used_percent": round(swap_used / swap_total * 100, 1) if swap_total and swap_used is not None else None,
        "source": "/proc/meminfo",
    }


def inspect_thermal(thermal_root: Path = Path("/sys/class/thermal")) -> list[dict[str, Any]]:
    results = []
    try:
        zones = sorted(thermal_root.glob("thermal_zone*"))
    except OSError:
        zones = []
    for zone in zones[:64]:
        raw = _read_int(zone / "temp")
        if raw is None:
            continue
        temp = round(raw / 1000, 1) if abs(raw) >= 1000 else float(raw)
        try:
            kind = (zone / "type").read_text(encoding="utf-8", errors="replace").strip()[:100]
        except OSError:
            kind = "unknown"
        severity = "high" if temp >= 90 else "medium" if temp >= 80 else "info"
        results.append({"zone": zone.name, "type": kind, "temperature_c": temp, "severity": severity})
    return results


def inspect_storage(home: Path | None = None, sys_block: Path = Path("/sys/block")) -> dict[str, Any]:
    target = (home or Path.home()).expanduser()
    try:
        usage = shutil.disk_usage(target)
        filesystem = {
            "path": str(target), "total_bytes": usage.total, "used_bytes": usage.used,
            "free_bytes": usage.free,
            "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else None,
        }
    except OSError as error:
        filesystem = {"path": str(target), "error": type(error).__name__}
    devices = []
    try:
        entries = sorted(sys_block.iterdir(), key=lambda p: p.name)
    except OSError:
        entries = []
    for entry in entries[:128]:
        name = entry.name
        if name.startswith(VIRTUAL_DISKS):
            continue
        sectors = _read_int(entry / "size")
        removable = _read_int(entry / "removable")
        devices.append({
            "name": name,
            "size_bytes_approx": sectors * 512 if sectors is not None else None,
            "removable": bool(removable) if removable is not None else None,
            "rotational": bool(_read_int(entry / "queue" / "rotational")) if _read_int(entry / "queue" / "rotational") is not None else None,
            "model": _read_optional(entry / "device" / "model"),
            "vendor": _read_optional(entry / "device" / "vendor"),
            "smart_status": "not_checked",
        })
    return {"filesystem": filesystem, "block_devices": devices}


def _read_optional(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()[:120] or None
    except OSError:
        return None


def inspect_smart(device_names: list[str], smartctl: str = "smartctl") -> list[dict[str, Any]]:
    executable = shutil.which(smartctl)
    if not executable:
        return [{"device": name, "status": "smartctl_not_installed"} for name in device_names]
    results = []
    for name in device_names:
        if not name or "/" in name or name.startswith("."):
            continue
        path = "/dev/" + name
        try:
            run = subprocess.run([executable, "-a", "-j", path], capture_output=True,
                                 text=True, timeout=15, check=False)
            try:
                payload = json.loads(run.stdout) if run.stdout.strip() else {}
            except json.JSONDecodeError:
                payload = {}
            smart = payload.get("smart_status") or {}
            nvme = payload.get("nvme_smart_health_information_log") or {}
            ata = payload.get("ata_smart_attributes") or {}
            attrs = ata.get("table") or []
            selected = {}
            for attr in attrs:
                key = str(attr.get("name", "")).lower()
                if key in {"reallocated_sector_ct", "current_pending_sector", "offline_uncorrectable", "temperature_celsius", "power_on_hours"}:
                    selected[key] = attr.get("raw", {}).get("value") if isinstance(attr.get("raw"), dict) else attr.get("raw")
            passed = smart.get("passed")
            critical = nvme.get("critical_warning")
            results.append({
                "device": name, "status": "read" if run.returncode in (0, 2) or payload else "unavailable",
                "smart_passed": passed, "nvme_critical_warning": critical,
                "nvme_temperature_c": nvme.get("temperature"),
                "nvme_available_spare_percent": nvme.get("available_spare"),
                "nvme_percentage_used": nvme.get("percentage_used"),
                "selected_ata_attributes": selected,
                "stderr": run.stderr.strip()[:240] or None,
                "note": "SMART/NVMe indicadores exigem interpretação conforme fabricante; ausência de dados não prova saúde.",
            })
        except subprocess.TimeoutExpired:
            results.append({"device": name, "status": "timeout"})
        except OSError as error:
            results.append({"device": name, "status": "error", "detail": type(error).__name__})
    return results


def build_report(home: Path | None = None, proc_root: Path = Path("/proc"),
                 thermal_root: Path = Path("/sys/class/thermal"),
                 sys_block: Path = Path("/sys/block")) -> dict[str, Any]:
    memory = inspect_memory(proc_root)
    thermal = inspect_thermal(thermal_root)
    storage = inspect_storage(home, sys_block)
    signals = []
    if memory["used_percent"] is not None and memory["used_percent"] >= 95:
        signals.append({"id": "memory_pressure_high", "severity": "high", "detail": {"used_percent": memory["used_percent"]}, "recommendation": "Identifique processos de alto consumo e salve o trabalho antes de encerrar qualquer processo manualmente."})
    elif memory["used_percent"] is not None and memory["used_percent"] >= 85:
        signals.append({"id": "memory_pressure_elevated", "severity": "medium", "detail": {"used_percent": memory["used_percent"]}, "recommendation": "Revise os processos de maior consumo; não execute limpeza artificial de RAM."})
    if storage["filesystem"].get("used_percent") is not None and storage["filesystem"]["used_percent"] >= 95:
        signals.append({"id": "storage_nearly_full", "severity": "high", "detail": {"used_percent": storage["filesystem"]["used_percent"]}, "recommendation": "Faça backup e revise arquivos grandes antes de remover qualquer item."})
    for zone in thermal:
        if zone["severity"] in {"high", "medium"}:
            signals.append({"id": "thermal_elevated", "severity": zone["severity"], "detail": zone, "recommendation": "Verifique ventilação, poeira e ventoinhas; se persistir, procure assistência técnica."})
    return {
        "schema": SCHEMA, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "platform": "linux", "read_only": True, "memory": memory,
        "thermal_zones": thermal, "storage": storage, "smart": [],
        "signals": signals,
        "limitations": [
            "Temperaturas dependem dos sensores expostos pelo kernel; não há leitura garantida de todos os componentes.",
            "SMART não é consultado sem a opção explícita --smart; a ferramenta smartctl não é instalada automaticamente.",
            "SMART/NVMe pode exigir privilégios e suporte do dispositivo; não foi executado autoteste.",
            "Este relatório é triagem, não diagnóstico físico nem garantia de ausência de defeitos.",
            "Nenhum processo é encerrado, arquivo removido, serviço alterado ou reparo aplicado.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Hardware Health: diagnóstico Linux somente leitura.")
    parser.add_argument("--output", help="Novo arquivo JSON; não sobrescreve.")
    parser.add_argument("--smart", action="store_true", help="Executar smartctl -a -j (leitura) nos discos detectados.")
    args = parser.parse_args(argv)
    report = build_report()
    if args.smart:
        names = [x["name"] for x in report["storage"]["block_devices"]]
        report["smart"] = inspect_smart(names)
        by_name = {x["device"]: x for x in report["smart"]}
        for device in report["storage"]["block_devices"]:
            device["smart_status"] = by_name.get(device["name"], {}).get("status", "not_checked")
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    try:
        if args.output:
            with Path(args.output).open("x", encoding="utf-8") as stream:
                stream.write(payload)
        else:
            sys.stdout.write(payload)
    except OSError as error:
        parser.exit(1, f"Falha ao gravar relatório: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
