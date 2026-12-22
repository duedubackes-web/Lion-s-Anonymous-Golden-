"""AURION Device Health: read-only battery and power diagnostics.

Linux data comes from /sys/class/power_supply. Android support uses ADB only
to read `dumpsys battery`; it never changes device settings or pulls files.
All health conclusions are advisory and depend on values exposed by firmware.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.device-health.v1"


def _number(path: Path) -> int | None:
    try:
        raw = path.read_text(encoding="ascii", errors="strict").strip()
        return int(raw) if raw else None
    except (OSError, UnicodeError, ValueError):
        return None


def _text(path: Path) -> str | None:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
        return raw[:160] or None
    except OSError:
        return None


def _ratio_percent(full: int | None, design: int | None) -> float | None:
    if full is None or design is None or full <= 0 or design <= 0:
        return None
    return round(min(full / design * 100, 200.0), 1)


def _battery_health(capacity: int | None, temperature_c: float | None) -> tuple[str, list[dict[str, Any]]]:
    signals: list[dict[str, Any]] = []
    if temperature_c is not None and temperature_c >= 50:
        signals.append({"id": "battery_temperature_high", "severity": "high",
                        "detail": {"temperature_c": temperature_c},
                        "recommendation": "Interrompa cargas pesadas, desconecte o carregador se estiver aquecendo e procure assistência se persistir."})
    elif temperature_c is not None and temperature_c >= 45:
        signals.append({"id": "battery_temperature_elevated", "severity": "medium",
                        "detail": {"temperature_c": temperature_c},
                        "recommendation": "Monitore a temperatura e evite calor e carga intensa simultâneos."})
    if capacity is not None and capacity < 60:
        signals.append({"id": "battery_wear_high", "severity": "high",
                        "detail": {"estimated_capacity_percent": capacity},
                        "recommendation": "Considere avaliação técnica e possível substituição da bateria."})
        return "degraded", signals
    if capacity is not None and capacity < 80:
        signals.append({"id": "battery_wear_moderate", "severity": "medium",
                        "detail": {"estimated_capacity_percent": capacity},
                        "recommendation": "A autonomia pode estar reduzida; acompanhe a evolução e considere avaliação técnica."})
        return "wear_detected", signals
    if capacity is not None:
        return "reported_capacity_normal", signals
    return "unknown", signals


def inspect_linux(power_supply_root: Path = Path("/sys/class/power_supply")) -> dict[str, Any]:
    batteries: list[dict[str, Any]] = []
    adapters: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []
    try:
        entries = sorted(power_supply_root.iterdir(), key=lambda p: p.name)
    except OSError:
        entries = []

    for entry in entries:
        kind = (_text(entry / "type") or "").lower()
        if kind == "mains" or kind in {"usb", "usb_c", "wireless"}:
            online = _number(entry / "online")
            adapters.append({"name": entry.name, "type": kind, "online": bool(online) if online is not None else None})
            continue
        if kind != "battery":
            continue

        energy_full = _number(entry / "energy_full")
        energy_design = _number(entry / "energy_full_design")
        charge_full = _number(entry / "charge_full")
        charge_design = _number(entry / "charge_full_design")
        full = energy_full if energy_full is not None else charge_full
        design = energy_design if energy_design is not None else charge_design
        capacity = _ratio_percent(full, design)
        temp_raw = _number(entry / "temp")
        temperature_c = round(temp_raw / 10, 1) if temp_raw is not None else None
        power_now = _number(entry / "power_now")
        current_now = _number(entry / "current_now")
        voltage_now = _number(entry / "voltage_now")
        if power_now is None and current_now is not None and voltage_now is not None:
            power_now = abs(current_now * voltage_now) // 1_000_000
        power_w = round(abs(power_now) / 1_000_000, 3) if power_now is not None else None
        energy_now = _number(entry / "energy_now")
        if energy_now is None:
            charge_now = _number(entry / "charge_now")
            if charge_now is not None and voltage_now is not None:
                energy_now = charge_now * voltage_now // 1_000_000
        runtime_hours = round(energy_now / abs(power_now), 2) if energy_now is not None and power_now not in (None, 0) else None

        state, battery_signals = _battery_health(capacity, temperature_c)
        signals.extend({"battery": entry.name, **signal} for signal in battery_signals)
        cycles = _number(entry / "cycle_count")
        batteries.append({
            "name": entry.name, "manufacturer": _text(entry / "manufacturer"),
            "model": _text(entry / "model_name"), "serial": None,
            "status": _text(entry / "status"), "health_assessment": state,
            "capacity_percent_of_design": capacity, "capacity_source": "energy" if energy_full is not None and energy_design is not None else ("charge" if charge_full is not None and charge_design is not None else None),
            "capacity_full_raw": full, "capacity_design_raw": design,
            "capacity_unit": "kernel_sysfs_raw_units",
            "charge_percent": _number(entry / "capacity"),
            "temperature_c": temperature_c, "voltage_v": round(voltage_now / 1_000_000, 3) if voltage_now is not None else None,
            "power_draw_w": power_w, "estimated_runtime_hours": runtime_hours,
            "cycle_count": cycles,
        })

    if not batteries:
        signals.append({"id": "battery_telemetry_unavailable", "severity": "info",
                        "recommendation": "Nenhuma bateria foi exposta pelo kernel em /sys/class/power_supply; verifique se o dispositivo possui bateria e se o firmware disponibiliza telemetria."})
    if batteries and not any(item["capacity_percent_of_design"] is not None for item in batteries):
        signals.append({"id": "battery_design_capacity_unavailable", "severity": "info",
                        "recommendation": "O sistema não expôs capacidade cheia e capacidade de projeto; não é possível calcular desgaste confiável."})
    if not adapters:
        signals.append({"id": "external_power_telemetry_unavailable", "severity": "info",
                        "recommendation": "O estado do carregador/adaptador não foi exposto pelo kernel."})

    return {
        "schema": SCHEMA, "platform": "linux", "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True, "batteries": batteries, "power_adapters": adapters, "signals": signals,
        "smartctl_available": shutil.which("smartctl") is not None,
        "limitations": [
            "Estimativa de desgaste depende dos valores fornecidos pelo firmware; não é um teste físico da bateria.",
            "Autonomia estimada é uma aproximação instantânea e pode variar bastante com a carga de trabalho.",
            "Não executa SMART self-test, não instala pacotes, não altera energia e não aplica reparos.",
            "Nenhuma telemetria disponível não significa bateria saudável nem defeituosa.",
        ],
    }


def parse_android_battery(output: str) -> dict[str, Any]:
    def field(name: str) -> str | None:
        match = re.search(r"^\s*" + re.escape(name) + r"\s*:\s*(.*?)\s*$", output, re.I | re.M)
        return match.group(1) if match else None

    def integer(name: str) -> int | None:
        value = field(name)
        try:
            return int(value) if value is not None else None
        except ValueError:
            return None

    level, scale = integer("level"), integer("scale")
    charge = round(level / scale * 100, 1) if level is not None and scale not in (None, 0) else level
    status_code = integer("status")
    health_code = integer("health")
    status = {1: "unknown", 2: "charging", 3: "discharging", 4: "not_charging", 5: "full"}.get(status_code, "unknown")
    health = {1: "unknown", 2: "good", 3: "overheat", 4: "dead", 5: "over_voltage", 6: "failure", 7: "cold"}.get(health_code, "unknown")
    temp_raw = integer("temperature")
    temp_c = round(temp_raw / 10, 1) if temp_raw is not None else None
    signals = []
    if health in {"overheat", "dead", "over_voltage", "failure", "cold"}:
        signals.append({"id": "android_battery_health_warning", "severity": "high",
                        "detail": {"health": health},
                        "recommendation": "Verifique a temperatura e os alertas do Android; procure assistência se o estado persistir."})
    if temp_c is not None and temp_c >= 50:
        signals.append({"id": "android_battery_temperature_high", "severity": "high",
                        "detail": {"temperature_c": temp_c},
                        "recommendation": "Interrompa carga pesada e deixe o aparelho esfriar em local ventilado."})
    return {
        "schema": SCHEMA, "platform": "android", "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "batteries": [{
            "name": "Android battery", "status": status, "android_health_code": health_code,
            "health_assessment": health, "charge_percent": charge,
            "temperature_c": temp_c, "voltage_v": round(integer("voltage") / 1000, 3) if integer("voltage") is not None else None,
            "technology": field("technology"), "capacity_percent_of_design": None,
            "cycle_count": None, "power_draw_w": None, "estimated_runtime_hours": None,
        }],
        "power_adapters": [], "signals": signals,
        "limitations": [
            "dumpsys battery não fornece de forma padronizada capacidade de projeto, desgaste real, ciclos ou consumo instantâneo.",
            "A coleta depende de ADB autorizado e das informações expostas pela versão do Android.",
            "Nenhuma configuração do Android é alterada; o relatório não lê dados pessoais ou conteúdo de aplicativos.",
        ],
    }


def parse_android_security_metadata(properties_output: str, selinux_output: str = "") -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Extract a small allowlist of Android OS security properties; discard all others."""
    allowed = {
        "ro.product.manufacturer", "ro.product.model", "ro.build.version.release",
        "ro.build.version.sdk", "ro.build.version.security_patch", "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked", "ro.crypto.state",
    }
    values: dict[str, str] = {}
    for line in properties_output.splitlines():
        match = re.match(r"^\\[([^]]+)\\]:\\s*\\[(.*)\\]$", line.strip())
        if match and match.group(1) in allowed:
            values[match.group(1)] = match.group(2).strip()[:160]

    def get(key: str) -> str | None:
        value = values.get(key)
        return value or None

    locked_value = get("ro.boot.flash.locked")
    verified = get("ro.boot.verifiedbootstate")
    patch = get("ro.build.version.security_patch")
    selinux = selinux_output.strip().splitlines()[0][:40] if selinux_output.strip() else "unknown"
    patch_age_days = None
    if patch:
        try:
            patch_date = datetime.strptime(patch, "%Y-%m-%d").date()
            patch_age_days = max(0, (datetime.now(timezone.utc).date() - patch_date).days)
        except ValueError:
            patch = "unrecognized"

    metadata = {
        "manufacturer": get("ro.product.manufacturer"),
        "model": get("ro.product.model"),
        "android_version": get("ro.build.version.release"),
        "sdk_level": get("ro.build.version.sdk"),
        "security_patch": patch,
        "security_patch_age_days": patch_age_days,
        "verified_boot_state": verified,
        "bootloader_locked": True if locked_value == "1" else False if locked_value == "0" else None,
        "encryption_state": get("ro.crypto.state"),
        "selinux_mode": selinux,
        "serial_number_collected": False,
        "raw_properties_retained": False,
    }
    signals: list[dict[str, Any]] = []
    if verified and verified.lower() not in {"green", "unknown"}:
        signals.append({"id": "android_verified_boot_review", "severity": "medium",
                        "detail": {"verified_boot_state": verified},
                        "recommendation": "Revise o estado de Verified Boot nas configurações e na documentação do fabricante; estados diferentes de green precisam de contexto."})
    if metadata["bootloader_locked"] is False:
        signals.append({"id": "android_bootloader_unlocked", "severity": "medium",
                        "detail": {"bootloader_locked": False},
                        "recommendation": "Confirme se o desbloqueio foi intencional; não bloqueie novamente sem orientação específica do fabricante."})
    if selinux.lower() in {"permissive", "disabled"}:
        signals.append({"id": "android_selinux_not_enforcing", "severity": "high",
                        "detail": {"selinux_mode": selinux},
                        "recommendation": "Verifique a integridade do sistema e as configurações de segurança com o fabricante; não altere políticas às cegas."})
    if get("ro.crypto.state") == "unencrypted":
        signals.append({"id": "android_storage_unencrypted", "severity": "medium",
                        "detail": {"encryption_state": "unencrypted"},
                        "recommendation": "Verifique as opções de criptografia e proteção do dispositivo conforme o suporte do fabricante."})
    if patch_age_days is not None and patch_age_days >= 180:
        signals.append({"id": "android_security_patch_old", "severity": "medium",
                        "detail": {"security_patch": patch, "age_days": patch_age_days},
                        "recommendation": "Procure atualizações oficiais do fabricante; a disponibilidade depende do modelo e da operadora."})
    return metadata, signals


def inspect_android(adb_path: str = "adb", timeout: int = 12) -> dict[str, Any]:
    executable = shutil.which(adb_path)
    if not executable:
        raise RuntimeError("ADB não encontrado. Instale Android Platform Tools por uma fonte confiável ou importe um bugreport.")
    devices = subprocess.run([executable, "devices"], capture_output=True, text=True, timeout=timeout, check=False)
    connected = []
    for line in devices.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            connected.append(parts[0])
    if devices.returncode != 0:
        raise RuntimeError("Não foi possível consultar ADB: " + (devices.stderr.strip()[:300] or "erro desconhecido"))
    if len(connected) != 1:
        raise RuntimeError(f"É necessário exatamente um Android autorizado no ADB; encontrados: {len(connected)}.")
    result = subprocess.run([executable, "-s", connected[0], "shell", "dumpsys", "battery"],
                            capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError("Falha ao ler dumpsys battery: " + (result.stderr.strip()[:300] or "verifique a autorização USB."))
    report = parse_android_battery(result.stdout)
    properties = subprocess.run([executable, "-s", connected[0], "shell", "getprop"],
                                 capture_output=True, text=True, timeout=timeout, check=False)
    selinux = subprocess.run([executable, "-s", connected[0], "shell", "getenforce"],
                             capture_output=True, text=True, timeout=timeout, check=False)
    metadata, security_signals = parse_android_security_metadata(
        properties.stdout if properties.returncode == 0 else "",
        selinux.stdout if selinux.returncode == 0 else "",
    )
    report["device"] = metadata
    report["signals"].extend(security_signals)
    report["limitations"].append(
        "A triagem do Android lê somente propriedades públicas selecionadas do sistema e o modo SELinux; não lista apps, não lê arquivos pessoais e não executa testes de penetração."
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Device Health: bateria e energia em modo somente leitura.")
    parser.add_argument("target", choices=("linux", "android"), nargs="?", default="linux")
    parser.add_argument("--output", help="Novo arquivo JSON; não sobrescreve")
    args = parser.parse_args(argv)
    try:
        report = inspect_linux() if args.target == "linux" else inspect_android()
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            with Path(args.output).open("x", encoding="utf-8") as stream:
                stream.write(payload)
        else:
            sys.stdout.write(payload)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Falha no diagnóstico: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
