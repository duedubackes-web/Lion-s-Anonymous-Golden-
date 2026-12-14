"""CPU performance diagnostics and explicit power-profile controls.

No overclocking, undervolting, kernel parameter edits or thermal-limit bypasses.
"""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanners.host_health import scan_host


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def _frequency_mhz(path: Path) -> float | None:
    raw = _read(path)
    if raw is None:
        return None
    try:
        return round(int(raw) / 1000, 1)
    except ValueError:
        return None


def inspect_cpu_scaling(
    cpu_root: Path = Path("/sys/devices/system/cpu"),
    thermal_root: Path = Path("/sys/class/thermal"),
) -> dict[str, Any]:
    """Read Linux CPUFreq policies and thermal zones without changing them."""
    policies = []
    for policy in sorted(cpu_root.glob("cpufreq/policy[0-9]*")):
        available = (_read(policy / "scaling_available_governors") or "").split()
        policies.append({
            "policy": policy.name,
            "driver": _read(policy / "scaling_driver"),
            "governor": _read(policy / "scaling_governor"),
            "available_governors": available,
            "current_mhz": _frequency_mhz(policy / "scaling_cur_freq"),
            "minimum_mhz": _frequency_mhz(policy / "scaling_min_freq"),
            "maximum_mhz": _frequency_mhz(policy / "scaling_max_freq"),
            "energy_preference": _read(policy / "energy_performance_preference"),
            "available_energy_preferences": (_read(policy / "energy_performance_available_preferences") or "").split(),
        })

    temperatures = []
    for zone in sorted(thermal_root.glob("thermal_zone[0-9]*")):
        raw = _read(zone / "temp")
        if raw is None:
            continue
        try:
            value = int(raw)
        except ValueError:
            continue
        # Linux thermal sysfs usually exposes millidegrees Celsius.
        celsius = round(value / 1000, 1) if abs(value) >= 1000 else round(float(value), 1)
        if celsius < -40 or celsius > 200:
            continue
        temperatures.append({
            "zone": zone.name,
            "sensor": _read(zone / "type") or "unknown",
            "temperature_celsius": celsius,
        })

    boost = _read(cpu_root / "cpufreq/boost")
    intel_no_turbo = _read(cpu_root / "intel_pstate/no_turbo")
    amd_status = _read(cpu_root / "amd_pstate/status")
    if boost in {"0", "1"}:
        turbo = boost == "1"
        turbo_source = "cpufreq/boost"
    elif intel_no_turbo in {"0", "1"}:
        turbo = intel_no_turbo == "0"
        turbo_source = "intel_pstate/no_turbo"
    else:
        turbo = None
        turbo_source = None

    return {
        "cpu_freq_policies": policies,
        "thermal_zones": temperatures,
        "turbo_or_boost_enabled": turbo,
        "turbo_status_source": turbo_source,
        "amd_pstate_status": amd_status,
        "limitations": [
            "Frequência e sensores dependem do driver e do firmware; valores ausentes não significam falha.",
            "Temperatura pode representar CPU, pacote, placa ou outro sensor; o tipo é preservado.",
            "O scanner não altera clock, tensão, governor, limites térmicos ou firmware.",
        ],
    }


def _power_profile_inventory() -> dict[str, Any]:
    binary = shutil.which("powerprofilesctl")
    if not binary:
        return {"available": False, "active": None, "profiles": [], "status": "powerprofilesctl_not_installed"}
    try:
        listed = subprocess.run([binary, "list"], capture_output=True, text=True, timeout=8, check=False)
        current = subprocess.run([binary, "get"], capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"available": True, "active": None, "profiles": [], "status": f"query_failed: {error}"}
    if listed.returncode != 0 or current.returncode != 0:
        return {"available": True, "active": None, "profiles": [], "status": "daemon_unavailable"}
    profiles = sorted(set(re.findall(
        r"(?m)^\s*[*-]?\s*(balanced|power-saver|performance)\s*:",
        listed.stdout or "",
    )))
    active = (current.stdout or "").strip().splitlines()[0] if (current.stdout or "").strip() else None
    if active not in {"balanced", "power-saver", "performance"}:
        active = None
    return {"available": True, "active": active, "profiles": profiles, "status": "ok"}


def _power_supply_state(root: Path = Path("/sys/class/power_supply")) -> dict[str, Any]:
    mains_online = False
    battery_discharging = False
    detected = False
    for item in root.glob("*"):
        supply_type = (_read(item / "type") or "").casefold()
        online = _read(item / "online")
        status = (_read(item / "status") or "").casefold()
        if supply_type in {"mains", "usb", "usb_c"}:
            detected = True
            mains_online = mains_online or online == "1"
        if supply_type == "battery":
            detected = True
            battery_discharging = battery_discharging or status == "discharging"
    return {
        "power_supply_detected": detected,
        "external_power_online": mains_online,
        "battery_discharging": battery_discharging,
    }


def scan_cpu_performance(interval: float = 0.25) -> dict[str, Any]:
    """Combine load, frequency, thermal and supported power-profile diagnostics."""
    if platform.system() != "Linux":
        return {
            "product": "Aurion CPU Performance Scanner",
            "status": "limited_platform_support",
            "host": scan_host(interval),
            "cpu_scaling": {"status": "Linux CPUFreq sysfs is unavailable on this platform"},
            "power_profiles": _power_profile_inventory(),
            "recommendations": [
                "Este módulo de frequência/governor é específico de Linux. Em outras plataformas, use as ferramentas nativas do fabricante.",
            ],
        }

    host = scan_host(interval)
    scaling = inspect_cpu_scaling()
    profiles = _power_profile_inventory()
    power = _power_supply_state()
    temperatures = [row["temperature_celsius"] for row in scaling["thermal_zones"]]
    highest_temp = max(temperatures) if temperatures else None

    recommendations = []
    if highest_temp is not None and highest_temp >= 85:
        recommendations.append("Temperatura elevada: não selecione performance; verifique ventilação, poeira, ventoinhas e carga.")
    elif highest_temp is not None and highest_temp >= 75:
        recommendations.append("Temperatura de atenção: monitore antes de aumentar o perfil de desempenho.")
    if profiles.get("active") == "power-saver":
        recommendations.append("O perfil power-saver está ativo. Balanced pode recuperar resposta sob demanda com menor custo térmico que performance.")
    if profiles.get("active") == "performance":
        recommendations.append("Performance está ativo. Monitore temperatura, ruído e consumo; retorne a balanced quando a carga terminar.")
    if not recommendations:
        recommendations.append("Balanced é a escolha inicial recomendada; performance só quando necessário, com ventilação e energia adequadas.")
    return {
        "product": "Aurion CPU Performance Scanner",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "read-only",
        "cpu_usage": host["cpu"],
        "memory": host["memory"],
        "top_processes": host["top_processes"],
        "storage": host["storage"],
        "cpu_scaling": scaling,
        "power_profiles": profiles,
        "power_supply": power,
        "recommendations": recommendations,
        "limitations": [
            "Perfis ajustam políticas suportadas pelo sistema; não aumentam a capacidade física do processador.",
            "Performance pode elevar consumo, temperatura e ruído e pode não existir em certos hardwares.",
            "Não há overclock, undervolting, desativação de proteção térmica nem escrita direta em sysfs.",
        ],
    }


def set_power_profile(profile: str, confirm: bool = False) -> dict[str, Any]:
    """Change a supported system power profile only with an explicit confirmation flag."""
    allowed = {"balanced", "power-saver", "performance"}
    if profile not in allowed:
        raise ValueError("profile must be balanced, power-saver or performance")
    if confirm is not True:
        raise ValueError("A alteração exige --confirm explícito.")
    if platform.system() != "Linux":
        raise RuntimeError("A alteração de perfil por powerprofilesctl é suportada apenas em Linux.")
    binary = shutil.which("powerprofilesctl")
    if not binary:
        raise RuntimeError("powerprofilesctl não está instalado.")
    inventory = _power_profile_inventory()
    if inventory["status"] != "ok":
        raise RuntimeError("power-profiles-daemon não está disponível.")
    if profile not in inventory["profiles"]:
        raise RuntimeError(f"O hardware não oferece o perfil {profile}.")

    if profile == "performance":
        diagnostic = inspect_cpu_scaling()
        temperatures = [row["temperature_celsius"] for row in diagnostic["thermal_zones"]]
        if temperatures and max(temperatures) >= 85:
            raise RuntimeError("Performance bloqueado: sensor reporta temperatura igual ou acima de 85 °C.")
        power = _power_supply_state()
        if power["battery_discharging"] and not power["external_power_online"]:
            raise RuntimeError("Performance bloqueado na bateria; conecte a alimentação ou selecione balanced.")

    previous = inventory["active"]
    result = subprocess.run([binary, "set", profile], capture_output=True, text=True, timeout=12, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "powerprofilesctl failed").strip()[:500]
        raise RuntimeError(detail)
    verified = _power_profile_inventory()
    if verified.get("active") != profile:
        raise RuntimeError("O comando foi aceito, mas a verificação não confirmou o perfil solicitado.")
    return {
        "status": "profile_changed",
        "previous_profile": previous,
        "active_profile": profile,
        "warning": "Perfis de alto desempenho podem elevar consumo, temperatura e ruído.",
    }
