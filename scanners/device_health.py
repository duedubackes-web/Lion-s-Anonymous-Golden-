"""Read-only diagnostics for SMART storage health and battery wear."""
from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MAX_SMART_DEVICES = 8
SMART_SCAN_TIMEOUT = 8
SMART_QUERY_TIMEOUT = 10


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None


def _integer(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        number = int(value, 10)
    except ValueError:
        return None
    return number


def inspect_batteries(root: Path = Path("/sys/class/power_supply")) -> dict[str, Any]:
    """Read battery capacity and health fields published by Linux power_supply."""
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return {"status": "unavailable", "count": 0, "batteries": []}

    batteries: list[dict[str, Any]] = []
    recommendations: list[str] = []
    for entry in entries:
        if (_read(entry / "type") or "").casefold() != "battery":
            continue

        capacity = _integer(_read(entry / "capacity"))
        if capacity is not None and not 0 <= capacity <= 100:
            capacity = None
        health = _read(entry / "health")
        status = _read(entry / "status")
        cycles = _integer(_read(entry / "cycle_count"))

        full = _integer(_read(entry / "energy_full"))
        design = _integer(_read(entry / "energy_full_design"))
        capacity_source = "energy"
        if not full or not design:
            full = _integer(_read(entry / "charge_full"))
            design = _integer(_read(entry / "charge_full_design"))
            capacity_source = "charge"
        health_percent = None
        if full is not None and design is not None and full > 0 and design > 0:
            health_percent = round(min(full / design * 100, 200), 1)

        battery = {
            "name": entry.name[:40],
            "status": status,
            "health": health,
            "charge_percent": capacity,
            "health_percent_of_design": health_percent,
            "health_percent_source": capacity_source if health_percent is not None else None,
            "cycle_count": cycles if cycles is not None and cycles >= 0 else None,
        }
        batteries.append(battery)

        normalized_health = (health or "").casefold()
        if normalized_health in {"dead", "overheat", "over voltage", "failure", "unspecified failure"}:
            recommendations.append(
                f"Bateria {entry.name}: o sistema reporta saúde '{health}'. Faça backup e procure avaliação técnica."
            )
        if health_percent is not None and health_percent < 60:
            recommendations.append(
                f"Bateria {entry.name}: capacidade estimada em {health_percent:.1f}% do valor de projeto; considere avaliação técnica."
            )
        elif health_percent is not None and health_percent < 80:
            recommendations.append(
                f"Bateria {entry.name}: capacidade estimada abaixo de 80% do valor de projeto; acompanhe a autonomia."
            )

    return {
        "status": "available" if batteries else "no_battery_detected",
        "count": len(batteries),
        "batteries": batteries,
        "recommendations": recommendations,
        "limitations": [
            "O kernel e o firmware podem omitir ciclo, capacidade de projeto ou estado de saúde.",
            "A estimativa compara capacidade atual e capacidade de projeto quando ambos são publicados; não é um teste laboratorial.",
        ],
    }


def _smart_device_inventory(binary: str) -> tuple[list[dict[str, str]], str | None]:
    try:
        result = subprocess.run(
            [binary, "--scan", "-j"],
            capture_output=True,
            text=True,
            timeout=SMART_SCAN_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], "smartctl_scan_timeout"
    except OSError:
        return [], "smartctl_scan_failed"

    try:
        payload = json.loads(result.stdout or "")
    except (json.JSONDecodeError, TypeError):
        return [], "smartctl_scan_unavailable"
    raw_devices = payload.get("devices", [])
    if not isinstance(raw_devices, list):
        return [], "smartctl_scan_unavailable"

    devices: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_devices:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        device_type = item.get("type")
        if not isinstance(name, str) or not name.startswith("/dev/") or len(name) > 127:
            continue
        if any(ord(char) < 32 for char in name):
            continue
        normalized_type = device_type if isinstance(device_type, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9,._:+-]{0,39}", device_type) else ""
        key = (name, normalized_type)
        if key in seen:
            continue
        seen.add(key)
        devices.append({"device": name, "device_type": normalized_type})
        if len(devices) >= MAX_SMART_DEVICES:
            break
    return devices, None


def _attribute_value(attribute: dict[str, Any]) -> int | None:
    raw = attribute.get("raw")
    if isinstance(raw, dict):
        value = raw.get("value")
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    value = attribute.get("value")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _parse_smart_health(payload: dict[str, Any]) -> dict[str, Any]:
    signals: list[str] = []
    severity = "unknown"
    smart_status = payload.get("smart_status")
    passed = smart_status.get("passed") if isinstance(smart_status, dict) else None
    if passed is False:
        severity = "critical"
        signals.append("SMART reports a failed health check.")
    elif passed is True:
        severity = "healthy"

    nvme = payload.get("nvme_smart_health_information_log")
    nvme = nvme if isinstance(nvme, dict) else {}
    critical_warning = nvme.get("critical_warning")
    if isinstance(critical_warning, int) and critical_warning != 0:
        severity = "critical"
        signals.append(f"NVMe critical_warning is {critical_warning}.")

    media_errors = nvme.get("media_errors")
    if isinstance(media_errors, int) and media_errors > 0:
        if severity != "critical":
            severity = "warning"
        signals.append(f"NVMe reports {media_errors} media error(s).")

    percentage_used = nvme.get("percentage_used")
    if isinstance(percentage_used, int) and percentage_used >= 100:
        if severity not in {"critical"}:
            severity = "warning"
        signals.append("NVMe endurance estimate reached or exceeded 100%.")

    available_spare = nvme.get("available_spare")
    spare_threshold = nvme.get("available_spare_threshold")
    if (
        isinstance(available_spare, int)
        and isinstance(spare_threshold, int)
        and available_spare < spare_threshold
    ):
        severity = "critical"
        signals.append("NVMe available spare is below its reported threshold.")

    attribute_alerts = []
    attributes = payload.get("ata_smart_attributes")
    table = attributes.get("table", []) if isinstance(attributes, dict) else []
    if isinstance(table, list):
        watched_ids = {5, 187, 197, 198}
        for item in table:
            if not isinstance(item, dict) or item.get("id") not in watched_ids:
                continue
            value = _attribute_value(item)
            if value is not None and value > 0:
                name = str(item.get("name") or f"attribute_{item.get('id')}")[:80]
                attribute_alerts.append({"name": name, "raw_value": value})
    if attribute_alerts:
        if severity not in {"critical"}:
            severity = "warning"
        signals.extend(
            f"ATA {row['name']} reports raw value {row['raw_value']}."
            for row in attribute_alerts
        )

    temperature = nvme.get("temperature")
    if not isinstance(temperature, (int, float)) or isinstance(temperature, bool):
        temperature = None

    if severity == "unknown" and nvme and isinstance(critical_warning, int) and critical_warning == 0:
        severity = "healthy"

    has_smart_data = (
        isinstance(smart_status, dict) and isinstance(passed, bool)
    ) or bool(nvme) or bool(table)

    return {
        "health": severity,
        "data_present": has_smart_data,
        "smart_passed": passed if isinstance(passed, bool) else None,
        "temperature_celsius": temperature,
        "nvme_percentage_used": percentage_used if isinstance(percentage_used, int) else None,
        "nvme_available_spare": available_spare if isinstance(available_spare, int) else None,
        "signals": signals,
    }


def inspect_smart_storage() -> dict[str, Any]:
    """Query bounded SMART health summaries; never writes or repairs storage."""
    binary = shutil.which("smartctl")
    if not binary:
        return {
            "status": "smartctl_not_installed",
            "device_count": 0,
            "devices": [],
            "limitations": ["Instale smartmontools por um canal oficial se quiser habilitar SMART; nenhum pacote é instalado pelo AURION."],
        }

    devices, inventory_error = _smart_device_inventory(binary)
    if inventory_error:
        return {
            "status": inventory_error,
            "device_count": 0,
            "devices": [],
            "limitations": ["A enumeração SMART não foi concluída; nenhum dispositivo foi consultado."],
        }
    if not devices:
        return {
            "status": "no_smart_devices_found",
            "device_count": 0,
            "devices": [],
            "limitations": ["O sistema não publicou dispositivos SMART compatíveis nesta consulta; isso não comprova falha do disco."],
        }

    reports: list[dict[str, Any]] = []
    for device in devices:
        command = [binary, "-j", "-H", "-A"]
        if device["device_type"]:
            command.extend(["-d", device["device_type"]])
        command.append(device["device"])
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=SMART_QUERY_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            reports.append({"device": device["device"], "health": "unavailable", "status": "query_timeout"})
            continue
        except OSError:
            reports.append({"device": device["device"], "health": "unavailable", "status": "query_failed"})
            continue

        try:
            payload = json.loads(result.stdout or "")
        except (json.JSONDecodeError, TypeError):
            reports.append({"device": device["device"], "health": "unavailable", "status": "query_failed"})
            continue
        parsed = _parse_smart_health(payload)
        reports.append({
            "device": device["device"],
            "health": parsed["health"],
            "smart_passed": parsed["smart_passed"],
            "temperature_celsius": parsed["temperature_celsius"],
            "nvme_percentage_used": parsed["nvme_percentage_used"],
            "nvme_available_spare": parsed["nvme_available_spare"],
            "signals": parsed["signals"],
            "status": "queried" if parsed["data_present"] else "query_incomplete",
        })

    successful_queries = sum(row["status"] == "queried" for row in reports)
    aggregate_status = (
        "queried" if successful_queries == len(reports) and reports
        else "partial" if successful_queries
        else "query_incomplete" if reports
        else "no_smart_devices_found"
    )
    return {
        "status": aggregate_status,
        "device_count": len(reports),
        "devices": reports,
        "limitations": [
            "SMART pode exigir permissões que o usuário atual não possui; o scanner não solicita elevação nem executa sudo.",
            "Adaptadores USB, RAID, controladores e firmware podem ocultar ou traduzir dados SMART.",
            "SMART é um indicador, não uma garantia de que o disco está íntegro; mantenha backups independentes.",
            "O AURION apenas consulta dados e não executa reparos, testes longos, formatação ou gravações no disco.",
        ],
    }


def scan_device_health() -> dict[str, Any]:
    """Combine Linux battery and bounded SMART diagnostics in a read-only report."""
    if platform.system() != "Linux":
        return {
            "product": "Aurion Device Health",
            "status": "limited_platform_support",
            "mode": "read-only",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "storage": {"status": "linux_only"},
            "batteries": {"status": "linux_only", "count": 0, "batteries": []},
            "recommendations": [
                "A leitura de bateria e inventário SMART deste módulo usa interfaces Linux; utilize ferramentas nativas do fabricante nesta plataforma."
            ],
        }

    storage = inspect_smart_storage()
    batteries = inspect_batteries()
    severities = [
        row.get("health")
        for row in storage.get("devices", [])
        if isinstance(row, dict)
    ]
    recommendations: list[str] = []
    known_health = [value for value in severities if value in {"healthy", "warning", "critical"}]
    if "critical" in severities:
        recommendations.append("ALERTA: SMART indicou condição crítica. Faça backup dos dados importantes imediatamente e procure avaliação técnica.")
    elif "warning" in severities:
        recommendations.append("SMART indicou sinais de atenção. Faça backup e acompanhe o dispositivo; não espere uma falha para proteger os dados.")
    if batteries.get("recommendations"):
        recommendations.extend(batteries["recommendations"])
    if storage.get("status") != "queried" or len(known_health) < len(severities):
        recommendations.append("A saúde SMART não foi confirmada para todos os dispositivos. Dados ausentes ou incompletos não significam que o armazenamento esteja saudável.")
    if not recommendations:
        recommendations.append("Os indicadores SMART consultados não publicaram alertas nesta amostra. Mantenha backups e monitore periodicamente.")

    return {
        "product": "Aurion Device Health",
        "mode": "read-only",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "storage": storage,
        "batteries": batteries,
        "recommendations": recommendations,
        "privacy": "Nenhum conteúdo de arquivo, número de série, UUID, senha ou dado pessoal é coletado ou enviado.",
    }
