"""Read-only Android diagnostics through an explicitly authorized ADB connection."""
from __future__ import annotations

import shutil
import subprocess
from typing import Any


def _run(args: list[str], timeout: int = 10) -> str:
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "ADB command failed").strip()[:500]
        raise RuntimeError(detail)
    return result.stdout.strip()


def _parse_devices(output: str) -> list[dict[str, str]]:
    devices = []
    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 2:
            devices.append({"serial": fields[0], "state": fields[1]})
    return devices


def _parse_battery(output: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().casefold()
        value = value.strip()
        if key in {"level", "scale", "status", "health", "temperature", "voltage"}:
            try:
                result[key] = int(value)
            except ValueError:
                result[key] = value[:80]
    if "temperature" in result:
        result["temperature_celsius"] = round(result["temperature"] / 10, 1) if isinstance(result["temperature"], int) else None
    return result


def _parse_data_filesystem(output: str) -> dict[str, Any]:
    lines = [line.split() for line in output.splitlines() if line.strip()]
    if len(lines) < 2:
        return {"status": "unavailable"}
    row = lines[-1]
    try:
        # df -k output: filesystem, total, used, available, use%, mounted-on.
        total_kb, used_kb, available_kb = map(int, row[1:4])
        percent_text = row[4].rstrip("%")
        percent = float(percent_text) if percent_text.isdigit() else round(used_kb / total_kb * 100, 1)
        return {
            "total_bytes": total_kb * 1024,
            "used_bytes": used_kb * 1024,
            "available_bytes": available_kb * 1024,
            "used_percent": percent,
        }
    except (ValueError, IndexError, ZeroDivisionError):
        return {"status": "unavailable"}


def scan_android(serial: str | None = None, timeout: int = 10) -> dict[str, Any]:
    """Inventory basic device health only; never reads personal files or changes settings."""
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 120:
        raise ValueError("timeout must be between 1 and 120 seconds")
    adb = shutil.which("adb")
    if not adb:
        return {
            "product": "Aurion Android Scanner",
            "status": "adb_not_installed",
            "recommendations": ["Instale Android SDK Platform Tools e conecte um aparelho próprio com depuração USB autorizada."],
            "limitations": ["Sem ADB, nenhum dado do dispositivo foi consultado."],
        }

    devices = _parse_devices(_run([adb, "devices", "-l"], timeout))
    authorized = [item for item in devices if item["state"] == "device"]
    if serial:
        selected = next((item for item in authorized if item["serial"] == serial), None)
        if selected is None:
            return {
                "product": "Aurion Android Scanner",
                "status": "device_not_authorized_or_not_found",
                "connected_devices": [{"state": item["state"], "serial_redacted": True} for item in devices],
                "recommendations": ["Confirme o aparelho selecionado e aprove a chave RSA do ADB na tela do próprio dispositivo."],
                "limitations": ["O scanner não tenta contornar a tela de autorização do Android."],
            }
    elif len(authorized) == 1:
        selected = authorized[0]
    elif len(authorized) > 1:
        return {
            "product": "Aurion Android Scanner",
            "status": "multiple_devices",
            "authorized_devices": len(authorized),
            "recommendations": ["Informe --serial com o identificador do aparelho que você possui e autorizou."],
        }
    else:
        return {
            "product": "Aurion Android Scanner",
            "status": "no_authorized_device",
            "connected_devices": [{"state": item["state"], "serial_redacted": True} for item in devices],
            "recommendations": ["Desbloqueie seu aparelho, conecte por USB e aceite a autorização de depuração exibida pelo Android."],
            "limitations": ["Nenhum dado pessoal ou do sistema foi acessado."],
        }

    device = selected["serial"]
    def adb_shell(*command: str) -> str:
        return _run([adb, "-s", device, "shell", *command], timeout)

    model = adb_shell("getprop", "ro.product.model")[:120]
    manufacturer = adb_shell("getprop", "ro.product.manufacturer")[:120]
    android_release = adb_shell("getprop", "ro.build.version.release")[:40]
    sdk = adb_shell("getprop", "ro.build.version.sdk")[:20]

    battery = _parse_battery(adb_shell("dumpsys", "battery"))
    storage = _parse_data_filesystem(adb_shell("df", "-k", "/data"))
    package_output = adb_shell("pm", "list", "packages", "-3")
    third_party_count = sum(1 for line in package_output.splitlines() if line.strip().startswith("package:"))

    recommendations = []
    if storage.get("used_percent") is not None and storage["used_percent"] >= 90:
        recommendations.append("Armazenamento do usuário está quase cheio. Revise Downloads, mídia e cache nas Configurações do Android; não apague dados de aplicativos sem backup.")
    if battery.get("temperature_celsius") is not None and battery["temperature_celsius"] >= 42:
        recommendations.append("A bateria reporta temperatura elevada. Interrompa tarefas pesadas e deixe o aparelho esfriar em local ventilado.")
    if not recommendations:
        recommendations.append("Nenhum limite de armazenamento ou temperatura definido pelo Aurion foi atingido nesta amostra.")

    return {
        "product": "Aurion Android Scanner",
        "status": "diagnostics_completed",
        "mode": "read-only",
        "device": {
            "manufacturer": manufacturer or None,
            "model": model or None,
            "android_release": android_release or None,
            "sdk": sdk or None,
            "serial": "redacted",
        },
        "battery": battery,
        "storage_data": storage,
        "third_party_package_count": third_party_count,
        "recommendations": recommendations,
        "limitations": [
            "A consulta é feita somente após autorização ADB no próprio aparelho.",
            "O scanner não lê fotos, mensagens, documentos, senhas, microfone ou câmera.",
            "Nenhum aplicativo é desinstalado e nenhum cache ou dado é apagado.",
            "O número de pacotes de terceiros é apenas um inventário; não é uma classificação de malware.",
            "Compatibilidade e campos disponíveis variam conforme fabricante e versão do Android.",
        ],
    }
