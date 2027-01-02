"""Read-only Android device inventory and security posture audit over ADB.

No root, package installation, file extraction, network access, or device changes.
The JSON report is written locally and may contain an installed-app inventory.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

TIMEOUT_SECONDS = 15
PACKAGE_LINE = re.compile(r"^package:(?:[^=]*=)?([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)(?:\s+installer=([^\s]+))?\s*$")


class AuditError(RuntimeError):
    pass


def run_adb(adb: str, *args: str) -> str:
    try:
        result = subprocess.run(
            [adb, *args], capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError(f"Falha ao executar ADB: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[:500]
        raise AuditError(f"Comando ADB falhou ({result.returncode}): {detail}")
    return result.stdout.strip()


def parse_app_inventory(raw: str) -> List[Dict[str, str]]:
    apps: List[Dict[str, str]] = []
    for line in raw.splitlines():
        match = PACKAGE_LINE.match(line.strip())
        if match:
            apps.append({
                "package": match.group(1),
                "installer": match.group(2) or "not_reported",
            })
    return sorted(apps, key=lambda item: item["package"])


def classify_posture(properties: Dict[str, str], adb_enabled: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    if properties.get("ro.debuggable") == "1":
        findings.append({"id": "debuggable_build", "severity": "high", "detail": "ro.debuggable=1"})
    if properties.get("ro.secure") == "0":
        findings.append({"id": "secure_property_disabled", "severity": "high", "detail": "ro.secure=0"})
    verified = properties.get("ro.boot.verifiedbootstate", "").lower()
    if verified and verified not in {"green", "unknown"}:
        findings.append({"id": "verified_boot_not_green", "severity": "review", "detail": f"verified boot state: {verified}"})
    locked = properties.get("ro.boot.flash.locked")
    if locked == "0":
        findings.append({"id": "bootloader_unlocked", "severity": "review", "detail": "bootloader reports unlocked"})
    if adb_enabled == "1":
        findings.append({"id": "adb_enabled", "severity": "review", "detail": "USB debugging setting is enabled"})
    return findings


def collect(adb: str = "adb") -> Dict[str, Any]:
    devices = run_adb(adb, "devices")
    rows = [line.split("\\t", 1) for line in devices.splitlines()[1:] if line.strip()]
    connected = [row for row in rows if len(row) == 2 and row[1] == "device"]
    if len(connected) != 1:
        raise AuditError(
            "Conecte exatamente um Android com depuração USB autorizada. "
            "Estados encontrados: " + (", ".join(row[1] for row in rows if len(row) == 2) or "nenhum")
        )

    keys = (
        "ro.product.manufacturer", "ro.product.model", "ro.build.version.release",
        "ro.build.version.sdk", "ro.build.fingerprint", "ro.debuggable",
        "ro.secure", "ro.boot.verifiedbootstate", "ro.boot.flash.locked",
    )
    properties = {key: run_adb(adb, "shell", "getprop", key) for key in keys}
    adb_enabled = run_adb(adb, "shell", "settings", "get", "global", "adb_enabled")
    inventory_raw = run_adb(adb, "shell", "pm", "list", "packages", "-3", "-i")
    apps = parse_app_inventory(inventory_raw)

    return {
        "schema": "lions.android-device-audit.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "method": "read_only_adb_metadata_audit",
        "device": {
            "manufacturer": properties["ro.product.manufacturer"],
            "model": properties["ro.product.model"],
            "android_version": properties["ro.build.version.release"],
            "sdk": properties["ro.build.version.sdk"],
            "build_fingerprint": properties["ro.build.fingerprint"],
        },
        "security_posture": {
            key: properties[key] for key in (
                "ro.debuggable", "ro.secure", "ro.boot.verifiedbootstate",
                "ro.boot.flash.locked",
            )
        },
        "usb_debugging_enabled": adb_enabled == "1",
        "third_party_app_inventory": apps,
        "findings": classify_posture(properties, adb_enabled),
        "summary": {
            "third_party_apps_listed": len(apps),
            "posture_indicators": len(classify_posture(properties, adb_enabled)),
            "malware_scan_performed": False,
        },
        "limitations": [
            "Esta auditoria coleta metadados e postura de segurança; não lê nem analisa APKs.",
            "Nome do pacote ou instalador ausente/desconhecido não prova malware.",
            "Não detecta spyware avançado, abuso de acessibilidade ou código malicioso dentro de apps.",
            "O inventário de apps é dado pessoal; mantenha o JSON local e compartilhe apenas se desejar.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Auditoria Android ADB somente leitura.")
    parser.add_argument("--adb", default="adb", help="Caminho do executável adb")
    parser.add_argument("--output", required=True, help="Novo arquivo JSON de saída")
    args = parser.parse_args(argv)
    try:
        report = collect(args.adb)
        with Path(args.output).open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\\n")
    except (AuditError, OSError) as exc:
        parser.exit(1, f"Falha na auditoria Android: {exc}\\n")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
