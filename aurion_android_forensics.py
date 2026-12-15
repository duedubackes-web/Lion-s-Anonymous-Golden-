"""Read-only Android bugreport triage. Never extracts archive members to disk."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_INPUT_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 3000
MAX_ARCHIVE_TOTAL = 64 * 1024 * 1024
MAX_REPORT_BYTES = 12 * 1024 * 1024
PACKAGE_RE = re.compile(r"^\s*Package\s+\[([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\]", re.MULTILINE)
GRANT_RE = re.compile(r"(android\.permission\.[A-Z0-9_]+)\s*:\s*granted=(true|false)", re.I)
PROPERTY_RE = re.compile(r"^\s*(ro\.debuggable|ro\.secure|ro\.boot\.verifiedbootstate|ro\.boot\.flash\.locked)\s*[:=]\s*([^\s]+)", re.I | re.M)
ADB_RE = re.compile(r"\badb_enabled\s*[=:]\s*([01])", re.I)
SELINUX_RE = re.compile(r"\bSELinux\s+status\s*[:=]\s*(Enforcing|Permissive|Disabled)", re.I)

SENSITIVE_PERMISSIONS = {
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}
SENSITIVE_PERMISSION_KEYS = {permission.lower() for permission in SENSITIVE_PERMISSIONS}


def _read_report(path: Path) -> Tuple[str, str]:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError("Arquivo excede o limite de 128 MiB.")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("Arquivo ZIP contém membros demais.")
            if sum(item.file_size for item in members) > MAX_ARCHIVE_TOTAL:
                raise ValueError("Tamanho descompactado declarado excede 64 MiB.")
            candidates = [
                item for item in members
                if not item.is_dir()
                and Path(item.filename).name.lower().endswith(".txt")
                and "bugreport" in Path(item.filename).name.lower()
            ]
            if not candidates:
                raise ValueError("ZIP sem relatório bugreport .txt reconhecível.")
            candidate = sorted(candidates, key=lambda item: item.filename)[0]
            if candidate.file_size > MAX_REPORT_BYTES:
                raise ValueError("Relatório principal excede o limite de 12 MiB.")
            with archive.open(candidate) as stream:
                raw = stream.read(MAX_REPORT_BYTES + 1)
            if len(raw) > MAX_REPORT_BYTES:
                raise ValueError("Relatório principal excede o limite de 12 MiB.")
    else:
        if path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError("Relatório TXT excede o limite de 12 MiB.")
        raw = path.read_bytes()
    return raw.decode("utf-8", errors="replace"), digest.hexdigest()


def analyze_text(report: str, source_sha256: Optional[str] = None) -> Dict[str, Any]:
    packages: Dict[str, set] = {}
    current: Optional[str] = None
    for line in report.splitlines():
        match = PACKAGE_RE.match(line)
        if match:
            current = match.group(1)
            packages.setdefault(current, set())
        if current:
            for permission, granted in GRANT_RE.findall(line):
                normalized = permission.lower()
                if granted.lower() == "true" and normalized in SENSITIVE_PERMISSION_KEYS:
                    packages[current].add(permission)

    package_results = [
        {"package": name, "sensitive_permissions_granted": sorted(grants)}
        for name, grants in sorted(packages.items()) if grants
    ]
    permission_counts: Dict[str, int] = {}
    for item in package_results:
        for permission in item["sensitive_permissions_granted"]:
            permission_counts[permission] = permission_counts.get(permission, 0) + 1

    signals = []
    for key, value in PROPERTY_RE.findall(report):
        key, value = key.lower(), value.strip().lower()
        if key == "ro.debuggable" and value == "1":
            signals.append({"id": "debuggable_build", "severity": "high", "evidence": "ro.debuggable=1"})
        elif key == "ro.secure" and value == "0":
            signals.append({"id": "secure_property_disabled", "severity": "high", "evidence": "ro.secure=0"})
        elif key == "ro.boot.verifiedbootstate" and value not in {"green", "unknown"}:
            signals.append({"id": "verified_boot_not_green", "severity": "medium", "evidence": "verified boot state is not green"})
        elif key == "ro.boot.flash.locked" and value == "0":
            signals.append({"id": "bootloader_unlocked", "severity": "medium", "evidence": "bootloader lock property is 0"})

    adb = ADB_RE.search(report)
    if adb and adb.group(1) == "1":
        signals.append({"id": "adb_enabled", "severity": "review", "evidence": "adb_enabled=1"})
    selinux = SELINUX_RE.search(report)
    if selinux and selinux.group(1).lower() != "enforcing":
        signals.append({"id": "selinux_not_enforcing", "severity": "high", "evidence": "SELinux status is not Enforcing"})

    return {
        "schema": "aurion.android-triage.v1",
        "method": "read_only_bugreport_text_triage",
        "disclaimer": "Indicadores exigem validação no dispositivo; permissões concedidas não provam abuso nem comprometimento.",
        "source_sha256": source_sha256,
        "summary": {
            "packages_detected": len(packages),
            "packages_with_sensitive_grants": len(package_results),
            "sensitive_permission_grants": sum(permission_counts.values()),
            "security_indicators": len(signals),
        },
        "permission_counts": dict(sorted(permission_counts.items())),
        "packages": package_results,
        "security_indicators": signals,
        "limitations": [
            "Analisa somente o texto principal bugreport .txt; não extrai dados privados de aplicativos.",
            "A ausência de um indicador no relatório não comprova que a configuração esteja segura.",
            "O relatório pode conter dados pessoais; mantenha o arquivo e o resultado sob controle de acesso.",
        ],
    }


def analyze_file(filename: str) -> Dict[str, Any]:
    report, digest = _read_report(Path(filename))
    return analyze_text(report, digest)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Triagem local e não destrutiva de Android bugreport.")
    parser.add_argument("input", help="Bugreport TXT ou ZIP exportado pelo próprio dispositivo")
    parser.add_argument("--output", required=True, help="Novo JSON de saída; não sobrescreve")
    args = parser.parse_args(argv)
    try:
        result = analyze_file(args.input)
        with Path(args.output).open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, "Falha na triagem Android: " + str(error) + "\n")
    print(json.dumps(result["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
