"""Opt-in AlienVault OTX enrichment for SHA-256 indicators.

Only hashes are transmitted; files, paths, usernames and process metadata are
never uploaded. Network lookup requires both an explicit CLI consent flag and
an OTX API key in AURION_OTX_API_KEY.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HASH_RE = re.compile(r"^[a-fA-F0-9]{64}$")
API_URL = "https://otx.alienvault.com/api/v1/indicators/file/{}/general"


def _extract_hashes(report: dict[str, Any]) -> list[str]:
    found: set[str] = set()
    for item in (report.get("results", []) + report.get("file_results", [])):
        if not isinstance(item, dict):
            continue
        hashes = item.get("hashes")
        if isinstance(hashes, dict):
            value = hashes.get("sha256")
            if isinstance(value, str) and HASH_RE.fullmatch(value):
                found.add(value.lower())
    for item in report.get("file_findings", []):
        if isinstance(item, dict):
            value = item.get("sha256")
            if isinstance(value, str) and HASH_RE.fullmatch(value):
                found.add(value.lower())
    return sorted(found)


def lookup_hash(sha256: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    if not HASH_RE.fullmatch(sha256):
        raise ValueError("Indicador SHA-256 inválido")
    if not api_key or len(api_key) > 512:
        raise ValueError("Chave OTX ausente ou inválida")
    request = urllib.request.Request(
        API_URL.format(sha256.lower()),
        headers={"X-OTX-API-KEY": api_key, "Accept": "application/json",
                 "User-Agent": "AURION-CTI/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise RuntimeError(f"OTX HTTP {response.status}")
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise RuntimeError("Resposta OTX excedeu 1 MiB")
        data = json.loads(raw)
        pulse = data.get("pulse_info") if isinstance(data, dict) else {}
        pulse = pulse if isinstance(pulse, dict) else {}
        count = pulse.get("count", 0)
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            count = 0
        return {
            "sha256": sha256.lower(),
            "provider": "AlienVault OTX",
            "lookup_status": "success",
            "pulse_count": min(count, 1_000_000),
            "reputation": data.get("reputation") if isinstance(data.get("reputation"), int) else None,
            "indicator_type": "file",
            "feature_only": True,
        }
    except urllib.error.HTTPError as error:
        return {"sha256": sha256.lower(), "provider": "AlienVault OTX",
                "lookup_status": "http_error", "http_status": error.code,
                "feature_only": True}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, RuntimeError) as error:
        return {"sha256": sha256.lower(), "provider": "AlienVault OTX",
                "lookup_status": "unavailable", "error_type": type(error).__name__,
                "feature_only": True}


def enrich_report(report: dict[str, Any], api_key: str, consent: bool = False) -> dict[str, Any]:
    if not consent:
        raise PermissionError("Consulta externa exige --consent-hash-sharing explícito.")
    hashes = _extract_hashes(report)
    results = [lookup_hash(value, api_key) for value in hashes[:500]]
    return {
        "schema": "aurion.cti-otx.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "provider": "AlienVault OTX",
        "source_report_sha256": hashlib.sha256(
            json.dumps(report, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest(),
        "indicators_queried": len(results),
        "results": results,
        "privacy": "Somente hashes SHA-256 foram enviados; nenhum arquivo ou caminho foi transmitido.",
        "disclaimer": "Ausência de pulsos não prova arquivo benigno; presença de pulsos não prova comprometimento.",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Enriquecimento CTI OTX opcional por SHA-256.")
    parser.add_argument("scan_report", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--consent-hash-sharing", action="store_true",
                        help="Autoriza enviar hashes SHA-256 ao OTX.")
    args = parser.parse_args(argv)
    if not args.consent_hash_sharing:
        parser.error("Confirme o envio de hashes com --consent-hash-sharing.")
    key = os.environ.get("AURION_OTX_API_KEY", "")
    if not key:
        parser.error("Defina AURION_OTX_API_KEY no ambiente; nunca grave a chave no código.")
    try:
        source = json.loads(args.scan_report.read_text(encoding="utf-8"))
        result = enrich_report(source, key, consent=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError, PermissionError) as error:
        parser.exit(1, f"Falha no CTI: {error}\n")
    print(json.dumps({"indicators_queried": result["indicators_queried"],
                      "output": str(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
