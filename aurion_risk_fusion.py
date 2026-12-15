"""HIED-style feature fusion: endpoint scan features + optional CTI features.

CTI is one feature source, never a verdict. Missing/unavailable CTI is neutral.
No network calls are made by this module.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def fuse(scan: dict[str, Any], cti: dict[str, Any] | None = None) -> dict[str, Any]:
    cti_map = {}
    if isinstance(cti, dict):
        for row in cti.get("results", []):
            if isinstance(row, dict) and isinstance(row.get("sha256"), str):
                cti_map[row["sha256"].lower()] = row
    fused = []
    for row in (scan.get("results", []) + scan.get("file_results", [])):
        if not isinstance(row, dict):
            continue
        hashes = row.get("hashes") if isinstance(row.get("hashes"), dict) else {}
        sha = str(hashes.get("sha256") or "").lower()
        if row.get("status") != "scanned":
            continue
        static_score = row.get("risk_score", 0)
        if not isinstance(static_score, (int, float)) or isinstance(static_score, bool):
            static_score = 0
        static_score = max(0, min(100, int(static_score)))
        intel = cti_map.get(sha, {})
        pulse_count = intel.get("pulse_count", 0)
        if not isinstance(pulse_count, int) or isinstance(pulse_count, bool):
            pulse_count = 0
        # Feature engineering, not additive verdict: cap CTI contribution and
        # preserve the raw feature vector for later calibration.
        cti_feature = min(25, 5 * pulse_count) if intel.get("lookup_status") == "success" else 0
        fused_score = min(100, round(static_score * 0.8 + cti_feature))
        features = {
            "static_heuristic_score": static_score,
            "cti_lookup_status": intel.get("lookup_status", "not_queried"),
            "otx_pulse_count": pulse_count if intel.get("lookup_status") == "success" else None,
            "otx_feature_contribution": cti_feature,
            "yara_match_count": len(row.get("yara_matches", [])) if isinstance(row.get("yara_matches"), list) else 0,
            "high_entropy_section_count": len(
                row.get("binary_analysis", {}).get("high_entropy_sections", [])
            ) if isinstance(row.get("binary_analysis"), dict) else 0,
        }
        fused.append({
            "sha256": sha or None,
            "path": row.get("path"),
            "features": features,
            "fusion_score": fused_score,
            "risk_band": "high" if fused_score >= 70 else "review" if fused_score >= 30 else "low",
            "decision": "human_review_required" if fused_score >= 30 else "no_high_signal_observed",
            "explanation": [
                "Pontuação é fusão experimental de features, não probabilidade calibrada.",
                "CTI indisponível ou não consultado não reduz nem aumenta o risco.",
            ],
        })
    return {
        "schema": "aurion.risk-fusion.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "method": "HIED_feature_fusion_experimental",
        "cti_source": cti.get("provider") if isinstance(cti, dict) else None,
        "items": fused,
        "summary": {
            "items": len(fused),
            "high": sum(x["risk_band"] == "high" for x in fused),
            "review": sum(x["risk_band"] == "review" for x in fused),
            "low": sum(x["risk_band"] == "low" for x in fused),
        },
        "limitations": [
            "Pesos ainda não calibrados com corpus rotulado e validação independente.",
            "Contagem OTX depende da cobertura e atualização da comunidade.",
            "Não é score probabilístico, veredito de malware nem autorização de contenção.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Fusão explicável de features AURION + CTI.")
    parser.add_argument("scan_report", type=Path)
    parser.add_argument("--cti", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        scan = json.loads(args.scan_report.read_text(encoding="utf-8"))
        cti = json.loads(args.cti.read_text(encoding="utf-8")) if args.cti else None
        report = fuse(scan, cti)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha na fusão: {error}\n")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
