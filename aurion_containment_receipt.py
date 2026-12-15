"""Containment Receipt: pre-action governance record, no endpoint execution.

This module validates policy and simulates a proposed action. It deliberately
does not perform containment. HMAC is optional but required for a receipt to be
marked integrity_protected; the secret must be supplied via environment.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALLOWED_ACTIONS = {"isolate_network", "quarantine_file", "suspend_process"}
SCHEMA = "aurion.containment-receipt.v1"


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def simulate(action: str, target_ref: str, impact: dict[str, Any] | None = None) -> dict[str, Any]:
    impact = impact or {}
    # Conservative generic twin: simulation only, no system API calls.
    blocked = bool(impact.get("critical_service") or impact.get("evidence_only"))
    return {
        "digital_twin": "simulated",
        "action": action,
        "target_ref_sha256": hashlib.sha256(target_ref.encode("utf-8")).hexdigest(),
        "predicted_impact": "high" if blocked else "bounded_unverified",
        "critical_service": bool(impact.get("critical_service")),
        "evidence_only": bool(impact.get("evidence_only")),
        "simulation_passed": not blocked,
        "limitations": ["Modelo genérico; não reproduz o endpoint real nem garante ausência de impacto."],
    }


def create_receipt(*, case_id: str, action: str, target_ref: str,
                   mode: str = "monitor", confidence: float = 0.0,
                   threshold: float = 0.9, operator_approved: bool = False,
                   impact: dict[str, Any] | None = None,
                   previous_receipt_hash: str | None = None,
                   hmac_key: str | None = None) -> dict[str, Any]:
    if action not in ALLOWED_ACTIONS:
        raise ValueError("Ação não permitida")
    if mode not in {"monitor", "enforce"}:
        raise ValueError("Modo inválido")
    if not case_id or len(case_id) > 128 or not target_ref or len(target_ref) > 1024:
        raise ValueError("case_id/target_ref inválido")
    if not 0 <= confidence <= 1 or not 0 <= threshold <= 1:
        raise ValueError("confidence/threshold fora do intervalo")
    twin = simulate(action, target_ref, impact)
    gates = {
        "explicit_enforce_policy": mode == "enforce",
        "confidence_threshold_met": confidence >= threshold,
        "digital_twin_passed": twin["simulation_passed"],
        "operator_approved": bool(operator_approved),
    }
    eligible = all(gates.values())
    payload = {
        "schema": SCHEMA,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": case_id,
        "requested_action": action,
        "target_ref_sha256": twin["target_ref_sha256"],
        "policy_mode": mode,
        "confidence": confidence,
        "threshold": threshold,
        "gates": gates,
        "digital_twin": twin,
        "decision": "eligible_for_separate_human_controlled_executor" if eligible else "recommend_only",
        "execution_performed": False,
        "previous_receipt_hash": previous_receipt_hash,
        "integrity": {"algorithm": "HMAC-SHA256" if hmac_key else "SHA-256",
                      "status": "pending"},
    }
    digest = hashlib.sha256(_canonical(payload)).hexdigest()
    payload["receipt_sha256"] = digest
    if hmac_key:
        payload["integrity"]["hmac_sha256"] = hmac.new(
            hmac_key.encode("utf-8"), _canonical(payload), hashlib.sha256
        ).hexdigest()
        payload["integrity"]["status"] = "hmac_protected"
    else:
        payload["integrity"]["status"] = "hash_only_untrusted_without_external_anchor"
    return payload


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gera recibo prévio de contenção; não executa ação.")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--action", choices=sorted(ALLOWED_ACTIONS), required=True)
    parser.add_argument("--target-ref", required=True)
    parser.add_argument("--mode", choices=("monitor", "enforce"), default="monitor")
    parser.add_argument("--confidence", type=float, default=0.0)
    parser.add_argument("--threshold", type=float, default=0.9)
    parser.add_argument("--operator-approved", action="store_true")
    parser.add_argument("--critical-service", action="store_true")
    parser.add_argument("--evidence-only", action="store_true")
    parser.add_argument("--previous-receipt-hash")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    key = os.environ.get("AURION_RECEIPT_HMAC_KEY")
    try:
        receipt = create_receipt(
            case_id=args.case_id, action=args.action, target_ref=args.target_ref,
            mode=args.mode, confidence=args.confidence, threshold=args.threshold,
            operator_approved=args.operator_approved,
            impact={"critical_service": args.critical_service, "evidence_only": args.evidence_only},
            previous_receipt_hash=args.previous_receipt_hash, hmac_key=key,
        )
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(receipt, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha no recibo: {error}\n")
    print(json.dumps({"decision": receipt["decision"],
                      "execution_performed": False,
                      "receipt_sha256": receipt["receipt_sha256"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
