"""AURION Agent Control Plane: autonomy budgets and human checkpoints.

Policy evaluator only. It never invokes tools or performs the requested action.
Unknown/invalid policy, exhausted budget, or high-impact actions fall back to
recommend_only. Intended to mediate future AI-agent integrations.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.agent-control-plane.v1"
RISK = {
    "read_inventory": 0,
    "analyze_local_file": 1,
    "lookup_public_hash": 2,
    "write_case_report": 2,
    "modify_endpoint": 10,
    "isolate_network": 10,
    "quarantine_file": 10,
    "suspend_process": 10,
}
DEFAULT_POLICY = {
    "mode": "recommend_only",
    "autonomy_budget": 5,
    "allowed_tools": ["read_inventory", "analyze_local_file", "lookup_public_hash", "write_case_report"],
    "hitl_required_for": ["modify_endpoint", "isolate_network", "quarantine_file", "suspend_process"],
    "max_single_action_cost": 2,
}


def evaluate_request(request: dict[str, Any], policy: dict[str, Any] | None = None,
                     budget_used: int = 0) -> dict[str, Any]:
    policy = policy if isinstance(policy, dict) else {}
    mode = policy.get("mode")
    tool = request.get("tool")
    if mode not in {"recommend_only", "supervised"}:
        reason = "invalid_policy_mode"
        mode = "recommend_only"
    elif not isinstance(tool, str) or tool not in RISK:
        reason = "unknown_tool"
    elif not isinstance(policy.get("allowed_tools", []), list) or tool not in policy.get("allowed_tools", []):
        reason = "tool_not_allowlisted"
    else:
        reason = None

    cost = RISK.get(tool, 100) if isinstance(tool, str) else 100
    budget = policy.get("autonomy_budget", 0)
    max_cost = policy.get("max_single_action_cost", 0)
    valid_budget = (isinstance(budget, int) and not isinstance(budget, bool)
                    and budget >= 0 and isinstance(budget_used, int)
                    and not isinstance(budget_used, bool) and budget_used >= 0)
    if not valid_budget:
        reason = reason or "invalid_autonomy_budget"
    elif budget_used + cost > budget:
        reason = reason or "autonomy_budget_exhausted"
    if not isinstance(max_cost, int) or isinstance(max_cost, bool) or cost > max_cost:
        reason = reason or "single_action_cost_exceeded"

    hitl_rules = policy.get("hitl_required_for", [])
    hitl = (tool in hitl_rules if isinstance(hitl_rules, list) else True) if isinstance(tool, str) else True
    if mode == "recommend_only":
        reason = reason or "policy_recommend_only"
    elif hitl:
        reason = reason or "human_approval_required"

    approved_for_execution = reason is None
    return {
        "schema": SCHEMA,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "request_id": str(request.get("request_id", "unspecified"))[:128],
        "tool": tool if isinstance(tool, str) else None,
        "risk_cost": cost,
        "budget": {"limit": budget if valid_budget else None,
                   "used": budget_used, "remaining": max(0, budget - budget_used - cost) if valid_budget else None},
        "policy_mode": mode,
        "hitl_checkpoint": {
            "required": bool(hitl),
            "status": "awaiting_human" if hitl else "not_required",
        },
        "decision": "eligible_for_separate_executor" if approved_for_execution else "recommend_only",
        "reason": reason or "policy_checks_passed",
        "tool_invoked": False,
        "fallback": "recommend_only",
        "limitations": ["Evaluator only; no tool call or endpoint change is performed."],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION agent control-plane policy evaluator.")
    parser.add_argument("request", type=Path, help="JSON containing a tool request.")
    parser.add_argument("--policy", type=Path, help="Optional JSON policy; defaults to recommend-only.")
    parser.add_argument("--budget-used", type=int, default=0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        request = json.loads(args.request.read_text(encoding="utf-8"))
        policy = json.loads(args.policy.read_text(encoding="utf-8")) if args.policy else None
        if not isinstance(request, dict) or (policy is not None and not isinstance(policy, dict)):
            raise ValueError("request/policy devem ser objetos JSON")
        result = evaluate_request(request, policy, args.budget_used)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha no Control Plane: {error}\n")
    print(json.dumps({"decision": result["decision"], "reason": result["reason"],
                      "tool_invoked": False}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
