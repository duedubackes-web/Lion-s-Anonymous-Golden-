"""AURION Agent Policy Evaluator.

Fail-closed policy decision engine for a future tool gateway. It never invokes
tools, changes endpoints, or treats a decision as proof that an executor is safe.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.agent-control-plane.v2"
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
MANDATORY_HITL = {
    "modify_endpoint", "isolate_network", "quarantine_file", "suspend_process"
}
DEFAULT_POLICY = {
    "schema": "aurion.agent-control-policy.v1",
    "mode": "recommend_only",
    "autonomy_budget": 5,
    "allowed_tools": [
        "read_inventory", "analyze_local_file", "lookup_public_hash",
        "write_case_report",
    ],
    "hitl_required_for": sorted(MANDATORY_HITL),
    "max_single_action_cost": 2,
}


def _digest(value: Any) -> str:
    """Hash canonical JSON so later approvals can bind to exact inputs."""
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _validate_policy(policy: Any) -> str | None:
    if not isinstance(policy, dict):
        return "invalid_policy_type"
    if policy.get("schema") != "aurion.agent-control-policy.v1":
        return "invalid_policy_schema"
    if policy.get("mode") not in {"recommend_only", "supervised"}:
        return "invalid_policy_mode"

    budget = policy.get("autonomy_budget")
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 0:
        return "invalid_autonomy_budget"
    maximum = policy.get("max_single_action_cost")
    if not isinstance(maximum, int) or isinstance(maximum, bool) or maximum < 0:
        return "invalid_max_single_action_cost"

    allowed = policy.get("allowed_tools")
    if not isinstance(allowed, list):
        return "invalid_tool_allowlist"
    if any(not isinstance(item, str) or item not in RISK for item in allowed):
        return "invalid_tool_allowlist"
    if len(allowed) != len(set(allowed)):
        return "invalid_tool_allowlist"

    checkpoints = policy.get("hitl_required_for")
    if not isinstance(checkpoints, list):
        return "mandatory_human_checkpoint_missing"
    if any(not isinstance(item, str) or item not in RISK for item in checkpoints):
        return "mandatory_human_checkpoint_missing"
    if not MANDATORY_HITL.issubset(set(checkpoints)):
        return "mandatory_human_checkpoint_missing"
    return None


def evaluate_request(
    request: dict[str, Any],
    policy: dict[str, Any] | None = None,
    budget_used: int = 0,
) -> dict[str, Any]:
    """Return an authorization recommendation; never execute the request."""
    active_policy = DEFAULT_POLICY if policy is None else policy
    policy_error = _validate_policy(active_policy)
    request_error = None

    if not isinstance(request, dict):
        request_error = "invalid_request_type"
    elif not isinstance(request.get("tool"), str):
        request_error = "invalid_tool_name"
    elif request.get("tool") not in RISK:
        request_error = "unknown_tool"
    elif not isinstance(request.get("request_id", "unspecified"), str):
        request_error = "invalid_request_id"

    if not isinstance(budget_used, int) or isinstance(budget_used, bool) or budget_used < 0:
        budget_error = "invalid_budget_used"
        used = None
    else:
        budget_error = None
        used = budget_used

    try:
        request_hash = _digest(request)
    except (TypeError, ValueError):
        request_hash = None
        request_error = request_error or "request_not_canonical_json"
    try:
        policy_hash = _digest(active_policy)
    except (TypeError, ValueError):
        policy_hash = None
        policy_error = policy_error or "policy_not_canonical_json"

    tool = request.get("tool") if isinstance(request, dict) else None
    cost = RISK.get(tool, 100) if isinstance(tool, str) else 100
    reason = policy_error or request_error or budget_error

    if reason is None:
        if tool not in active_policy["allowed_tools"]:
            reason = "tool_not_allowlisted"
        elif used + cost > active_policy["autonomy_budget"]:
            reason = "autonomy_budget_exhausted"
        elif cost > active_policy["max_single_action_cost"]:
            reason = "single_action_cost_exceeded"

    hitl = tool in MANDATORY_HITL if isinstance(tool, str) else True
    if reason is None and active_policy["mode"] == "recommend_only":
        reason = "policy_recommend_only"
    elif reason is None and hitl:
        reason = "human_approval_required"

    eligible = reason is None
    budget_limit = (
        active_policy.get("autonomy_budget")
        if isinstance(active_policy, dict)
        and isinstance(active_policy.get("autonomy_budget"), int)
        and not isinstance(active_policy.get("autonomy_budget"), bool)
        else None
    )
    remaining = (
        max(0, budget_limit - used - cost)
        if budget_limit is not None and used is not None else None
    )
    request_id = request.get("request_id", "unspecified") if isinstance(request, dict) else "invalid"

    return {
        "schema": SCHEMA,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id[:128] if isinstance(request_id, str) else "invalid",
        "request_sha256": request_hash,
        "policy_sha256": policy_hash,
        "tool": tool if isinstance(tool, str) else None,
        "risk_cost": cost,
        "budget": {"limit": budget_limit, "used": used, "remaining": remaining},
        "policy_mode": active_policy.get("mode") if isinstance(active_policy, dict) else None,
        "hitl_checkpoint": {
            "required": bool(hitl),
            "status": "awaiting_human" if hitl else "not_required",
        },
        "decision": "eligible_for_separate_executor" if eligible else "deny_or_recommend_only",
        "reason": reason or "policy_checks_passed",
        "tool_invoked": False,
        "endpoint_changed": False,
        "fallback": "deny_or_recommend_only",
        "limitations": [
            "Evaluator only; no tool call or endpoint change is performed.",
            "A passing decision is not execution authorization until a separately "
            "authenticated gateway and executor enforce it.",
            "Human approval is mandatory for high-impact actions; this evaluator "
            "does not collect or authenticate that approval.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION fail-closed agent policy evaluator.")
    parser.add_argument("request", type=Path, help="JSON object describing one requested tool.")
    parser.add_argument("--policy", type=Path, help="Optional policy JSON; defaults to recommend-only.")
    parser.add_argument("--budget-used", type=int, default=0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        request_text = args.request.read_text(encoding="utf-8")
        if len(request_text.encode("utf-8")) > 1024 * 1024:
            raise ValueError("request excede 1 MiB")
        request = json.loads(request_text)
        policy = None
        if args.policy:
            policy_text = args.policy.read_text(encoding="utf-8")
            if len(policy_text.encode("utf-8")) > 1024 * 1024:
                raise ValueError("policy excede 1 MiB")
            policy = json.loads(policy_text)
        result = evaluate_request(request, policy, args.budget_used)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Falha no Policy Evaluator: {error}\n")
    print(json.dumps({
        "decision": result["decision"],
        "reason": result["reason"],
        "tool_invoked": False,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
