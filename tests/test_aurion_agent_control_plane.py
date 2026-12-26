import json
import tempfile
import unittest
from pathlib import Path

import aurion_agent_control_plane as gateway


def policy(**overrides):
    value = {
        "schema": "aurion.agent-control-policy.v1",
        "mode": "supervised",
        "autonomy_budget": 5,
        "allowed_tools": [
            "read_inventory", "analyze_local_file",
            "lookup_public_hash", "write_case_report",
        ],
        "hitl_required_for": sorted(gateway.MANDATORY_HITL),
        "max_single_action_cost": 2,
    }
    value.update(overrides)
    return value


class AgentPolicyEvaluatorTests(unittest.TestCase):
    def test_safe_allowlisted_request_is_only_eligible_for_separate_executor(self):
        result = gateway.evaluate_request(
            {"request_id": "r-1", "tool": "analyze_local_file"}, policy()
        )
        self.assertEqual(result["decision"], "eligible_for_separate_executor")
        self.assertEqual(result["reason"], "policy_checks_passed")
        self.assertFalse(result["tool_invoked"])
        self.assertFalse(result["endpoint_changed"])

    def test_default_policy_never_authorizes_execution(self):
        result = gateway.evaluate_request({"tool": "read_inventory"})
        self.assertEqual(result["decision"], "deny_or_recommend_only")
        self.assertEqual(result["reason"], "policy_recommend_only")

    def test_unknown_tool_fails_closed(self):
        result = gateway.evaluate_request({"tool": "run_shell"}, policy())
        self.assertEqual(result["reason"], "unknown_tool")

    def test_tool_outside_allowlist_is_denied(self):
        result = gateway.evaluate_request(
            {"tool": "write_case_report"}, policy(allowed_tools=["read_inventory"])
        )
        self.assertEqual(result["reason"], "tool_not_allowlisted")

    def test_high_impact_tool_always_requires_human_checkpoint(self):
        p = policy(
            allowed_tools=["quarantine_file"],
            max_single_action_cost=10,
            autonomy_budget=20,
        )
        result = gateway.evaluate_request({"tool": "quarantine_file"}, p)
        self.assertEqual(result["reason"], "human_approval_required")
        self.assertTrue(result["hitl_checkpoint"]["required"])

    def test_policy_cannot_remove_mandatory_human_checkpoints(self):
        result = gateway.evaluate_request(
            {"tool": "read_inventory"},
            policy(hitl_required_for=["quarantine_file"]),
        )
        self.assertEqual(result["reason"], "mandatory_human_checkpoint_missing")

    def test_boolean_budget_is_not_accepted_as_integer(self):
        result = gateway.evaluate_request(
            {"tool": "read_inventory"}, policy(autonomy_budget=True)
        )
        self.assertEqual(result["reason"], "invalid_autonomy_budget")

    def test_exhausted_budget_is_denied(self):
        result = gateway.evaluate_request(
            {"tool": "analyze_local_file"}, policy(), budget_used=5
        )
        self.assertEqual(result["reason"], "autonomy_budget_exhausted")

    def test_request_fingerprint_changes_when_arguments_change(self):
        first = gateway.evaluate_request(
            {"tool": "analyze_local_file", "path": "/tmp/a"}, policy()
        )
        second = gateway.evaluate_request(
            {"tool": "analyze_local_file", "path": "/tmp/b"}, policy()
        )
        self.assertNotEqual(first["request_sha256"], second["request_sha256"])

    def test_policy_fingerprint_changes_when_policy_changes(self):
        first = gateway.evaluate_request({"tool": "read_inventory"}, policy())
        second = gateway.evaluate_request(
            {"tool": "read_inventory"}, policy(autonomy_budget=4)
        )
        self.assertNotEqual(first["policy_sha256"], second["policy_sha256"])

    def test_non_object_request_fails_closed(self):
        result = gateway.evaluate_request(["not", "an", "object"], policy())
        self.assertEqual(result["reason"], "invalid_request_type")
        self.assertEqual(result["decision"], "deny_or_recommend_only")

    def test_unhashable_allowlist_entry_fails_closed_without_crashing(self):
        result = gateway.evaluate_request(
            {"tool": "read_inventory"},
            policy(allowed_tools=[{"unexpected": "object"}]),
        )
        self.assertEqual(result["reason"], "invalid_tool_allowlist")

    def test_cli_does_not_overwrite_existing_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "request.json"
            source.write_text(
                json.dumps({"tool": "read_inventory"}), encoding="utf-8"
            )
            output = Path(tmp) / "decision.json"
            output.write_text("preserve", encoding="utf-8")
            with self.assertRaises(SystemExit):
                gateway.main([str(source), "--output", str(output)])
            self.assertEqual(output.read_text(encoding="utf-8"), "preserve")


if __name__ == "__main__":
    unittest.main()
