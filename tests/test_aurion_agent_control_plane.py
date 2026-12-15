import unittest
from aurion_agent_control_plane import DEFAULT_POLICY, evaluate_request


class AgentControlPlaneTests(unittest.TestCase):
    def test_default_policy_falls_back_to_recommend_only(self):
        result = evaluate_request({"tool": "read_inventory"})
        self.assertEqual(result["decision"], "recommend_only")
        self.assertFalse(result["tool_invoked"])

    def test_supervised_read_action_within_budget_is_eligible(self):
        policy = {**DEFAULT_POLICY, "mode": "supervised"}
        result = evaluate_request({"tool": "analyze_local_file"}, policy)
        self.assertEqual(result["decision"], "eligible_for_separate_executor")
        self.assertFalse(result["tool_invoked"])

    def test_high_impact_action_requires_hitl(self):
        policy = {**DEFAULT_POLICY, "mode": "supervised",
                  "allowed_tools": DEFAULT_POLICY["allowed_tools"] + ["quarantine_file"]}
        result = evaluate_request({"tool": "quarantine_file"}, policy)
        self.assertEqual(result["decision"], "recommend_only")
        self.assertEqual(result["hitl_checkpoint"]["status"], "awaiting_human")

    def test_exhausted_budget_falls_back(self):
        policy = {**DEFAULT_POLICY, "mode": "supervised"}
        result = evaluate_request({"tool": "analyze_local_file"}, policy, budget_used=5)
        self.assertEqual(result["reason"], "autonomy_budget_exhausted")

    def test_unknown_tool_never_passes(self):
        policy = {**DEFAULT_POLICY, "mode": "supervised"}
        result = evaluate_request({"tool": "arbitrary_shell"}, policy)
        self.assertEqual(result["decision"], "recommend_only")
        self.assertEqual(result["reason"], "unknown_tool")


if __name__ == "__main__":
    unittest.main()
