import json
import tempfile
import unittest
from pathlib import Path

import aurion_agent_behavior_watch as watch
import aurion_agent_gateway as gateway


def event(agent="agent-a", tool="read_inventory", reason="policy_checks_passed",
          decision="eligible_for_separate_executor", stamp="2026-12-26T12:00:00+00:00"):
    return {
        "timestamp_utc": stamp, "agent_id": agent, "request_id": "r1",
        "tool": tool, "request_sha256": "a" * 64, "policy_sha256": "b" * 64,
        "decision": decision, "reason": reason, "executor_invoked": False,
    }


class AgentBehaviorWatchTests(unittest.TestCase):
    def test_valid_chain_is_verified_and_tail_returned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            chain = gateway.AuditChain(path)
            chain.append(event())
            rows, tail = watch.read_verified_events(path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["event_sha256"], tail)

    def test_tampered_chain_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            gateway.AuditChain(path).append(event())
            path.write_text(path.read_text().replace('"reason":"policy_checks_passed"',
                                                    '"reason":"tampered"'))
            with self.assertRaises(ValueError):
                watch.read_verified_events(path)

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.jsonl"
            target.write_text("")
            link = root / "link.jsonl"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symlink"):
                watch.read_verified_events(link)

    def test_repeated_denials_and_high_impact_attempt_are_flagged(self):
        rows = [event(tool="read_inventory", decision="deny_or_recommend_only",
                      reason="tool_not_allowlisted", stamp=f"2026-12-26T12:00:{i:02d}+00:00")
                for i in range(6)]
        rows.append(event(tool="quarantine_file", decision="deny_or_recommend_only",
                          reason="human_approval_required"))
        report = watch.analyze_events(rows)
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("repeated_policy_denials", codes)
        self.assertIn("high_impact_tool_attempt", codes)
        self.assertEqual(report["assessment"], "review_required")

    def test_request_burst_is_detected(self):
        rows = [event(stamp=f"2026-12-26T12:00:{i:02d}+00:00") for i in range(12)]
        report = watch.analyze_events(rows, burst_threshold=10)
        self.assertIn("request_burst", {item["code"] for item in report["findings"]})

    def test_unexpected_executor_true_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "executor_state"):
            watch.analyze_events([dict(event(), executor_invoked=True)])

    def test_invalid_thresholds_are_rejected(self):
        with self.assertRaises(ValueError):
            watch.analyze_events([], deny_threshold=True)


if __name__ == "__main__":
    unittest.main()
