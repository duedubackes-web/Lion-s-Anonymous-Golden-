import unittest
from aurion_ransomware_sentry import detect


class HybridSentryTests(unittest.TestCase):
    def test_five_surfaces_are_always_evaluated_monitor_default(self):
        result = detect([])
        self.assertEqual(len(result["surfaces_evaluated"]), 5)
        self.assertEqual(result["mode"], "monitor")
        self.assertEqual(result["effective_action"], "recommend_only")

    def test_correlates_multiple_surface_signals_without_enforcing(self):
        events = ([{"type": "file_rename"}] * 20
                  + [{"type": "process_start", "parent_name": "nginx", "process_name": "bash"}]
                  + [{"type": "filesystem_pressure", "used_percent": 95}]
                  + [{"type": "network_connect", "rare_destination": True}])
        result = detect(events, mode="enforce")
        self.assertGreaterEqual(result["score"], 30)
        self.assertEqual(result["decision"], "human_review_required")
        self.assertEqual(result["effective_action"], "recommend_only")


if __name__ == "__main__":
    unittest.main()
