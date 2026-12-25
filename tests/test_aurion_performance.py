import unittest

from aurion_performance import recommendations


class PerformanceAdvisorTests(unittest.TestCase):
    def test_high_cpu_generates_non_destructive_advice(self):
        rows = recommendations(96.0, 42.0, [2.0, 1.0, 0.5], 4)
        self.assertEqual(rows[0]["priority"], "high")
        self.assertIn("não encerre", rows[0]["action"])

    def test_memory_pressure_generates_advice_without_cache_drop(self):
        rows = recommendations(20.0, 94.0, [1.0, 1.0, 1.0], 8)
        self.assertEqual(rows[0]["area"], "RAM")
        self.assertIn("não force", rows[0]["action"])

    def test_healthy_snapshot_has_monitoring_recommendation(self):
        rows = recommendations(15.0, 35.0, [0.2, 0.3, 0.4], 8)
        self.assertEqual(rows[0]["priority"], "info")


if __name__ == "__main__":
    unittest.main()
