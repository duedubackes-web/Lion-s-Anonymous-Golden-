import unittest

from aurion_sentinel_coverage import assess_report, assess_sample


def complete_metrics():
    return {
        "processes_collected": 12,
        "process_entries_examined": 12,
        "process_entries_inaccessible": 0,
        "process_limit_reached": False,
        "process_fd_directories_inaccessible": 0,
        "fd_limit_reached": False,
        "tcp_entries_examined": 3,
        "tcp_table_files_inaccessible": 0,
        "tcp_limit_reached": False,
    }


class SentinelCoverageTests(unittest.TestCase):
    def test_complete_declared_metrics_are_observed_not_clean(self):
        result = assess_sample({"collection_metrics": complete_metrics()})
        self.assertEqual(result["status"], "observed")
        self.assertTrue(result["complete"])

    def test_limit_makes_sample_partial(self):
        metrics = complete_metrics()
        metrics["tcp_limit_reached"] = True
        result = assess_sample({"collection_metrics": metrics})
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["complete"])

    def test_inaccessible_data_makes_sample_partial(self):
        metrics = complete_metrics()
        metrics["process_entries_inaccessible"] = 2
        result = assess_sample({"collection_metrics": metrics})
        self.assertEqual(result["status"], "partial")

    def test_missing_metrics_are_unknown(self):
        result = assess_sample({})
        self.assertEqual(result["status"], "unknown")

    def test_malformed_counter_is_not_treated_as_zero(self):
        metrics = complete_metrics()
        metrics["tcp_table_files_inaccessible"] = None
        result = assess_sample({"collection_metrics": metrics})
        self.assertEqual(result["status"], "partial")

    def test_report_aggregates_mixed_samples(self):
        metrics = complete_metrics()
        limited = complete_metrics()
        limited["fd_limit_reached"] = True
        result = assess_report({"samples": [
            {"collection_metrics": metrics},
            {"collection_metrics": limited},
            {},
        ]})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["samples_observed"], 1)
        self.assertEqual(result["samples_partial"], 1)
        self.assertEqual(result["samples_unknown"], 1)
        self.assertTrue(result["read_only"])
        self.assertIn("não comprova ausência", result["interpretation"])

    def test_empty_or_excessive_sample_list_is_rejected(self):
        with self.assertRaises(ValueError):
            assess_report({"samples": []})


if __name__ == "__main__":
    unittest.main()
