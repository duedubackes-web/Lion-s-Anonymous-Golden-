import unittest
from unittest.mock import patch

import aurion_scanner


class AurionScannerTests(unittest.TestCase):
    def test_cleanup_candidates_are_report_only(self):
        with patch.object(aurion_scanner, "candidate_roots", return_value=[]):
            self.assertEqual(aurion_scanner.inspect_cleanup_candidates(), [])

    def test_network_diagnostic_never_claims_speedup(self):
        result = aurion_scanner.network_diagnostics()
        self.assertIn("não mede velocidade", result["note"])
        self.assertEqual(len(result["checks"]), 2)

    def test_android_without_adb_is_explained(self):
        with patch.object(aurion_scanner.shutil, "which", return_value=None):
            result = aurion_scanner.android_diagnostics()
        self.assertFalse(result["adb_available"])

    def test_report_is_read_only_and_has_expected_sections(self):
        with patch.object(aurion_scanner, "inspect_cleanup_candidates", return_value=[]), \
             patch.object(aurion_scanner, "network_diagnostics", return_value={"checks": []}), \
             patch.object(aurion_scanner, "android_diagnostics", return_value={"adb_available": False}):
            report = aurion_scanner.build_report()
        self.assertEqual(report["mode"], "read-only")
        for key in ("device", "memory", "storage_home", "security", "cleanup_candidates"):
            self.assertIn(key, report)
        self.assertTrue(any("Não apaga arquivos" in item for item in report["limitations"]))


if __name__ == "__main__":
    unittest.main()
