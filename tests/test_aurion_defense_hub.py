import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aurion_defense_hub


class DefenseHubTests(unittest.TestCase):
    def test_build_report_normalizes_existing_full_scan(self):
        scan = {
            "summary": {"files_scanned": 2, "processes_observed": 4},
            "file_findings": [
                {"findings": [
                    {"severity": "high", "category": "yara_match"},
                    {"severity": "info", "category": "entropy"},
                ]}
            ],
            "warnings": [],
        }
        with patch.object(aurion_defense_hub, "run_full_scan", return_value=scan), \
             patch.object(aurion_defense_hub, "engine_inventory", return_value=[]):
            report = aurion_defense_hub.build_report([Path(".")])
        self.assertEqual(report["schema"], aurion_defense_hub.SCHEMA)
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["summary"]["finding_count"], 2)
        self.assertEqual(report["summary"]["findings_by_severity"]["high"], 1)
        json.dumps(report)

    def test_clean_report_is_not_a_security_guarantee(self):
        scan = {"summary": {"files_scanned": 1}, "file_findings": [], "warnings": []}
        with patch.object(aurion_defense_hub, "run_full_scan", return_value=scan), \
             patch.object(aurion_defense_hub, "engine_inventory", return_value=[]):
            report = aurion_defense_hub.build_report([Path(".")])
        self.assertEqual(report["status"], "completed_no_findings")
        self.assertTrue(any("não prova" in x for x in report["interpretation"]))

    def test_cli_refuses_to_overwrite_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            output = Path(tmp) / "report.json"
            output.write_text("preserve")
            with self.assertRaises(SystemExit):
                aurion_defense_hub.main([str(root), "--output", str(output)])
            self.assertEqual(output.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
