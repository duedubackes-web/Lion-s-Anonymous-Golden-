import math
import unittest

from detection.anti_forensics import (
    analyze_anti_forensics,
    detect_timestamp_order,
    detect_unallocated_references,
)


class AntiForensicsTests(unittest.TestCase):
    def test_mtime_before_ctime_emits_low_severity_indicator(self):
        findings = detect_timestamp_order([
            {"path": "evidence/sample.bin", "mtime": 100.0, "ctime": 125.5}
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["indicator"], "mtime_before_ctime")
        self.assertEqual(findings[0]["severity"], "low")
        self.assertEqual(findings[0]["delta_seconds"], 25.5)

    def test_equal_or_later_mtime_does_not_trigger(self):
        findings = detect_timestamp_order([
            {"path": "equal.bin", "mtime": 100.0, "ctime": 100.0},
            {"path": "later.bin", "mtime": 125.0, "ctime": 100.0},
        ])
        self.assertEqual(findings, [])

    def test_invalid_timestamps_are_ignored(self):
        findings = detect_timestamp_order([
            {"path": "missing.bin", "mtime": None, "ctime": 1},
            {"path": "nan.bin", "mtime": math.nan, "ctime": 1},
            {"path": "bool.bin", "mtime": True, "ctime": 1},
        ])
        self.assertEqual(findings, [])

    def test_unallocated_reference_requires_explicit_parser_metadata(self):
        findings = detect_unallocated_references([
            {"record_id": "cluster-12", "allocation_state": "free", "referenced": True},
            {"record_id": "cluster-13", "allocation_state": "free", "referenced": False},
            {"record_id": "cluster-14", "referenced": True},
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["indicator"], "referenced_unallocated_record")
        self.assertEqual(findings[0]["record_id"], "cluster-12")

    def test_combined_report_discloses_heuristic_limits(self):
        report = analyze_anti_forensics([
            {"path": "sample.bin", "mtime": 1, "ctime": 2}
        ])
        self.assertEqual(report["summary"]["total_indicators"], 1)
        self.assertTrue(any("não prova" in item for item in report["limitations"]))
        self.assertTrue(any("não lê discos brutos" in item for item in report["limitations"]))


if __name__ == "__main__":
    unittest.main()
