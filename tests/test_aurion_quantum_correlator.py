import json
import tempfile
import unittest
from pathlib import Path

from aurion_quantum_correlator import correlate, load_jsonl


class QuantumInspiredCorrelatorTests(unittest.TestCase):
    def test_correlates_independent_signals_on_same_asset(self):
        events = [
            {"asset": "host-a", "timestamp_utc": "2026-12-28T10:00:00Z",
             "type": "file_triage", "findings": [
                 {"category": "reverse_shell_pattern", "description": "shell pattern"}]},
            {"asset": "host-a", "timestamp_utc": "2026-12-28T10:01:00Z",
             "type": "process_start", "pid": 42, "path": "/tmp/odd",
             "findings": [{"category": "download_then_execute"}]},
        ]
        report = correlate(events)
        self.assertEqual(report["schema"], "aurion.qic.report.v1")
        self.assertEqual(len(report["clusters"]), 1)
        cluster = report["clusters"][0]
        self.assertEqual(cluster["risk_label"], "high")
        self.assertEqual(cluster["confidence"], "moderate")
        self.assertTrue(report["read_only"])

    def test_no_findings_means_no_alert_cluster(self):
        report = correlate([{"asset": "host-a", "type": "heartbeat"}])
        self.assertEqual(report["clusters"], [])

    def test_separates_events_outside_time_window(self):
        events = [
            {"asset": "host-a", "timestamp": 1000,
             "findings": [{"category": "reverse_shell_pattern"}]},
            {"asset": "host-a", "timestamp": 2000,
             "findings": [{"category": "download_then_execute"}]},
        ]
        report = correlate(events, window_seconds=60)
        self.assertEqual(len(report["clusters"]), 2)

    def test_rejects_invalid_window(self):
        with self.assertRaises(ValueError):
            correlate([], 0)

    def test_loads_jsonl_and_rejects_bad_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(json.dumps({"type": "heartbeat"}) + "\n", encoding="utf-8")
            self.assertEqual(len(load_jsonl(path)), 1)
            path.write_text("{bad json}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl(path)


if __name__ == "__main__":
    unittest.main()
