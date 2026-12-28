import json
import tempfile
import unittest
from unittest.mock import patch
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

    def test_events_without_timestamps_are_not_temporally_correlated(self):
        events = [
            {"asset": "host-a", "findings": [{"category": "reverse_shell_pattern"}]},
            {"asset": "host-a", "findings": [{"category": "download_then_execute"}]},
        ]
        report = correlate(events)
        self.assertEqual(len(report["clusters"]), 2)
        self.assertTrue(all(cluster["event_count"] == 1 for cluster in report["clusters"]))
        self.assertTrue(all(cluster["confidence"] == "limited" for cluster in report["clusters"]))

    def test_refuses_to_silently_truncate_event_iterables(self):
        events = [
            {"asset": "host-a", "timestamp": 1,
             "findings": [{"category": "reverse_shell_pattern"}]},
            {"asset": "host-a", "timestamp": 2,
             "findings": [{"category": "download_then_execute"}]},
        ]
        with patch("aurion_quantum_correlator.MAX_EVENTS", 1):
            with self.assertRaisesRegex(ValueError, "limite de 1 eventos"):
                correlate(events)

    def test_jsonl_loader_refuses_to_silently_truncate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(
                json.dumps({"type": "one"}) + "\n" +
                json.dumps({"type": "two"}) + "\n",
                encoding="utf-8",
            )
            with patch("aurion_quantum_correlator.MAX_EVENTS", 1):
                with self.assertRaisesRegex(ValueError, "limite de 1 eventos"):
                    load_jsonl(path)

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

    def test_sentinel_behavior_signals_are_scored(self):
        events = [{
            "asset": "host-sentinel",
            "timestamp_utc": "2026-12-28T12:00:00Z",
            "type": "network_connect",
            "pid": 123,
            "process_name": "bash",
            "findings": [{"category": "shell_network_connection",
                          "description": "Shell associado a conexão TCP"}],
        }]
        cluster = correlate(events)["clusters"][0]
        self.assertIn("shell_network_connection", cluster["signal_classes"])
        self.assertGreater(cluster["risk_score"], 0)
        self.assertEqual(cluster["confidence"], "limited")

    def test_entropy_alone_is_weak_and_not_a_malware_verdict(self):
        events = [{
            "asset": "host-b",
            "timestamp": 1800,
            "findings": [{"category": "high_entropy_section",
                          "description": "Packed or compressed section"}],
        }]
        cluster = correlate(events)["clusters"][0]
        self.assertEqual(cluster["risk_label"], "informational")
        self.assertIn("high_entropy_section", cluster["signal_classes"])
        self.assertIn("não é confirmação", cluster["interpretation"])

    def test_yara_signature_is_preserved_as_evidence(self):
        events = [{
            "asset": "host-c",
            "timestamp": 1900,
            "findings": [{"category": "yara_match", "description": "Test signature"}],
        }]
        cluster = correlate(events)["clusters"][0]
        self.assertIn("yara_match", cluster["signal_classes"])
        self.assertEqual(cluster["confidence"], "limited")


if __name__ == "__main__":
    unittest.main()
