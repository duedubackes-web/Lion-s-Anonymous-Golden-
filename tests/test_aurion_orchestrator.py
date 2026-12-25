import json
import tempfile
import unittest
from pathlib import Path

from aurion_orchestrator import discover_files, publish, run_network_snapshot, run_scan
from unittest.mock import patch


class OrchestratorTests(unittest.TestCase):
    def test_discovery_skips_symlinks_and_finds_nested_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "nested"
            nested.mkdir()
            sample = nested / "sample.txt"
            sample.write_text("safe")
            link = root / "link.txt"
            link.symlink_to(sample)
            found = discover_files([root])
            self.assertEqual(found, [sample])

    def test_event_bus_is_append_only_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            bus = Path(directory) / "events.jsonl"
            publish(bus, {"type": "first"})
            publish(bus, {"type": "second"})
            events = [json.loads(line) for line in bus.read_text().splitlines()]
            self.assertEqual([item["type"] for item in events], ["first", "second"])

    def test_network_snapshot_is_published_as_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            bus = Path(directory) / "events.jsonl"
            sample = {"schema": "aurion.network.guard.v1", "summary": {"socket_count": 2},
                      "signals": [], "read_only": True}
            with patch("aurion_orchestrator.collect_network", return_value=sample):
                report = run_network_snapshot(bus)
            event = json.loads(bus.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(report["summary"]["socket_count"], 2)
            self.assertEqual(event["type"], "network_snapshot")
            self.assertEqual(event["action"], "observe_and_alert")
            self.assertTrue(event["data"]["read_only"])

    def test_run_scan_publishes_hash_and_risk(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "sample.txt"
            sample.write_text("ordinary text")
            bus = root / "events.jsonl"
            report = run_scan([sample], bus)
            event = json.loads(bus.read_text().splitlines()[0])
            self.assertEqual(report["scanned"], 1)
            self.assertEqual(event["type"], "file_triage")
            self.assertIn("sha256", event["hashes"])
            self.assertEqual(event["action"], "observe_and_alert")


if __name__ == "__main__":
    unittest.main()
