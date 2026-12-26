import json
import tempfile
import unittest
from pathlib import Path

from aurion_behavior_baseline import (
    SCHEMA, compare_to_baseline, read_events, train_baseline,
)


class BehaviorBaselineTests(unittest.TestCase):
    def setUp(self):
        self.reference = [
            {"type": "process_start", "process_name": "systemd", "parent_name": "init"}
            for _ in range(6)
        ]

    def test_training_keeps_only_aggregate_metadata(self):
        events = self.reference + [{
            "type": "process_start", "process_name": "worker",
            "parent_name": "systemd", "path": "/home/private/secret",
            "command_line": "secret-token", "pid": 999,
        }]
        model = train_baseline(events, "host reference")
        serialized = json.dumps(model)
        self.assertEqual(model["schema"], SCHEMA)
        self.assertNotIn("/home/private", serialized)
        self.assertNotIn("secret-token", serialized)
        self.assertNotIn("pid", model)
        self.assertEqual(model["processes"], {"systemd": 6, "worker": 1})

    def test_detects_new_process_and_parent_child_pair(self):
        model = train_baseline(self.reference)
        current = self.reference + [{
            "type": "process_start", "process_name": "odd-helper",
            "parent_name": "web-service",
        }]
        report = compare_to_baseline(model, current)
        categories = {item["category"] for item in report["findings"]}
        self.assertIn("new_process", categories)
        self.assertIn("new_parent_child_pair", categories)
        self.assertTrue(all(item["action"] == "review_required" for item in report["findings"]))

    def test_rejects_too_small_baseline(self):
        with self.assertRaises(ValueError):
            train_baseline(self.reference[:4])

    def test_rejects_unknown_schema(self):
        with self.assertRaises(ValueError):
            compare_to_baseline({"schema": "wrong"}, self.reference)

    def test_counts_malformed_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text('{"type":"ok"}\nnot-json\n[]\n', encoding="utf-8")
            events, malformed = read_events(path)
            self.assertEqual(len(events), 1)
            self.assertEqual(malformed, 2)


if __name__ == "__main__":
    unittest.main()
