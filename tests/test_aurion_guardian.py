import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aurion_guardian import discover, monitor


class GuardianTests(unittest.TestCase):
    def test_discover_ignores_symlinks_and_skips_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "normal.txt").write_text("safe")
            (root / ".cache").mkdir()
            (root / ".cache" / "hidden.txt").write_text("ignored")
            (root / "link.txt").symlink_to(root / "normal.txt")
            names = [p.name for p in discover([root])]
            self.assertEqual(names, ["normal.txt"])

    def test_monitor_scans_new_file_and_writes_alert_bus(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "watch"
            root.mkdir()
            sample = root / "readme.txt"
            sample.write_text("your files have been encrypted; pay the ransom")
            bus = Path(directory) / "events.jsonl"
            with patch("aurion_guardian.time.sleep", side_effect=lambda _: None):
                result = monitor([root], bus, interval=3, duration=0.01)
            self.assertEqual(result["mode"], "monitor_only")
            self.assertEqual(result["actions_executed"], 0)
            events = [json.loads(line) for line in bus.read_text().splitlines()]
            self.assertEqual(len(events), 1)
            self.assertGreaterEqual(events[0]["risk_score"], 30)
            self.assertEqual(events[0]["action"], "alert_and_recommend_review")

    def test_limits_are_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                monitor([Path(directory)], Path(directory) / "bus", interval=1, duration=1)


if __name__ == "__main__":
    unittest.main()
