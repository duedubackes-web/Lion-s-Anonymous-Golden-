import json
import tempfile
import unittest
from pathlib import Path

from aurion_timeline import TimelineError, build_timeline, create_timeline


class TimelineTests(unittest.TestCase):
    def test_sorts_timestamps_and_keeps_unknown_at_end(self):
        events = [
            {"type": "later", "timestamp_utc": "2026-12-15T12:00:00Z"},
            {"type": "unknown"},
            {"type": "earlier", "timestamp_utc": "2026-12-15T10:00:00+00:00"},
        ]
        report = build_timeline(events, "a" * 64)
        self.assertEqual([x["event_type"] for x in report["entries"]], ["earlier", "later", "unknown"])
        self.assertEqual(report["summary"]["entries_without_reliable_time"], 1)

    def test_anomaly_reference_uses_event_index(self):
        events = [{"type": "process_start", "timestamp": 1797336000}]
        anomalies = {"findings": [{"event_index": 0, "id": "abc", "score": 44, "severity": "medium"}]}
        report = build_timeline(events, "b" * 64, anomalies)
        self.assertEqual(report["entries"][0]["anomaly_references"][0]["finding_id"], "abc")

    def test_android_indicators_have_no_invented_timestamp(self):
        android = {"source_sha256": "c" * 64, "security_indicators": [
            {"id": "adb_enabled", "severity": "review", "evidence": "adb_enabled=1"}
        ]}
        report = build_timeline([], "d" * 64, android=android)
        entry = report["entries"][0]
        self.assertIsNone(entry["timestamp_utc"])
        self.assertEqual(entry["source"], "android_bugreport")

    def test_does_not_export_paths_or_command_arguments(self):
        events = [{"type": "process_start", "timestamp_utc": "2026-01-01T00:00:00Z",
                   "path": "/private/user/file", "command_line": "secret=abc",
                   "process_name": "worker"}]
        exported = json.dumps(build_timeline(events, "e" * 64))
        self.assertNotIn("/private/user", exported)
        self.assertNotIn("secret=abc", exported)

    def test_cli_file_creation_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = root / "events.jsonl"
            output = root / "timeline.json"
            events.write_text('{"type":"file_triage","timestamp_utc":"2026-12-15T10:00:00Z"}\n')
            report = create_timeline(events, output, "CASE-10")
            self.assertEqual(report["summary"]["entries"], 1)
            with self.assertRaises(FileExistsError):
                create_timeline(events, output, "CASE-10")

    def test_rejects_invalid_report_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("[]")
            with self.assertRaises(TimelineError):
                from aurion_timeline import _load_json
                _load_json(path)


if __name__ == "__main__":
    unittest.main()
