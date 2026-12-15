import json
import tempfile
import unittest
from pathlib import Path

from aurion_anomaly_engine import analyze_events, analyze_file


class AnomalyEngineTests(unittest.TestCase):
    def test_flags_rare_process_in_large_enough_collection(self):
        events = [{"type": "process_start", "process_name": "worker"} for _ in range(9)]
        events.append({"type": "process_start", "process_name": "odd-helper", "asset": "host-a"})
        report = analyze_events(events)
        self.assertEqual(report["summary"]["events_flagged"], 1)
        finding = report["findings"][0]
        self.assertEqual(finding["process_name"], "odd-helper")
        self.assertEqual(finding["action"], "review_required")

    def test_risk_signal_increases_score_without_auto_action(self):
        report = analyze_events([{"type": "file_triage", "risk_score": 85}])
        self.assertEqual(report["findings"][0]["severity"], "medium")
        self.assertEqual(report["findings"][0]["action"], "review_required")

    def test_malformed_jsonl_is_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "events.jsonl"
            source.write_text('{"type":"ok"}\nnot-json\n[]\n')
            report = analyze_file(source)
            self.assertEqual(report["summary"]["events_analyzed"], 1)
            self.assertEqual(report["summary"]["malformed_records"], 2)

    def test_output_does_not_expose_paths_or_arguments(self):
        report = analyze_events([{
            "type": "file_triage", "path": "/home/alice/private.bin",
            "process_name": "sample", "command_line": "secret-token"
        }])
        exported = json.dumps(report)
        self.assertNotIn("/home/alice", exported)
        self.assertNotIn("secret-token", exported)


if __name__ == "__main__":
    unittest.main()
