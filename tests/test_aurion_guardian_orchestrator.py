import json
import tempfile
import unittest
from pathlib import Path

from aurion_guardian_orchestrator import evaluate, load_jsonl


class GuardianOrchestratorTests(unittest.TestCase):
    def test_empty_input_is_informational_and_never_enforces(self):
        report = evaluate([])
        self.assertEqual(report["assessment"]["severity"], "informational")
        self.assertEqual(report["assessment"]["automatic_action"], "none")
        self.assertFalse(report["assessment"]["containment_authorized"])
        self.assertEqual(report["engines"]["risk_graph"]["events"], 0)

    def test_multiple_engines_are_combined_without_adding_scores(self):
        events = [
            {
                "type": "process_start", "asset": "test-host",
                "timestamp_utc": "2026-12-30T10:00:00+00:00",
                "process_name": "bash", "parent_name": "nginx",
                "path": "/tmp/suspicious",
                "findings": [{"category": "reverse_shell_pattern",
                              "description": "padrão suspeito"}],
            },
            {
                "type": "network_connect", "asset": "test-host",
                "timestamp_utc": "2026-12-30T10:00:05+00:00",
                "process_name": "bash", "unexpected_listener": True,
                "findings": [{"category": "yara_match", "description": "assinatura"}],
            },
        ]
        report = evaluate(events, case_id="TEST-001")
        assessment = report["assessment"]
        self.assertTrue(assessment["engine_agreement"])
        self.assertEqual(assessment["automatic_action"], "none")
        self.assertEqual(assessment["risk_score"], max(
            report["engines"]["qic"]["highest_risk_score"],
            report["engines"]["ransomware_sentry"]["score"],
        ))
        self.assertEqual(report["engines"]["risk_graph"]["events"], 2)
        self.assertIn(assessment["priority"], {"watch", "prompt_review", "urgent_review"})

    def test_rejects_non_object_events(self):
        with self.assertRaises(ValueError):
            evaluate([{"type": "ok"}, "not-an-object"])

    def test_jsonl_loader_rejects_malformed_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text('{"type":"ok"}\nnot-json\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl(path)

    def test_jsonl_loader_reads_valid_events(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(json.dumps({"type": "process_start"}) + "\n", encoding="utf-8")
            self.assertEqual(len(load_jsonl(path)), 1)


if __name__ == "__main__":
    unittest.main()
