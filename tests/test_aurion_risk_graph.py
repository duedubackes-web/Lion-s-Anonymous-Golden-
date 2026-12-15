import json
import tempfile
import unittest
from pathlib import Path

from aurion_risk_graph import build_graph, read_jsonl


class RiskGraphTests(unittest.TestCase):
    def test_correlates_process_parent_file_and_finding(self):
        events = [{
            "type": "file_triage", "asset": "host-a", "process_name": "python",
            "parent_name": "systemd", "path": "/tmp/sample.bin",
            "hashes": {"sha256": "a" * 64}, "risk_score": 72,
            "findings": [{"category": "reverse_shell_pattern", "score": 30}],
        }]
        graph = build_graph(events, "CASE-7")
        self.assertEqual(graph["schema"], "aurion.risk-graph.v1")
        self.assertEqual(graph["summary"]["events"], 1)
        relations = {edge["relation"] for edge in graph["edges"]}
        self.assertIn("spawned", relations)
        self.assertIn("associated_with", relations)
        self.assertIn("triggered", relations)
        self.assertTrue(any(node["type"] == "file" and node["sha256"] == "a" * 64 for node in graph["nodes"]))

    def test_privacy_minimizes_full_paths(self):
        graph = build_graph([{"type": "process_start", "process_name": "bash",
                              "path": "/home/private-user/secret/script.sh"}])
        serialized = json.dumps(graph)
        self.assertNotIn("/home/private-user", serialized)
        self.assertIn("script.sh", serialized)

    def test_malformed_jsonl_is_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text('{"type":"process_start"}\nnot-json\n')
            events, malformed = read_jsonl(path)
            self.assertEqual(len(events), 1)
            self.assertEqual(malformed, 1)

    def test_empty_graph_is_valid(self):
        graph = build_graph([])
        self.assertEqual(graph["summary"]["nodes"], 0)
        self.assertEqual(graph["summary"]["relationships"], 0)


if __name__ == "__main__":
    unittest.main()
