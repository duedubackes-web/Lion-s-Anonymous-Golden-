import json
import tempfile
import unittest
from pathlib import Path

from aurion_case_correlator import CorrelationError, SCHEMA, correlate_reports


class EvidenceConstellationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write_json(self, name, payload):
        path = self.root / name
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return path

    def test_same_sha_is_linked_across_independent_scanners(self):
        digest = "a" * 64
        static = self.write_json("static.json", {
            "schema": "aurion.file-scan.v1",
            "results": [{
                "status": "scanned", "path": "/home/private/Downloads/sample.bin",
                "sha256": digest,
                "findings": [{"title": "Regra YARA correspondente", "severity": "high",
                              "rule_id": "TEST-001"}],
            }],
        })
        fusion = self.write_json("fusion.json", {
            "schema": "aurion.risk-fusion.v1",
            "items": [{"sha256": digest, "path": "/home/private/Downloads/sample.bin",
                       "fusion_score": 80, "risk_band": "high", "explanation": ["test"]}],
        })
        report = correlate_reports([static, fusion], "CASE/01")
        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["summary"]["artifacts"], 1)
        artifact = report["artifacts"][0]
        self.assertEqual(len(artifact["source_ids"]), 2)
        self.assertEqual(artifact["priority_score"], 90)
        self.assertFalse(artifact["score_is_probability"])
        serialized = json.dumps(report)
        self.assertNotIn("/home/private", serialized)
        self.assertIn(digest, serialized)

    def test_process_event_and_endpoint_snapshot_correlate(self):
        endpoint = self.write_json("endpoint.json", {
            "schema": "aurion.endpoint.scan.v1",
            "processes": [{"pid": 321, "ppid": 1, "name": "worker",
                           "exe": "/usr/bin/worker"}],
            "listening_tcp": [{"table": "tcp", "port": 8443,
                               "local_address_hex": "0100007F", "state": "LISTEN"}],
        })
        bus = self.root / "events.jsonl"
        bus.write_text(json.dumps({
            "schema": "aurion.event.v1", "timestamp_utc": "2026-12-22T10:00:00Z",
            "type": "process_start", "pid": 321, "ppid": 1,
            "process_name": "worker", "path": "/usr/bin/worker",
            "assessment": {"risk_score": 55},
        }) + "\n", encoding="utf-8")
        report = correlate_reports([endpoint, bus])
        self.assertEqual(report["summary"]["process_entities"], 1)
        self.assertEqual(report["summary"]["events"], 1)
        self.assertEqual(report["processes"][0]["source_ids"], ["s1", "s2"])
        self.assertTrue(any(e["relation"] == "associated_process"
                            for e in report["graph"]["edges"]))
        self.assertEqual(report["summary"]["listeners"], 1)

    def test_anomaly_index_links_to_single_event_bus(self):
        bus = self.root / "events.jsonl"
        bus.write_text("\n".join([
            json.dumps({"schema": "aurion.event.v1", "type": "process_start",
                        "pid": 8, "process_name": "odd"}),
            json.dumps({"schema": "aurion.event.v1", "type": "file_triage",
                        "risk_score": 60}),
        ]) + "\n", encoding="utf-8")
        anomaly = self.write_json("anomaly.json", {
            "schema": "aurion.anomaly-report.v1",
            "findings": [{"event_index": 1, "event_type": "file_triage",
                          "severity": "high", "reasons": ["source score high"]}],
        })
        report = correlate_reports([anomaly, bus])
        self.assertTrue(any(e["relation"] == "annotates_event"
                            for e in report["graph"]["edges"]))
        self.assertEqual(report["summary"]["findings"], 2)

    def test_invalid_jsonl_line_is_rejected_instead_of_ignored(self):
        bus = self.root / "bad-events.jsonl"
        bus.write_text(
            json.dumps({"schema": "aurion.event.v1", "type": "process_start"}) + "\n{invalid json}\n",
            encoding="utf-8",
        )
        with self.assertRaises(CorrelationError):
            correlate_reports([bus])

    def test_free_form_evidence_paths_are_not_copied(self):
        digest = "b" * 64
        report_file = self.write_json("private-evidence.json", {
            "schema": "aurion.file-scan.v1",
            "results": [{
                "status": "scanned", "sha256": digest,
                "findings": [{
                    "title": "Arquivo suspeito /home/private/.ssh/id_rsa",
                    "severity": "high",
                    "evidence": "Encontrado em /home/private/.ssh/id_rsa",
                }],
            }],
        })
        report = correlate_reports([report_file])
        serialized = json.dumps(report)
        self.assertNotIn("/home/private", serialized)
        self.assertIn("caminho omitido", serialized)
        decoded = json.loads(serialized)
        self.assertIn("não copiado por privacidade", decoded["findings"][0]["evidence_summary"])

    def test_unsupported_schema_is_rejected(self):
        unknown = self.write_json("unknown.json", {"schema": "unknown.v9"})
        with self.assertRaises(CorrelationError):
            correlate_reports([unknown])

    def test_symlink_input_is_rejected(self):
        source = self.write_json("real.json", {
            "schema": "aurion.endpoint.scan.v1", "processes": [], "listening_tcp": [],
        })
        link = self.root / "link.json"
        link.symlink_to(source)
        with self.assertRaises(CorrelationError):
            correlate_reports([link])

    def test_input_limit_is_enforced(self):
        source = self.write_json("endpoint.json", {
            "schema": "aurion.endpoint.scan.v1", "processes": [], "listening_tcp": [],
        })
        with self.assertRaises(CorrelationError):
            correlate_reports([source] * 31)


if __name__ == "__main__":
    unittest.main()
