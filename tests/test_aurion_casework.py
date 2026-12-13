import json
import tempfile
import unittest
from pathlib import Path

from aurion_casework import build_case, load_rows, normalize_row


class CaseworkTests(unittest.TestCase):
    def test_normalizes_csv_and_orders_timeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "export.csv"
            source.write_text(
                "timestamp,device,event,message\n"
                "2026-12-01T10:00:00Z,Phone A,login,User signed in\n"
                "2026-12-01T09:00:00Z,Phone A,boot,Device started\n",
                encoding="utf-8",
            )
            case = build_case("CASE-42", "analyst", [source])
            self.assertEqual(case["summary"]["events"], 2)
            self.assertEqual(case["timeline"][0]["event_type"], "boot")
            self.assertEqual(len(case["evidence"][0]["sha256"]), 64)

    def test_json_export_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "report.json"
            source.write_text(json.dumps({"events": [{"time": "2026-12-01T00:00:00Z", "action": "call"}]}))
            rows, metadata = load_rows(source)
            self.assertEqual(len(rows), 1)
            self.assertEqual(metadata["format"], "json")

    def test_rejects_unsupported_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "dump.ufdr"
            source.write_bytes(b"not supported")
            with self.assertRaises(ValueError):
                load_rows(source)

    def test_unparsed_time_is_retained_not_guessed(self):
        event = normalize_row({"timestamp": "yesterday", "message": "sample"}, "x.csv", 1)
        self.assertIsNone(event["timestamp"])
        self.assertEqual(event["timestamp_parse_status"], "missing_or_unparsed")

    def test_rejects_non_object_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "bad.json"
            source.write_text("[1,2,3]")
            with self.assertRaises(ValueError):
                load_rows(source)


if __name__ == "__main__":
    unittest.main()
