import hashlib
import tempfile
import unittest
from pathlib import Path

from aurion_file_scanner import EICAR, scan_file, scan_path, _hash_blocklist


class FileScannerTests(unittest.TestCase):
    def test_eicar_test_string_is_detected_as_test_not_real_malware(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eicar.com"
            path.write_bytes(EICAR)
            result = scan_file(path)
            self.assertTrue(any(x["rule_id"] == "AUR-EICAR-001" for x in result["findings"]))
            self.assertEqual(result["findings"][0]["severity"], "test")

    def test_double_extension_is_flagged_for_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invoice.pdf.exe"
            path.write_bytes(b"MZ" + b"\x00" * 64)
            result = scan_file(path)
            self.assertTrue(any(x["rule_id"] == "AUR-NAME-001" for x in result["findings"]))

    def test_pdf_extension_with_pe_header_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "document.pdf"
            path.write_bytes(b"MZ" + b"\x00" * 64)
            result = scan_file(path)
            self.assertTrue(any(x["rule_id"] == "AUR-FMT-002" for x in result["findings"]))

    def test_clean_file_is_hashed_without_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notes.txt"
            path.write_text("Anotações comuns.")
            result = scan_file(path)
            self.assertEqual(result["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(result["findings"], [])

    def test_blocklist_schema_and_exact_hash_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.bin"
            path.write_bytes(b"known sample")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            result = scan_file(path, blocked_hashes={digest})
            self.assertTrue(any(x["rule_id"] == "AUR-HASH-001" for x in result["findings"]))

    def test_symlink_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.write_text("safe")
            link = root / "link"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                scan_file(link)

    def test_directory_scan_reports_offline_and_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("alpha")
            report = scan_path(root)
            self.assertEqual(report["schema"], "aurion.file-scan.v1")
            self.assertEqual(report["mode"], "read_only_offline")
            self.assertEqual(report["actions_executed"], 0)
            self.assertEqual(report["network_requests"], 0)
            self.assertEqual(report["summary"]["files_scanned"], 1)


if __name__ == "__main__":
    unittest.main()
