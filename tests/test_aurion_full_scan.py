import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aurion_full_scan


class FullScanTests(unittest.TestCase):
    def test_discovery_skips_symlinks_and_caps_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("safe")
            (root / "b.txt").write_text("safe")
            (root / "link.txt").symlink_to(root / "a.txt")
            files, warnings = aurion_full_scan.discover_files([root], max_files=1)
            self.assertEqual(len(files), 1)
            self.assertTrue(warnings)
            self.assertTrue(all(not p.is_symlink() for p in files))

    def test_discovery_excludes_shell_history_and_secret_material(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ordinary.txt").write_text("safe")
            (root / ".bash_history").write_text("private command history")
            (root / ".env").write_text("API_KEY=do-not-read")
            (root / "id_ed25519").write_text("private key")
            (root / ".ssh").mkdir()
            (root / ".ssh" / "config").write_text("private config")
            files, warnings = aurion_full_scan.discover_files([root])
            names = {path.name for path in files}
            self.assertEqual(names, {"ordinary.txt"})
            self.assertTrue(any("excluídos" in warning for warning in warnings))

    def test_explicit_sensitive_file_root_is_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = Path(tmp) / ".bash_history"
            history.write_text("must not be scanned")
            files, warnings = aurion_full_scan.discover_files([history])
            self.assertEqual(files, [])
            self.assertTrue(warnings)

    def test_full_scan_reports_read_only_and_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.txt").write_text("hello world")
            endpoint = {
                "metrics": {"process_count": 3, "memory_bytes": {"total": 100, "available": 40},
                            "filesystems": []},
                "signals": [], "limitations": [], "host": {}, "processes": [],
                "listening_tcp": [], "schema": "aurion.endpoint.scan.v1",
                "generated_at": "2026-01-01T00:00:00+00:00", "read_only": True
            }
            with patch.object(aurion_full_scan, "scan_endpoint", return_value=endpoint):
                report = aurion_full_scan.run_full_scan([root])
            self.assertEqual(report["schema"], aurion_full_scan.SCHEMA)
            self.assertEqual(report["summary"]["files_scanned"], 1)
            self.assertEqual(report["summary"]["processes_observed"], 3)
            self.assertEqual(report["mode"], "read_only_local")
            self.assertTrue(report["limitations"])
            json.dumps(report)

    def test_cli_output_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "scan"
            root.mkdir()
            output = Path(tmp) / "report.json"
            output.write_text("keep")
            with self.assertRaises(SystemExit):
                aurion_full_scan.main([str(root), "--output", str(output)])
            self.assertEqual(output.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
