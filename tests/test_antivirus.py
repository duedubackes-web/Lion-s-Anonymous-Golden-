import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detection.antivirus import engine_inventory, scan_with_clamav


class AntivirusTests(unittest.TestCase):
    def test_engine_inventory_does_not_download_tools(self):
        with patch("detection.antivirus.shutil.which", return_value=None):
            report = engine_inventory()
        self.assertEqual(report["mode"], "inventory_only")
        self.assertFalse(report["engines"]["clamav"]["available"])
        self.assertFalse(report["engines"]["sigma"]["available"])

    def test_clamav_scan_uses_no_delete_or_quarantine_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.txt"
            target.write_text("synthetic harmless sample")
            captured = {}
            def fake_run(args, **kwargs):
                captured["args"] = args
                return subprocess.CompletedProcess(args, 0, stdout=str(target) + ": OK\n", stderr="")
            with patch("detection.antivirus.shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("detection.antivirus.subprocess.run", side_effect=fake_run):
                report = scan_with_clamav(target)
        self.assertEqual(report["status"], "no_detection")
        self.assertEqual(report["mode"], "non_destructive")
        joined = " ".join(captured["args"])
        self.assertNotIn("--remove", joined)
        self.assertNotIn("--move", joined)
        self.assertNotIn("--quarantine", joined)

    def test_clamav_detection_is_reported_without_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.txt"
            target.write_text("synthetic sample")
            def fake_run(args, **kwargs):
                return subprocess.CompletedProcess(args, 1, stdout=str(target) + ": Test.Signature FOUND\n", stderr="")
            with patch("detection.antivirus.shutil.which", return_value="/usr/bin/clamscan"), \
                 patch("detection.antivirus.subprocess.run", side_effect=fake_run):
                report = scan_with_clamav(target)
        self.assertEqual(report["status"], "detection_found")
        self.assertEqual(len(report["detections"]), 1)

    def test_directory_scan_is_recursive_and_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nested").mkdir()
            (root / "nested" / "sample.txt").write_text("synthetic")
            captured = {}
            def fake_run(args, **kwargs):
                captured["args"] = args
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            with patch("detection.antivirus.shutil.which", return_value="/usr/bin/clamscan"), \\
                 patch("detection.antivirus.subprocess.run", side_effect=fake_run):
                report = scan_with_clamav(root)
            self.assertIn("--recursive", captured["args"])
            self.assertEqual(report["regular_files_selected"], 1)
            self.assertEqual(report["status"], "no_detection")

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "real.txt"
            link = Path(directory) / "link.txt"
            target.write_text("x")
            link.symlink_to(target)
            with patch("detection.antivirus.shutil.which", return_value="/usr/bin/clamscan"):
                with self.assertRaises(ValueError):
                    scan_with_clamav(link)


if __name__ == "__main__":
    unittest.main()
