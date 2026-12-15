import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from aurion_android_forensics import analyze_file, analyze_text


class AndroidForensicsTests(unittest.TestCase):
    def test_sensitive_permissions_and_security_signals(self):
        report = """
Package [com.example.reader] (abc):
  android.permission.CAMERA: granted=true
  android.permission.READ_SMS: granted=false
Package [com.example.maps] (def):
  android.permission.ACCESS_FINE_LOCATION: granted=true
ro.debuggable=1
ro.secure=0
adb_enabled=1
SELinux status: Permissive
"""
        result = analyze_text(report, "a" * 64)
        self.assertEqual(result["summary"]["packages_detected"], 2)
        self.assertEqual(result["summary"]["packages_with_sensitive_grants"], 2)
        self.assertEqual(result["summary"]["sensitive_permission_grants"], 2)
        ids = {item["id"] for item in result["security_indicators"]}
        self.assertIn("debuggable_build", ids)
        self.assertIn("secure_property_disabled", ids)
        self.assertIn("adb_enabled", ids)
        self.assertIn("selinux_not_enforcing", ids)

    def test_zip_is_read_without_extracting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "bugreport.zip"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("bugreport-device.txt", "Package [com.example.app] (x):\n android.permission.CAMERA: granted=true\n")
                archive.writestr("../../outside.txt", "must not be extracted")
            result = analyze_file(str(source))
            self.assertEqual(result["summary"]["packages_with_sensitive_grants"], 1)
            self.assertFalse((root.parent / "outside.txt").exists())
            self.assertEqual(len(result["source_sha256"]), 64)

    def test_zip_without_bugreport_text_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "wrong.zip"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("notes.txt", "not a bugreport")
            with self.assertRaises(ValueError):
                analyze_file(str(source))

    def test_export_does_not_include_raw_report_or_unrelated_text(self):
        result = analyze_text("user@example.invalid private-log-line\n")
        serialized = json.dumps(result)
        self.assertNotIn("user@example.invalid", serialized)
        self.assertNotIn("private-log-line", serialized)


if __name__ == "__main__":
    unittest.main()
