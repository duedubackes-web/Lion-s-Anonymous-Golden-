import unittest
from unittest.mock import patch

from scanners import android, host_health


class HostHealthTests(unittest.TestCase):
    def test_host_report_is_read_only_and_includes_resource_sections(self):
        with patch.object(host_health.platform, "system", return_value="Other"), \
             patch.object(host_health, "_psutil_snapshot", return_value={
                 "cpu_percent": 42.0,
                 "memory": {"used_percent": 50.0},
                 "top_processes": [{"pid": 10, "name": "editor", "rss_bytes": 100}],
             }), \
             patch.object(host_health.os, "getloadavg", side_effect=AttributeError), \
             patch.object(host_health.os, "statvfs", side_effect=OSError):
            report = host_health.scan_host()
        self.assertEqual(report["mode"], "read-only")
        self.assertEqual(report["cpu"]["usage_percent"], 42.0)
        self.assertEqual(report["top_processes"][0]["name"], "editor")
        self.assertTrue(any("A CPU não é limpa por software" in text for text in report["limitations"]))
        
    def test_interval_is_bounded(self):
        with self.assertRaises(ValueError):
            host_health.scan_host(0)


class AndroidScannerTests(unittest.TestCase):
    def test_no_adb_is_reported_without_access(self):
        with patch.object(android.shutil, "which", return_value=None):
            report = android.scan_android()
        self.assertEqual(report["status"], "adb_not_installed")

    def test_multiple_authorized_devices_require_explicit_serial(self):
        output = "List of devices attached\nABC123 device product:x\nDEF456 device product:y\n"
        with patch.object(android.shutil, "which", return_value="/usr/bin/adb"), \
             patch.object(android, "_run", return_value=output):
            report = android.scan_android()
        self.assertEqual(report["status"], "multiple_devices")
        self.assertEqual(report["authorized_devices"], 2)

    def test_unaccepted_device_does_not_trigger_shell_commands(self):
        output = "List of devices attached\nABC123 unauthorized usb:1\n"
        with patch.object(android.shutil, "which", return_value="/usr/bin/adb"), \
             patch.object(android, "_run", return_value=output) as run:
            report = android.scan_android()
        self.assertEqual(report["status"], "no_authorized_device")
        self.assertEqual(run.call_count, 1)

    def test_authorized_device_is_only_queried_with_read_only_commands(self):
        responses = [
            "List of devices attached\nSERIAL123 device product:demo\n",
            "Lab Pixel",
            "Google",
            "15",
            "35",
            "level: 75\ntemperature: 320\nhealth: 2",
            "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/block/dm-1 1000 800 200 80% /data",
            "package:com.example.one\npackage:com.example.two\n",
        ]
        with patch.object(android.shutil, "which", return_value="/usr/bin/adb"), \
             patch.object(android, "_run", side_effect=responses) as run:
            report = android.scan_android("SERIAL123")
        self.assertEqual(report["status"], "diagnostics_completed")
        self.assertEqual(report["device"]["model"], "Lab Pixel")
        self.assertEqual(report["storage_data"]["used_percent"], 80)
        self.assertEqual(report["third_party_package_count"], 2)
        self.assertEqual(report["device"]["serial"], "redacted")
        calls = [call.args[0] for call in run.call_args_list[1:]]
        allowed = {
            ("getprop", "ro.product.model"),
            ("getprop", "ro.product.manufacturer"),
            ("getprop", "ro.build.version.release"),
            ("getprop", "ro.build.version.sdk"),
            ("dumpsys", "battery"),
            ("df", "-k", "/data"),
            ("pm", "list", "packages", "-3"),
        }
        for args in calls:
            self.assertIn(tuple(args[4:]), allowed)
            self.assertEqual(args[3], "shell")

    def test_timeout_is_bounded(self):
        with self.assertRaises(ValueError):
            android.scan_android(timeout=0)

    def test_storage_and_battery_parsers(self):
        storage = android._parse_data_filesystem(
            "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/block/dm-1 1000 800 200 80% /data"
        )
        battery = android._parse_battery("level: 74\ntemperature: 315\nhealth: 2")
        self.assertEqual(storage["used_percent"], 80)
        self.assertEqual(battery["temperature_celsius"], 31.5)


if __name__ == "__main__":
    unittest.main()
