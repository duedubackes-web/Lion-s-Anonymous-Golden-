import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aurion_cloud_bundle as bundle


class CloudBundleTests(unittest.TestCase):
    def setUp(self):
        self.endpoint = {
            "schema": "aurion.endpoint.scan.v1",
            "metrics": {"process_count": 17, "listening_tcp_count": 2},
        }
        self.hardware = {
            "schema": "aurion.hardware-health.v1",
            "memory": {"used_percent": 61.5},
            "thermal_zones": [{"temperature_c": 54.0, "severity": "info"}],
            "storage": {"block_devices": [], "filesystem": {"used_percent": 60}},
        }
        self.battery = {
            "schema": "aurion.device-health.v1",
            "batteries": [{"health_assessment": "wear_detected"}],
        }

    def patches(self):
        return [
            patch.object(bundle.platform, "system", return_value="Linux"),
            patch.object(bundle, "scan_endpoint", return_value=self.endpoint),
            patch.object(bundle, "build_report", return_value=self.hardware),
            patch.object(bundle, "inspect_linux", return_value=self.battery),
        ]

    def test_bundle_combines_local_reports_without_upload(self):
        with self.patches()[0], self.patches()[1], self.patches()[2], self.patches()[3]:
            result = bundle.build_bundle()
        self.assertEqual(result["schema"], "aurion.security-center.bundle.v1")
        self.assertTrue(result["read_only"])
        self.assertFalse(result["network_access"])
        self.assertFalse(result["upload_performed"])
        self.assertEqual(result["summary"]["processes_observed"], 17)
        self.assertEqual(result["summary"]["battery_health"], "wear_detected")
        self.assertEqual(result["summary"]["max_temperature_c"], 54.0)
        self.assertIsNone(result["reports"]["full_scan"])
        self.assertEqual(result["reports"]["android"]["status"], "not_requested")

    def test_host_inventory_reports_linux_os_and_cpu_without_hostname(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = root / "proc"
            proc.mkdir()
            (proc / "cpuinfo").write_text("processor : 0\nmodel name : Test CPU 9000\n", encoding="utf-8")
            (proc / "uptime").write_text("12345.67 900.0\n", encoding="ascii")
            release = root / "os-release"
            release.write_text('ID=endless\nPRETTY_NAME="Endless OS Test"\nVERSION_ID="6.0"\n', encoding="utf-8")
            host = bundle.inspect_host(proc_root=proc, os_release_path=release)
        self.assertEqual(host["name"], "Endless OS Test")
        self.assertEqual(host["distribution_id"], "endless")
        self.assertEqual(host["cpu_model"], "Test CPU 9000")
        self.assertEqual(host["uptime_seconds"], 12346)
        self.assertFalse(host["hostname_included"])
        self.assertFalse(host["device_serial_included"])

    def test_file_scan_runs_only_for_explicit_roots(self):
        fake_scan = {
            "schema": "aurion.full_scan.v1",
            "summary": {"files_scanned": 12, "files_with_findings": 1},
        }
        with self.patches()[0], self.patches()[1], self.patches()[2], self.patches()[3], \
                patch.object(bundle, "run_full_scan", return_value=fake_scan) as scan:
            result = bundle.build_bundle([Path("/safe/selected")], max_files=25)
        scan.assert_called_once_with([Path("/safe/selected")], workers=1, max_files=25)
        self.assertEqual(result["summary"]["files_scanned"], 12)
        self.assertTrue(result["collection"]["file_scan_requested"])

    def test_android_unavailable_does_not_discard_pc_report(self):
        with self.patches()[0], self.patches()[1], self.patches()[2], self.patches()[3], \
                patch.object(bundle, "inspect_android", side_effect=RuntimeError("adb offline")):
            result = bundle.build_bundle(include_android=True)
        self.assertEqual(result["reports"]["android"]["status"], "unavailable")
        self.assertEqual(result["reports"]["android"]["reason"], "RuntimeError")
        self.assertEqual(result["summary"]["processes_observed"], 17)
        self.assertTrue(result["warnings"])

    def test_smart_is_opt_in_and_enriches_device_inventory(self):
        hardware_with_disk = {
            **self.hardware,
            "storage": {"block_devices": [{"name": "nvme0n1", "smart_status": "not_checked"}]},
        }
        expected = [{"device": "nvme0n1", "status": "read", "smart_passed": True}]
        with self.patches()[0], self.patches()[1], \
                patch.object(bundle, "build_report", return_value=hardware_with_disk), \
                self.patches()[3], patch.object(bundle, "inspect_smart", return_value=expected) as smart:
            result = bundle.build_bundle(include_smart=True)
        smart.assert_called_once_with(["nvme0n1"])
        self.assertEqual(result["reports"]["hardware"]["smart"], expected)
        self.assertEqual(result["reports"]["hardware"]["storage"]["block_devices"][0]["smart_status"], "read")

    def test_non_linux_platform_is_not_misrepresented(self):
        with patch.object(bundle.platform, "system", return_value="Windows"):
            with self.assertRaises(RuntimeError):
                bundle.build_bundle()

    def test_max_files_is_bounded(self):
        with self.patches()[0]:
            with self.assertRaises(ValueError):
                bundle.build_bundle(max_files=0)

    def test_cli_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "report.json"
            output.write_text("keep", encoding="utf-8")
            with patch.object(bundle, "build_bundle", return_value={"schema": "test"}):
                with self.assertRaises(SystemExit):
                    bundle.main(["--output", str(output)])
            self.assertEqual(output.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
