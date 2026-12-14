import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scanners import device_health


class BatteryHealthTests(unittest.TestCase):
    def _battery(self, root: Path, *, health: str = "Good", full: int = 38_000_000):
        battery = root / "BAT0"
        battery.mkdir()
        values = {
            "type": "Battery",
            "status": "Discharging",
            "health": health,
            "capacity": "78",
            "energy_full": str(full),
            "energy_full_design": "50_000_000",
            "cycle_count": "320",
        }
        for name, value in values.items():
            (battery / name).write_text(value)
        return battery

    def test_battery_health_is_calculated_from_kernel_design_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            self._battery(Path(directory))
            report = device_health.inspect_batteries(Path(directory))
        self.assertEqual(report["status"], "available")
        self.assertEqual(report["batteries"][0]["health_percent_of_design"], 76.0)
        self.assertEqual(report["batteries"][0]["cycle_count"], 320)
        self.assertTrue(report["recommendations"])

    def test_battery_failure_state_is_reported_without_modifying_it(self):
        with tempfile.TemporaryDirectory() as directory:
            battery = self._battery(Path(directory), health="Dead")
            report = device_health.inspect_batteries(Path(directory))
            self.assertEqual((battery / "health").read_text(), "Dead")
        self.assertTrue(any("Dead" in item for item in report["recommendations"]))

    def test_missing_battery_directory_is_unavailable(self):
        report = device_health.inspect_batteries(Path("/path/that/does/not/exist"))
        self.assertEqual(report["status"], "unavailable")


class SmartHealthTests(unittest.TestCase):
    def test_smart_failure_is_critical(self):
        report = device_health._parse_smart_health({"smart_status": {"passed": False}})
        self.assertEqual(report["health"], "critical")
        self.assertTrue(report["signals"])

    def test_nvme_endurance_and_critical_warning_are_interpreted(self):
        report = device_health._parse_smart_health({
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "temperature": 47,
                "percentage_used": 104,
                "available_spare": 90,
                "available_spare_threshold": 10,
                "media_errors": 0,
            }
        })
        self.assertEqual(report["health"], "warning")
        self.assertEqual(report["temperature_celsius"], 47)
        self.assertEqual(report["nvme_percentage_used"], 104)

    def test_nvme_spare_below_threshold_is_critical(self):
        report = device_health._parse_smart_health({
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "available_spare": 5,
                "available_spare_threshold": 10,
            }
        })
        self.assertEqual(report["health"], "critical")

    def test_ata_pending_sector_attribute_is_a_warning(self):
        report = device_health._parse_smart_health({
            "smart_status": {"passed": True},
            "ata_smart_attributes": {
                "table": [{"id": 197, "name": "Current_Pending_Sector", "raw": {"value": 2}}]
            },
        })
        self.assertEqual(report["health"], "warning")
        self.assertIn("Current_Pending_Sector", report["signals"][0])

    def test_smart_scan_is_bounded_and_deduplicated(self):
        devices = [{"name": f"/dev/sd{letter}", "type": "sat"} for letter in "abcdefghij"]
        devices.append({"name": "/dev/sda", "type": "sat"})
        result = SimpleNamespace(stdout=json.dumps({"devices": devices}), returncode=0, stderr="")
        with patch.object(device_health.subprocess, "run", return_value=result) as run:
            found, error = device_health._smart_device_inventory("/usr/sbin/smartctl")
        self.assertIsNone(error)
        self.assertEqual(len(found), device_health.MAX_SMART_DEVICES)
        self.assertEqual(run.call_args.args[0], ["/usr/sbin/smartctl", "--scan", "-j"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 10)

    def test_smart_query_is_read_only_and_does_not_escalate(self):
        inventory = SimpleNamespace(
            stdout=json.dumps({"devices": [{"name": "/dev/sda", "type": "sat"}]}),
            returncode=0,
            stderr="",
        )
        health = SimpleNamespace(
            stdout=json.dumps({"smart_status": {"passed": True}, "serial_number": "DO-NOT-RETURN"}),
            returncode=0,
            stderr="",
        )
        with patch.object(device_health.shutil, "which", return_value="/usr/sbin/smartctl"), \
             patch.object(device_health.subprocess, "run", side_effect=[inventory, health]) as run:
            report = device_health.inspect_smart_storage()
        self.assertEqual(report["devices"][0]["health"], "healthy")
        self.assertNotIn("DO-NOT-RETURN", json.dumps(report))
        query = run.call_args_list[1].args[0]
        self.assertIn("-H", query)
        self.assertIn("-A", query)
        self.assertNotIn("sudo", query)
        self.assertNotIn("--test", query)

    def test_smart_inventory_rejects_untrusted_device_type(self):
        payload = {"devices": [{"name": "/dev/sda", "type": "; touch /tmp/should-not-run"}]}
        result = SimpleNamespace(stdout=json.dumps(payload), returncode=0, stderr="")
        with patch.object(device_health.subprocess, "run", return_value=result):
            found, error = device_health._smart_device_inventory("/usr/sbin/smartctl")
        self.assertIsNone(error)
        self.assertEqual(found[0]["device_type"], "")

    def test_smart_payload_without_health_fields_is_incomplete(self):
        parsed = device_health._parse_smart_health({"model_name": "example"})
        self.assertFalse(parsed["data_present"])
        self.assertEqual(parsed["health"], "unknown")

    def test_unknown_storage_data_is_not_presented_as_healthy(self):
        with patch.object(device_health.platform, "system", return_value="Linux"), \
             patch.object(device_health, "inspect_smart_storage", return_value={
                 "status": "queried",
                 "devices": [{"device": "/dev/sda", "health": "unknown", "status": "queried"}],
             }), \
             patch.object(device_health, "inspect_batteries", return_value={
                 "status": "no_battery_detected", "count": 0, "batteries": [], "recommendations": [],
             }):
            report = device_health.scan_device_health()
        self.assertTrue(any("não foi confirmada" in item for item in report["recommendations"]))

    def test_absent_smartctl_does_not_claim_storage_is_healthy(self):
        with patch.object(device_health.shutil, "which", return_value=None):
            report = device_health.inspect_smart_storage()
        self.assertEqual(report["status"], "smartctl_not_installed")
        self.assertEqual(report["devices"], [])

    def test_non_linux_platform_does_not_query_system_devices(self):
        with patch.object(device_health.platform, "system", return_value="Windows"), \
             patch.object(device_health.subprocess, "run") as run:
            report = device_health.scan_device_health()
        self.assertEqual(report["status"], "limited_platform_support")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
