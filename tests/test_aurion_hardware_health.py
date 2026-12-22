import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aurion_hardware_health import inspect_memory, inspect_thermal, inspect_storage, build_report, inspect_smart


class HardwareHealthTests(unittest.TestCase):
    def test_memory_snapshot(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp)
            (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 200 kB\nSwapFree: 100 kB\n")
            report = inspect_memory(proc)
            self.assertEqual(report["used_percent"], 75.0)
            self.assertEqual(report["swap_used_percent"], 50.0)

    def test_thermal_zones(self):
        with tempfile.TemporaryDirectory() as temp:
            zone = Path(temp) / "thermal_zone0"
            zone.mkdir()
            (zone / "temp").write_text("82000")
            (zone / "type").write_text("cpu-thermal")
            result = inspect_thermal(Path(temp))
            self.assertEqual(result[0]["temperature_c"], 82.0)
            self.assertEqual(result[0]["severity"], "medium")

    def test_storage_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            disk = root / "nvme0n1"
            (disk / "queue").mkdir(parents=True)
            (disk / "device").mkdir()
            (disk / "size").write_text("2000000")
            (disk / "queue" / "rotational").write_text("0")
            (disk / "device" / "model").write_text("Example SSD")
            report = inspect_storage(root, root)
            self.assertEqual(report["block_devices"][0]["name"], "nvme0n1")
            self.assertFalse(report["block_devices"][0]["rotational"])
            self.assertEqual(report["block_devices"][0]["model"], "Example SSD")

    def test_report_read_only_and_schema(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = root / "proc"
            proc.mkdir()
            (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 10 kB\n")
            report = build_report(root, proc, root / "thermal", root / "block")
            self.assertTrue(report["read_only"])
            self.assertEqual(report["schema"], "aurion.hardware-health.v1")
            self.assertEqual(report["signals"][0]["id"], "memory_pressure_high")

    def test_smart_missing_tool_is_reported(self):
        with patch("aurion_hardware_health.shutil.which", return_value=None):
            self.assertEqual(inspect_smart(["sda"]), [{"device":"sda","status":"smartctl_not_installed"}])


if __name__ == "__main__":
    unittest.main()
