import tempfile
import unittest
from pathlib import Path
from aurion_device_health import inspect_linux, parse_android_battery, _ratio_percent

class DeviceHealthTests(unittest.TestCase):
    def test_capacity_ratio(self):
        self.assertEqual(_ratio_percent(670, 1000), 67.0)
        self.assertIsNone(_ratio_percent(None, 1000))

    def test_linux_battery_health_and_power(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            battery = root / "BAT0"
            battery.mkdir()
            values = {"type":"Battery","manufacturer":"Example","model_name":"Pack A",
                      "status":"Discharging","energy_full":"67400000",
                      "energy_full_design":"100000000","energy_now":"33700000",
                      "power_now":"10000000","capacity":"50","cycle_count":"99","temp":"320"}
            for name, value in values.items():
                (battery / name).write_text(value, encoding="utf-8")
            ac = root / "AC"
            ac.mkdir()
            (ac / "type").write_text("Mains", encoding="utf-8")
            (ac / "online").write_text("0", encoding="utf-8")
            report = inspect_linux(root)
            item = report["batteries"][0]
            self.assertTrue(report["read_only"])
            self.assertEqual(item["capacity_percent_of_design"], 67.4)
            self.assertEqual(item["cycle_count"], 99)
            self.assertEqual(item["power_draw_w"], 10.0)
            self.assertEqual(item["estimated_runtime_hours"], 3.37)
            self.assertEqual(item["health_assessment"], "wear_detected")
            self.assertFalse(report["power_adapters"][0]["online"])

    def test_missing_telemetry_is_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            battery = Path(temp) / "BAT0"
            battery.mkdir()
            (battery / "type").write_text("Battery", encoding="utf-8")
            report = inspect_linux(Path(temp))
            self.assertEqual(report["batteries"][0]["health_assessment"], "unknown")
            self.assertIsNone(report["batteries"][0]["capacity_percent_of_design"])

    def test_android_dumpsys_parse(self):
        report = parse_android_battery("status: 2\nhealth: 2\nlevel: 73\nscale: 100\nvoltage: 4012\ntemperature: 315\ntechnology: Li-ion\n")
        battery = report["batteries"][0]
        self.assertEqual(battery["charge_percent"], 73.0)
        self.assertEqual(battery["status"], "charging")
        self.assertEqual(battery["temperature_c"], 31.5)
        self.assertIsNone(battery["capacity_percent_of_design"])

    def test_android_zero_scale(self):
        report = parse_android_battery("level: 55\nscale: 0\nstatus: 3\nhealth: 2\n")
        self.assertEqual(report["batteries"][0]["charge_percent"], 55)

if __name__ == "__main__":
    unittest.main()
