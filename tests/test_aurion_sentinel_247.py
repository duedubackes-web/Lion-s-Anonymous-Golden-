import tempfile, unittest
from pathlib import Path
from aurion_sentinel_247 import append_event, collect_cycle
from install_lions_sentinel_247 import build_unit

class Sentinel247Tests(unittest.TestCase):
    def test_log_permissions_and_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            state=Path(d)/"state"
            append_event(state, {"status":"ok"}, max_bytes=80)
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)
            self.assertEqual((state/"sentinel-247.jsonl").stat().st_mode & 0o777, 0o600)
            append_event(state, {"status":"second"}, max_bytes=80)
            self.assertTrue((state/"sentinel-247.jsonl.1").exists())

    def test_unit_is_hardened_and_user_scoped(self):
        unit=build_unit("/usr/bin/python3","/home/test/repo/aurion_sentinel_247.py",
                        "/home/test/.local/state/lions-sentinel",
                        ["/home/test/Downloads"],60,21600)
        for value in ("Restart=always","NoNewPrivileges=true","ProtectSystem=strict",
                      "ProtectHome=read-only","--scan-root","WantedBy=default.target"):
            self.assertIn(value,unit)
        self.assertNotIn("User=root",unit)
        self.assertNotIn("enable-linger",unit)

    def test_unit_rejects_newline(self):
        with self.assertRaises(ValueError):
            build_unit("/usr/bin/python3","/tmp/bad\npath","/tmp/state",[])

if __name__ == "__main__": unittest.main()
