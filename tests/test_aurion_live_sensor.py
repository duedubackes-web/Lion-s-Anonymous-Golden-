import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aurion_live_sensor


class LiveSensorTests(unittest.TestCase):
    def test_collect_once_writes_local_read_only_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = {
                "schema": "aurion.endpoint.scan.v1",
                "metrics": {"process_count": 7, "listening_tcp_count": 1},
                "signals": [],
            }
            with patch.object(aurion_live_sensor, "scan_endpoint", return_value=sample):
                result = aurion_live_sensor.collect_once(root)
            target = root / "latest.json"
            self.assertTrue(target.is_file())
            self.assertEqual(json.loads(target.read_text())["snapshot"], sample)
            self.assertFalse(result["privacy"]["network_upload"])
            self.assertTrue(result["privacy"]["read_only"])
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)

    def test_invalid_interval_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                aurion_live_sensor.run(Path(tmp), 1)


if __name__ == "__main__":
    unittest.main()
