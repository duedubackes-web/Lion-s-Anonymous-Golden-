import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aurion_endpoint_scan import (
    SCHEMA,
    _parse_meminfo,
    _parse_proc_net_tcp,
    _process_inventory,
    scan_endpoint,
)


class EndpointScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.proc = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_parse_meminfo_converts_kib_to_bytes(self):
        (self.proc / "meminfo").write_text(
            "MemTotal: 1000 kB\nMemAvailable: 250 kB\nCached: 10 kB\nBad: nope kB\n",
            encoding="utf-8",
        )
        parsed = _parse_meminfo(self.proc)
        self.assertEqual(parsed["MemTotal"], 1024000)
        self.assertEqual(parsed["MemAvailable"], 256000)
        self.assertNotIn("Bad", parsed)

    def test_process_inventory_uses_proc_metadata_without_cmdline(self):
        process = self.proc / "123"
        process.mkdir()
        (process / "status").write_text(
            "Name:\ttest-worker\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n",
            encoding="utf-8",
        )
        (process / "comm").write_text("test-worker\n", encoding="utf-8")
        with patch("aurion_endpoint_scan.os.readlink", return_value="/usr/bin/test-worker"):
            result = _process_inventory(self.proc)
        self.assertEqual(result[0]["pid"], 123)
        self.assertEqual(result[0]["uid"], 1000)
        self.assertEqual(result[0]["exe"], "/usr/bin/test-worker")
        self.assertNotIn("cmdline", result[0])

    def test_parse_listening_tcp_only(self):
        net = self.proc / "net"
        net.mkdir()
        (net / "tcp").write_text(
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            "0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1\n"
            "1: 0100007F:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000 1000 0 2\n",
            encoding="utf-8",
        )
        result = _parse_proc_net_tcp(self.proc)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["port"], 8080)
        self.assertEqual(result[0]["state"], "LISTEN")

    def test_filesystem_inventory_includes_all_detected_local_mounts(self):
        from aurion_endpoint_scan import _filesystem_inventory
        mounts = self.proc / "mounts"
        mounts.write_text(
            "/dev/sda1 / ext4 rw 0 0\\n"
            "/dev/sdb1 /media/dados ext4 rw 0 0\\n"
            "tmpfs /run tmpfs rw 0 0\\n"
            "server:/share /mnt/net nfs rw 0 0\\n",
            encoding="utf-8",
        )
        with patch("aurion_endpoint_scan.shutil.disk_usage") as disk_usage:
            disk_usage.return_value.total = 100
            disk_usage.return_value.used = 40
            disk_usage.return_value.free = 60
            result = _filesystem_inventory(mounts)
        self.assertEqual([item["mountpoint"] for item in result], ["/", "/media/dados"])
        self.assertEqual(len(result), 2)

    def test_scan_schema_is_read_only_and_has_limitations(self):
        (self.proc / "meminfo").write_text("MemTotal: 100 kB\nMemAvailable: 90 kB\n")
        with patch("aurion_endpoint_scan._filesystem_inventory", return_value=[]):
            result = scan_endpoint(self.proc)
        self.assertEqual(result["schema"], SCHEMA)
        self.assertTrue(result["read_only"])
        self.assertEqual(result["metrics"]["process_count"], 0)
        self.assertTrue(result["limitations"])
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
