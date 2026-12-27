import tempfile
import unittest
from pathlib import Path

from aurion_sentinel import _decode_address, _read_tcp_table, run_sentinel


class SentinelTests(unittest.TestCase):
    def test_decode_ipv4_proc_address(self):
        self.assertEqual(_decode_address("0100007F", False), "127.0.0.1")

    def test_tcp_table_parser(self):
        with tempfile.TemporaryDirectory() as directory:
            table = Path(directory) / "tcp"
            table.write_text(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
                "   0: 0100007F:1F90 0200007F:0050 01 00000000:00000000 00:00000000 00000000 1000 0 12345\n"
            )
            rows = _read_tcp_table(table)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["local_address"], "127.0.0.1")
            self.assertEqual(rows[0]["local_port"], 8080)
            self.assertEqual(rows[0]["remote_port"], 80)

    def test_snapshot_is_read_only_and_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "net").mkdir()
            (root / "net" / "tcp").write_text("header\n")
            (root / "net" / "tcp6").write_text("header\n")
            (root / "self").mkdir()
            report = run_sentinel(proc_root=root)
            self.assertEqual(report["schema"], "lions.sentinel.report.v1")
            self.assertEqual(report["mode"], "read_only_snapshot")
            self.assertEqual(report["summary"]["samples"], 1)
            self.assertEqual(report["summary"]["alerts"], 0)

    def test_watch_limits_are_validated(self):
        with self.assertRaises(ValueError):
            run_sentinel(watch_seconds=3601)


if __name__ == "__main__":
    unittest.main()
