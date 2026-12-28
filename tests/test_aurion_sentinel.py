import tempfile
import unittest
from pathlib import Path

from aurion_sentinel import (_decode_address, _is_new_process_instance,
                             _normalized_qic_event, _read_process_start_ticks,
                             _read_tcp_table, run_sentinel)


class SentinelTests(unittest.TestCase):
    def test_decode_ipv4_proc_address(self):
        self.assertEqual(_decode_address("0100007F", False), "127.0.0.1")

    def test_process_start_ticks_handle_parentheses_in_comm(self):
        with tempfile.TemporaryDirectory() as directory:
            entry = Path(directory) / "123"
            entry.mkdir()
            fields = ["S"] + ["0"] * 18 + ["9876"]
            (entry / "stat").write_text("123 (name ) with parens) " + " ".join(fields))
            self.assertEqual(_read_process_start_ticks(entry), 9876)

    def test_pid_reuse_is_detected_when_start_ticks_change(self):
        old = {"start_time_ticks": 100, "name": "python"}
        same = {"start_time_ticks": 100, "name": "python"}
        reused = {"start_time_ticks": 200, "name": "python"}
        self.assertFalse(_is_new_process_instance(old, same))
        self.assertTrue(_is_new_process_instance(old, reused))
        self.assertTrue(_is_new_process_instance(None, same))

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

    def test_behavior_signal_is_normalized_for_qic(self):
        event = {
            "timestamp": "2026-12-28T12:00:00+00:00",
            "event_type": "network_connect",
            "signals": [{"category": "shell_network_connection",
                         "explanation": "Shell associado a conexão TCP"}],
        }
        normalized = _normalized_qic_event(
            event, asset="host-test", pid=321, process_name="bash",
            process_start_ticks=123456, remote_address="203.0.113.10", remote_port=443,
        )
        self.assertEqual(normalized["asset"], "host-test")
        self.assertEqual(normalized["pid"], 321)
        self.assertEqual(normalized["process_start_ticks"], 123456)
        self.assertEqual(normalized["findings"][0]["category"], "shell_network_connection")
        self.assertEqual(normalized["remote_ip"], "203.0.113.10")
        self.assertEqual(normalized["source"], "lions_sentinel")

    def test_snapshot_includes_qic_bridge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "net").mkdir()
            (root / "net" / "tcp").write_text("header\n")
            (root / "net" / "tcp6").write_text("header\n")
            (root / "self").mkdir()
            report = run_sentinel(proc_root=root)
            self.assertEqual(report["qic_correlation"]["schema"], "aurion.qic.report.v1")
            self.assertTrue(report["qic_correlation"]["read_only"])
            self.assertEqual(report["events"], [])

    def test_watch_limits_are_validated(self):
        with self.assertRaises(ValueError):
            run_sentinel(watch_seconds=3601)


if __name__ == "__main__":
    unittest.main()
