from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aurion_network_guard import SCHEMA, collect_network, parse_socket_table


class NetworkGuardTests(unittest.TestCase):
    def test_parse_ipv4_established_socket(self):
        table = (
            " sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            " 0: 0100007F:1F90 08080808:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 12345\n"
        )
        rows = parse_socket_table(table, "tcp")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["local_address"], "127.0.0.1")
        self.assertEqual(rows[0]["local_port"], 8080)
        self.assertEqual(rows[0]["remote_address"], "8.8.8.8")
        self.assertEqual(rows[0]["remote_port"], 443)
        self.assertEqual(rows[0]["state"], "ESTABLISHED")
        self.assertEqual(rows[0]["inode"], 12345)

    def test_malformed_rows_are_ignored(self):
        self.assertEqual(parse_socket_table("header\nnot a socket row\n", "tcp"), [])

    def test_vpn_interface_is_context_not_malicious_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = root / "proc"
            sys = root / "sys"
            (proc / "net").mkdir(parents=True)
            (sys / "class" / "net" / "wg0").mkdir(parents=True)
            (proc / "net" / "route").write_text(
                "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
                "wg0 00000000 0100000A 0003 0 0 50 00000000\n",
                encoding="utf-8",
            )
            report = collect_network(proc, sys)
            self.assertEqual(report["schema"], SCHEMA)
            self.assertTrue(report["read_only"])
            self.assertEqual(report["summary"]["vpn_name_hints"], 1)
            self.assertEqual(report["signals"][0]["severity"], "info")
            self.assertIn("não indica ataque", report["signals"][0]["interpretation"])
            self.assertEqual(report["routes"][0]["gateway"], "10.0.0.1")

    def test_no_vpn_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "proc" / "net").mkdir(parents=True)
            (root / "sys" / "class" / "net" / "eth0").mkdir(parents=True)
            report = collect_network(root / "proc", root / "sys")
            self.assertEqual(report["summary"]["vpn_name_hints"], 0)
            self.assertEqual(report["signals"], [])


if __name__ == "__main__":
    unittest.main()
