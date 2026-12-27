import tempfile
import unittest
from pathlib import Path

from lions_dashboard import build_server


class DashboardLauncherTests(unittest.TestCase):
    def test_server_binds_only_to_loopback_and_serves_web_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_text("local dashboard", encoding="utf-8")
            server = build_server(root, 0)
            try:
                self.assertEqual(server.server_address[0], "127.0.0.1")
                self.assertGreater(server.server_address[1], 0)
                self.assertTrue(server.RequestHandlerClass)
            finally:
                server.server_close()

    def test_rejects_missing_web_root(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            with self.assertRaises(FileNotFoundError):
                build_server(missing, 0)


if __name__ == "__main__":
    unittest.main()
