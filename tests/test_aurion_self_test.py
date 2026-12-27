import unittest

from aurion_self_test import run_self_test


class SelfTestTests(unittest.TestCase):
    def test_self_test_passes_without_touching_user_files(self):
        report = run_self_test()
        self.assertEqual(report["schema"], "aurion.self-test.v1")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["summary"]["failed"], 0)
        self.assertEqual(report["safety"]["real_user_files_scanned"], 0)
        self.assertEqual(report["safety"]["network_requests"], 0)
        self.assertEqual(report["safety"]["files_deleted"], 0)


if __name__ == "__main__":
    unittest.main()
