import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from aurion_quarantine import quarantine_file, restore_file


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source_dir = self.root / "source"
        self.source_dir.mkdir()
        self.quarantine = self.root / "quarantine"
        self.quarantine.mkdir(mode=0o700)
        os.chmod(self.quarantine, 0o700)
        self.sample = self.source_dir / "suspicious.bin"
        self.sample.write_bytes(b"test artifact for reversible quarantine")
        self.digest = hashlib.sha256(self.sample.read_bytes()).hexdigest()
        self.key = "unit-test-secret-key-at-least-24"

    def tearDown(self):
        self.temp.cleanup()

    def _quarantine(self):
        return quarantine_file(
            self.sample, self.quarantine, case_id="TEST-001",
            confirm_sha256=self.digest, confidence=0.99, threshold=0.90,
            operator_approved=True, hmac_key=self.key,
        )

    def test_quarantine_and_restore_round_trip(self):
        record = self._quarantine()
        stored = Path(record["quarantine_path"])
        self.assertFalse(self.sample.exists())
        self.assertEqual(hashlib.sha256(stored.read_bytes()).hexdigest(), self.digest)
        restored = restore_file(stored.parent, self.source_dir / "restored.bin",
                                confirm_sha256=self.digest, hmac_key=self.key)
        self.assertEqual(restored["result"], "restored_and_hash_verified")
        self.assertEqual(hashlib.sha256((self.source_dir / "restored.bin").read_bytes()).hexdigest(), self.digest)

    def test_wrong_hash_refuses_without_moving_file(self):
        with self.assertRaises(ValueError):
            quarantine_file(self.sample, self.quarantine, case_id="TEST-002",
                            confirm_sha256="0" * 64, confidence=0.99,
                            threshold=0.90, operator_approved=True, hmac_key=self.key)
        self.assertTrue(self.sample.exists())

    def test_operator_approval_required(self):
        with self.assertRaises(ValueError):
            quarantine_file(self.sample, self.quarantine, case_id="TEST-003",
                            confirm_sha256=self.digest, confidence=0.99,
                            threshold=0.90, operator_approved=False, hmac_key=self.key)
        self.assertTrue(self.sample.exists())

    def test_monitor_confidence_does_not_pass_policy(self):
        with self.assertRaises(ValueError):
            quarantine_file(self.sample, self.quarantine, case_id="TEST-004",
                            confirm_sha256=self.digest, confidence=0.20,
                            threshold=0.90, operator_approved=True, hmac_key=self.key)
        self.assertTrue(self.sample.exists())

    def test_symlink_refused(self):
        link = self.source_dir / "link.bin"
        link.symlink_to(self.sample)
        with self.assertRaises(ValueError):
            quarantine_file(link, self.quarantine, case_id="TEST-005",
                            confirm_sha256=self.digest, confidence=0.99,
                            threshold=0.90, operator_approved=True, hmac_key=self.key)
        self.assertTrue(self.sample.exists())

    def test_restore_refuses_existing_destination(self):
        record = self._quarantine()
        destination = self.source_dir / "existing.bin"
        destination.write_bytes(b"do not overwrite")
        with self.assertRaises(ValueError):
            restore_file(Path(record["quarantine_path"]).parent, destination,
                         confirm_sha256=self.digest, hmac_key=self.key)
        self.assertEqual(destination.read_bytes(), b"do not overwrite")


if __name__ == "__main__":
    unittest.main()
