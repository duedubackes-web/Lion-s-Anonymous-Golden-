import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from aurion_maintenance import (
    apply_cleanup_plan, build_cleanup_plan, create_protected_manifest,
    verify_protected_manifest, memory_snapshot,
)


class MaintenanceTests(unittest.TestCase):
    def test_cleanup_plan_only_lists_old_regular_user_cache_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / ".cache"
            (root / "app").mkdir(parents=True)
            old = root / "app" / "old.bin"
            old.write_bytes(b"old cache")
            os.utime(old, (time.time() - 40 * 86400,) * 2)
            recent = root / "app" / "recent.bin"
            recent.write_bytes(b"recent")
            (root / "firefox").mkdir()
            protected = root / "firefox" / "profile"
            protected.write_bytes(b"browser")
            plan = build_cleanup_plan(30, root)
            paths = {item["path"] for item in plan["candidates"]}
            self.assertIn(str(old.resolve()), paths)
            self.assertNotIn(str(recent.resolve()), paths)
            self.assertNotIn(str(protected.resolve()), paths)

    def test_apply_moves_to_quarantine_and_preserves_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / ".cache"
            app = root / "app"
            app.mkdir(parents=True)
            old = app / "old.bin"
            old.write_bytes(b"recover me")
            os.utime(old, (time.time() - 40 * 86400,) * 2)
            plan = build_cleanup_plan(30, root)
            quarantine = base / "quarantine"
            result = apply_cleanup_plan(plan, quarantine)
            self.assertEqual(result["moved_count"], 1)
            self.assertFalse(old.exists())
            self.assertEqual((quarantine / "app" / "old.bin").read_bytes(), b"recover me")

    def test_changed_file_is_not_moved_after_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / ".cache"
            root.mkdir()
            old = root / "old"
            old.write_text("before")
            os.utime(old, (time.time() - 40 * 86400,) * 2)
            plan = build_cleanup_plan(30, root)
            old.write_text("changed")
            result = apply_cleanup_plan(plan, base / "quarantine")
            self.assertEqual(result["moved_count"], 0)
            self.assertTrue(old.exists())

    def test_protected_manifest_detects_modification(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "important.bin"
            path.write_bytes(b"original")
            manifest = create_protected_manifest([path])
            self.assertEqual(verify_protected_manifest(manifest)["intact"], 1)
            path.write_bytes(b"modified")
            result = verify_protected_manifest(manifest)
            self.assertEqual(result["changed"], 1)

    def test_manifest_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.write_text("safe")
            link = root / "link"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                create_protected_manifest([link])

    def test_memory_snapshot_is_diagnostic_only(self):
        report = memory_snapshot()
        self.assertIn("note", report)
        self.assertIn("top_processes", report)
        self.assertIn("drop_caches", report["note"])


if __name__ == "__main__":
    unittest.main()
