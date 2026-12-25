import tempfile
import unittest
from pathlib import Path

from aurion_browser_cache import SCHEMA, apply_plan, build_plan


class BrowserCacheTests(unittest.TestCase):
    def test_plan_only_in_allowlisted_cache_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cache = home / ".cache/google-chrome/Default/Cache"
            cache.mkdir(parents=True)
            (cache / "entry").write_text("cache-data")
            crash = home / ".cache/google-chrome/Default/Crashpad"
            crash.mkdir(parents=True)
            (crash / "report").write_text("not a browser cache target")
            profile = home / ".config/google-chrome/Default"
            profile.mkdir(parents=True)
            (profile / "Cookies").write_text("must-not-be-read")
            plan = build_plan(home=home, now=2_000_000_000)
            self.assertEqual(plan["schema"], SCHEMA)
            self.assertEqual(plan["candidate_count"], 1)
            self.assertTrue(plan["candidates"][0]["path"].endswith("/Cache/entry"))

    def test_requires_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cache = home / ".cache/chromium/Default/Cache"
            cache.mkdir(parents=True)
            (cache / "entry").write_text("x")
            plan = build_plan(home=home)
            with self.assertRaises(ValueError):
                apply_plan(plan, confirm="yes", home=home, active_processes=[])

    def test_refuses_cleanup_while_browser_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cache = home / ".cache/chromium/Default/Cache"
            cache.mkdir(parents=True)
            (cache / "entry").write_text("x")
            plan = build_plan(home=home)
            with self.assertRaisesRegex(ValueError, "Feche completamente"):
                apply_plan(plan, confirm="QUARANTINE_BROWSER_CACHE",
                           home=home, active_processes=["chromium"])

    def test_moves_cache_to_recoverable_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cache = home / ".cache/google-chrome/Default/Cache"
            cache.mkdir(parents=True)
            item = cache / "entry"
            item.write_text("cache-data")
            plan = build_plan(home=home)
            result = apply_plan(plan, confirm="QUARANTINE_BROWSER_CACHE",
                                home=home, active_processes=[])
            self.assertEqual(result["moved_count"], 1)
            self.assertFalse(item.exists())
            self.assertTrue(Path(result["moved"][0]["to"]).read_text() == "cache-data")


if __name__ == "__main__":
    unittest.main()
