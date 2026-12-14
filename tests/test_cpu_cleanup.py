import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from maintenance.cleanup import preview_cleanup, quarantine_from_plan, restore_quarantine
from scanners import cpu_optimizer


class CpuOptimizerTests(unittest.TestCase):
    def test_cpu_scaling_reads_governor_and_frequency(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / "cpufreq" / "policy0"
            policy.mkdir(parents=True)
            (policy / "scaling_available_governors").write_text("performance powersave schedutil")
            (policy / "scaling_driver").write_text("intel_pstate")
            (policy / "scaling_governor").write_text("schedutil")
            (policy / "scaling_cur_freq").write_text("1800000")
            (policy / "scaling_min_freq").write_text("400000")
            (policy / "scaling_max_freq").write_text("4200000")
            (policy / "energy_performance_preference").write_text("balance_performance")
            thermal = root / "thermal"
            zone = thermal / "thermal_zone0"
            zone.mkdir(parents=True)
            (zone / "type").write_text("x86_pkg_temp")
            (zone / "temp").write_text("51000")
            report = cpu_optimizer.inspect_cpu_scaling(root, thermal)
        self.assertEqual(report["cpu_freq_policies"][0]["governor"], "schedutil")
        self.assertEqual(report["cpu_freq_policies"][0]["current_mhz"], 1800.0)
        self.assertEqual(report["thermal_zones"][0]["temperature_celsius"], 51.0)

    def test_profile_requires_explicit_confirmation(self):
        with self.assertRaises(ValueError):
            cpu_optimizer.set_power_profile("balanced")

    def test_balanced_profile_changes_only_after_explicit_confirmation(self):
        inventory = {"status": "ok", "active": "power-saver", "profiles": ["balanced", "power-saver"]}
        verified = {"status": "ok", "active": "balanced", "profiles": ["balanced", "power-saver"]}
        with patch.object(cpu_optimizer.platform, "system", return_value="Linux"), \
             patch.object(cpu_optimizer.shutil, "which", return_value="/usr/bin/powerprofilesctl"), \
             patch.object(cpu_optimizer, "_power_profile_inventory", side_effect=[inventory, verified]), \
             patch.object(cpu_optimizer.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            run.return_value.stderr = ""
            result = cpu_optimizer.set_power_profile("balanced", confirm=True)
        self.assertEqual(result["previous_profile"], "power-saver")
        self.assertEqual(result["active_profile"], "balanced")
        run.assert_called_once()

    def test_performance_profile_is_blocked_at_high_temperature(self):
        inventory = {"status": "ok", "active": "balanced", "profiles": ["balanced", "performance"]}
        scaling = {"thermal_zones": [{"sensor": "cpu", "temperature_celsius": 85.0}]}
        with patch.object(cpu_optimizer.platform, "system", return_value="Linux"), \
             patch.object(cpu_optimizer.shutil, "which", return_value="/usr/bin/powerprofilesctl"), \
             patch.object(cpu_optimizer, "_power_profile_inventory", return_value=inventory), \
             patch.object(cpu_optimizer, "inspect_cpu_scaling", return_value=scaling), \
             patch.object(cpu_optimizer.subprocess, "run") as run:
            with self.assertRaises(RuntimeError):
                cpu_optimizer.set_power_profile("performance", confirm=True)
        run.assert_not_called()

    def test_profile_name_is_allowlisted(self):
        with self.assertRaises(ValueError):
            cpu_optimizer.set_power_profile("overclock")


class CleanupTests(unittest.TestCase):
    def _old_file(self, path: Path, days: int = 45):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("temporary test file")
        old = path.stat().st_mtime - days * 86400
        os.utime(path, (old, old))

    def test_preview_is_read_only_and_filters_hidden_links_and_recent_files(self):
        with tempfile.TemporaryDirectory() as temp_root:
            root = Path(temp_root) / "scope"
            root.mkdir()
            old_file = root / "old.tmp"
            recent_file = root / "recent.tmp"
            hidden_file = root / ".hidden.tmp"
            self._old_file(old_file)
            recent_file.write_text("recent")
            self._old_file(hidden_file)
            link = root / "linked.tmp"
            link.symlink_to(old_file)
            plan = preview_cleanup(root, older_than_days=30)
            self.assertEqual(plan["candidate_files"], 1)
            self.assertEqual(plan["files"][0]["relative_path"], "old.tmp")
            self.assertTrue(old_file.exists())
            self.assertTrue(link.is_symlink())

    def test_scope_outside_temp_tree_is_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as elsewhere:
            with self.assertRaises(ValueError):
                preview_cleanup(elsewhere, older_than_days=30)

    def test_quarantine_requires_confirmation_and_restore_is_reversible(self):
        with tempfile.TemporaryDirectory() as temp_root:
            base = Path(temp_root)
            root = base / "scope"
            root.mkdir()
            original = root / "stale.tmp"
            self._old_file(original)
            plan_path = base / "plan.json"
            plan = preview_cleanup(root, older_than_days=30)
            plan_path.write_text(json.dumps(plan))
            quarantine_base = base / "quarantine"
            with self.assertRaises(ValueError):
                quarantine_from_plan(plan_path, quarantine_dir=quarantine_base)
            result = quarantine_from_plan(plan_path, confirm=True, quarantine_dir=quarantine_base)
            self.assertEqual(result["moved_count"], 1)
            self.assertFalse(original.exists())
            restored = restore_quarantine(result["quarantine_id"], confirm=True, quarantine_dir=quarantine_base)
            self.assertEqual(restored["restored_count"], 1)
            self.assertEqual(original.read_text(), "temporary test file")

    def test_tampered_plan_cannot_reduce_minimum_age(self):
        with tempfile.TemporaryDirectory() as temp_root:
            base = Path(temp_root)
            root = base / "scope"
            root.mkdir()
            original = root / "stale.tmp"
            self._old_file(original)
            plan_path = base / "plan.json"
            plan = preview_cleanup(root, older_than_days=30)
            plan["older_than_days"] = 1
            plan_path.write_text(json.dumps(plan))
            with self.assertRaises(ValueError):
                quarantine_from_plan(plan_path, confirm=True, quarantine_dir=base / "quarantine")
            self.assertTrue(original.exists())

    def test_changed_file_is_not_quarantined_after_preview(self):
        with tempfile.TemporaryDirectory() as temp_root:
            base = Path(temp_root)
            root = base / "scope"
            root.mkdir()
            original = root / "stale.tmp"
            self._old_file(original)
            plan_path = base / "plan.json"
            plan_path.write_text(json.dumps(preview_cleanup(root, older_than_days=30)))
            original.write_text("changed after preview")
            result = quarantine_from_plan(plan_path, confirm=True, quarantine_dir=base / "quarantine")
            self.assertEqual(result["moved_count"], 0)
            self.assertTrue(original.exists())

    def test_restore_does_not_overwrite_existing_destination(self):
        with tempfile.TemporaryDirectory() as temp_root:
            base = Path(temp_root)
            root = base / "scope"
            root.mkdir()
            original = root / "stale.tmp"
            self._old_file(original)
            plan_path = base / "plan.json"
            plan_path.write_text(json.dumps(preview_cleanup(root, older_than_days=30)))
            result = quarantine_from_plan(plan_path, confirm=True, quarantine_dir=base / "quarantine")
            original.write_text("new user file")
            restored = restore_quarantine(result["quarantine_id"], confirm=True, quarantine_dir=base / "quarantine")
            self.assertEqual(restored["restored_count"], 0)
            self.assertEqual(original.read_text(), "new user file")


if __name__ == "__main__":
    unittest.main()
