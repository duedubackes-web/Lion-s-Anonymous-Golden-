import unittest
from datetime import datetime, timezone

from aurion_device_health import parse_android_security_metadata


class AndroidSecurityMetadataTests(unittest.TestCase):
    def test_extracts_only_allowlisted_security_properties(self):
        properties = """[ro.product.manufacturer]: [Example]
[ro.product.model]: [Device X]
[ro.build.version.release]: [15]
[ro.build.version.sdk]: [35]
[ro.build.version.security_patch]: [2030-01-01]
[ro.boot.verifiedbootstate]: [green]
[ro.boot.flash.locked]: [1]
[ro.crypto.state]: [encrypted]
[ro.serialno]: [DO_NOT_KEEP]
"""
        metadata, signals = parse_android_security_metadata(properties, "Enforcing")
        self.assertEqual(metadata["model"], "Device X")
        self.assertEqual(metadata["verified_boot_state"], "green")
        self.assertTrue(metadata["bootloader_locked"])
        self.assertEqual(metadata["selinux_mode"], "Enforcing")
        self.assertEqual(metadata["security_patch_age_days"], 0)
        self.assertFalse(metadata["serial_number_collected"])
        self.assertFalse(metadata["raw_properties_retained"])
        self.assertEqual(signals, [])

    def test_flags_android_security_conditions_for_manual_review(self):
        properties = """[ro.product.model]: [Device Y]
[ro.build.version.security_patch]: [2020-01-01]
[ro.boot.verifiedbootstate]: [orange]
[ro.boot.flash.locked]: [0]
[ro.crypto.state]: [unencrypted]
"""
        metadata, signals = parse_android_security_metadata(properties, "Permissive")
        signal_ids = {signal["id"] for signal in signals}
        self.assertFalse(metadata["bootloader_locked"])
        self.assertIn("android_verified_boot_review", signal_ids)
        self.assertIn("android_bootloader_unlocked", signal_ids)
        self.assertIn("android_selinux_not_enforcing", signal_ids)
        self.assertIn("android_storage_unencrypted", signal_ids)
        self.assertIn("android_security_patch_old", signal_ids)
        self.assertTrue(all(signal["severity"] in {"medium", "high"} for signal in signals))


if __name__ == "__main__":
    unittest.main()
