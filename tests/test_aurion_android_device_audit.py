import unittest

from aurion_android_device_audit import parse_app_inventory, classify_posture


class AndroidDeviceAuditTests(unittest.TestCase):
    def test_parses_package_and_installer(self):
        raw = "package:/data/app/a/base.apk=com.example.alpha installer=com.android.vending\npackage:com.example.beta installer=com.android.packageinstaller"
        self.assertEqual(
            parse_app_inventory(raw),
            [
                {"package": "com.example.alpha", "installer": "com.android.vending"},
                {"package": "com.example.beta", "installer": "com.android.packageinstaller"},
            ],
        )

    def test_missing_installer_is_not_reported(self):
        self.assertEqual(
            parse_app_inventory("package:com.example.app"),
            [{"package": "com.example.app", "installer": "not_reported"}],
        )

    def test_security_posture_is_conservative(self):
        findings = classify_posture(
            {"ro.debuggable": "0", "ro.secure": "1",
             "ro.boot.verifiedbootstate": "green", "ro.boot.flash.locked": "1"},
            "0",
        )
        self.assertEqual(findings, [])

    def test_reports_review_signals_without_claiming_malware(self):
        findings = classify_posture(
            {"ro.debuggable": "0", "ro.secure": "1",
             "ro.boot.verifiedbootstate": "orange", "ro.boot.flash.locked": "0"},
            "1",
        )
        self.assertEqual(
            {item["id"] for item in findings},
            {"verified_boot_not_green", "bootloader_unlocked", "adb_enabled"},
        )


if __name__ == "__main__":
    unittest.main()
