import json
import tempfile
import unittest
from pathlib import Path

from aurion_evidence_vault import VaultError, create_manifest, verify_manifest


class EvidenceVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.source = self.base / "evidence"
        self.source.mkdir()
        (self.source / "log.txt").write_text("authorized sample\n", encoding="utf-8")
        (self.source / "nested").mkdir()
        (self.source / "nested" / "report.json").write_text('{"ok":true}\n', encoding="utf-8")
        self.manifest = self.base / "case-manifest.json"

    def tearDown(self):
        self.temp.cleanup()

    def test_create_and_verify_manifest(self):
        created = create_manifest(self.source, self.manifest, "CASE-001")
        self.assertEqual(created["entry_count"], 2)
        verified = verify_manifest(self.manifest, self.source)
        self.assertEqual(verified["verification"], "intact")
        self.assertEqual(verified["match_count"], 2)

    def test_detects_changed_evidence(self):
        create_manifest(self.source, self.manifest, "CASE-002")
        (self.source / "log.txt").write_text("modified\n", encoding="utf-8")
        verified = verify_manifest(self.manifest, self.source)
        self.assertEqual(verified["verification"], "review_required")
        self.assertEqual(verified["issue_count"], 1)

    def test_detects_added_evidence_file(self):
        create_manifest(self.source, self.manifest, "CASE-NEW")
        (self.source / "new.txt").write_text("new evidence", encoding="utf-8")
        verified = verify_manifest(self.manifest, self.source)
        self.assertEqual(verified["verification"], "review_required")
        added = [row for row in verified["results"] if row["status"] == "added"]
        self.assertEqual([row["path"] for row in added], ["new.txt"])

    def test_detects_manifest_tampering(self):
        create_manifest(self.source, self.manifest, "CASE-003")
        data = json.loads(self.manifest.read_text(encoding="utf-8"))
        data["case_id"] = "CASE-CHANGED"
        self.manifest.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(VaultError, "Manifest integrity"):
            verify_manifest(self.manifest, self.source)

    def test_never_overwrites_existing_manifest(self):
        self.manifest.write_text("keep", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            create_manifest(self.source, self.manifest, "CASE-004")
        self.assertEqual(self.manifest.read_text(encoding="utf-8"), "keep")

    def test_output_must_be_outside_source(self):
        with self.assertRaisesRegex(VaultError, "outside"):
            create_manifest(self.source, self.source / "manifest.json", "CASE-005")

    def test_symlink_is_not_inventoried(self):
        target = self.base / "outside.txt"
        target.write_text("outside", encoding="utf-8")
        link = self.source / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks unavailable")
        created = create_manifest(self.source, self.manifest, "CASE-006")
        self.assertNotIn("link.txt", [row["path"] for row in created["entries"]])

    def test_rejects_path_traversal_in_manifest(self):
        create_manifest(self.source, self.manifest, "CASE-007")
        data = json.loads(self.manifest.read_text(encoding="utf-8"))
        data["entries"][0]["path"] = "../outside.txt"
        unsigned = dict(data)
        unsigned.pop("manifest_sha256")
        import hashlib
        canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        data["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
        self.manifest.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(VaultError, "Unsafe evidence path"):
            verify_manifest(self.manifest, self.source)


if __name__ == "__main__":
    unittest.main()
