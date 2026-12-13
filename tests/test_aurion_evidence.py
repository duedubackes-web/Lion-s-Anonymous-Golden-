import json
import tempfile
import unittest
from pathlib import Path

from aurion_evidence import create_manifest, verify_manifest, _validate_manifest


class EvidenceManifestTests(unittest.TestCase):
    def test_create_and_verify_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "a.txt").write_text("evidence", encoding="utf-8")
            (root / "nested").mkdir()
            (root / "nested" / "b.bin").write_bytes(b"\x00\x01")
            manifest = create_manifest(root, case_id="CASE-001")
            result = verify_manifest(root, manifest)
            self.assertEqual(result["counts"]["ok"], 2)
            self.assertTrue(result["integrity_passed"])

    def test_detect_modified_missing_and_unlisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "known.txt").write_text("original", encoding="utf-8")
            manifest = create_manifest(root)
            (root / "known.txt").write_text("modified", encoding="utf-8")
            (root / "extra.txt").write_text("extra", encoding="utf-8")
            result = verify_manifest(root, manifest)
            self.assertEqual(result["counts"]["changed"], 1)
            self.assertEqual(result["counts"]["unlisted"], 1)
            self.assertFalse(result["integrity_passed"])

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            (root / "gone.txt").write_text("x", encoding="utf-8")
            manifest = create_manifest(root)
            (root / "gone.txt").unlink()
            result = verify_manifest(root, manifest)
            self.assertEqual(result["counts"]["missing"], 1)

    def test_reject_path_traversal(self):
        bad = {
            "schema": "aurion.evidence-manifest", "version": 1, "algorithm": "SHA-256",
            "files": [{"name": "../secret", "size": 1, "sha256": "a" * 64}],
        }
        with self.assertRaises(ValueError):
            _validate_manifest(bad)

    def test_manifest_does_not_include_absolute_source_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "private-case"
            root.mkdir()
            (root / "record.txt").write_text("sample", encoding="utf-8")
            serialized = json.dumps(create_manifest(root))
            self.assertNotIn(str(root), serialized)


if __name__ == "__main__":
    unittest.main()
