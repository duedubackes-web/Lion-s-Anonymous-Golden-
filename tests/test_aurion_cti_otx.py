import unittest
from unittest.mock import patch
from aurion_cti_otx import enrich_report, lookup_hash


class OTXTests(unittest.TestCase):
    def test_requires_explicit_consent(self):
        with self.assertRaises(PermissionError):
            enrich_report({"results": []}, "key", consent=False)

    def test_only_valid_sha256_hashes_are_extracted(self):
        report = {"results": [
            {"hashes": {"sha256": "a" * 64}},
            {"hashes": {"sha256": "not-a-hash"}},
        ]}
        with patch("aurion_cti_otx.lookup_hash", return_value={
            "sha256": "a" * 64, "lookup_status": "success", "pulse_count": 2
        }) as lookup:
            result = enrich_report(report, "test-key", consent=True)
        lookup.assert_called_once_with("a" * 64, "test-key")
        self.assertEqual(result["indicators_queried"], 1)
        self.assertIn("Somente hashes", result["privacy"])

    def test_lookup_handles_unavailable_service(self):
        with patch("aurion_cti_otx.urllib.request.urlopen", side_effect=TimeoutError()):
            result = lookup_hash("b" * 64, "key")
        self.assertEqual(result["lookup_status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
