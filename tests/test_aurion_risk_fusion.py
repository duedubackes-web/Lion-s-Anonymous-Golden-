import unittest
from aurion_risk_fusion import fuse


class RiskFusionTests(unittest.TestCase):
    def test_cti_features_enrich_without_verdict(self):
        scan = {"results": [{"status": "scanned", "path": "/tmp/sample",
                             "hashes": {"sha256": "a" * 64}, "risk_score": 50,
                             "yara_matches": [{"rule": "x"}],
                             "binary_analysis": {"high_entropy_sections": [".x"]}}]}
        cti = {"provider": "AlienVault OTX", "results": [
            {"sha256": "a" * 64, "lookup_status": "success", "pulse_count": 3}]}
        result = fuse(scan, cti)
        item = result["items"][0]
        self.assertEqual(item["features"]["otx_feature_contribution"], 15)
        self.assertEqual(item["fusion_score"], 55)
        self.assertEqual(item["decision"], "human_review_required")
        self.assertTrue(result["limitations"])

    def test_missing_cti_is_neutral(self):
        scan = {"results": [{"status": "scanned", "risk_score": 50, "hashes": {}}]}
        result = fuse(scan)
        self.assertEqual(result["items"][0]["fusion_score"], 40)
        self.assertEqual(result["items"][0]["features"]["cti_lookup_status"], "not_queried")


if __name__ == "__main__":
    unittest.main()
