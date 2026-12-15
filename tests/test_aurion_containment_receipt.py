import unittest
from aurion_containment_receipt import create_receipt, verify_receipt


class ReceiptTests(unittest.TestCase):
    def test_monitor_never_eligible_even_with_high_confidence(self):
        receipt = create_receipt(case_id="C1", action="quarantine_file",
                                 target_ref="sha256:" + "a" * 64, mode="monitor",
                                 confidence=0.99, threshold=0.9, operator_approved=True)
        self.assertEqual(receipt["decision"], "recommend_only")
        self.assertFalse(receipt["execution_performed"])

    def test_all_gates_required_for_eligibility_but_no_execution(self):
        receipt = create_receipt(case_id="C1", action="isolate_network",
                                 target_ref="asset:host1", mode="enforce",
                                 confidence=0.99, threshold=0.9,
                                 operator_approved=True, hmac_key="test-secret")
        self.assertEqual(receipt["decision"], "eligible_for_separate_human_controlled_executor")
        self.assertEqual(receipt["integrity"]["status"], "hmac_protected")
        self.assertFalse(receipt["execution_performed"])

    def test_digital_twin_blocks_critical_service(self):
        receipt = create_receipt(case_id="C1", action="suspend_process",
                                 target_ref="pid:42", mode="enforce",
                                 confidence=0.99, threshold=0.9,
                                 operator_approved=True, impact={"critical_service": True})
        self.assertEqual(receipt["decision"], "recommend_only")
        self.assertFalse(receipt["gates"]["digital_twin_passed"])

    def test_confidence_gate(self):
        receipt = create_receipt(case_id="C1", action="suspend_process",
                                 target_ref="pid:42", mode="enforce",
                                 confidence=0.2, threshold=0.9, operator_approved=True)
        self.assertFalse(receipt["gates"]["confidence_threshold_met"])


    def test_hmac_receipt_verifies_and_detects_tampering(self):
        receipt = create_receipt(case_id="C1", action="quarantine_file",
                                 target_ref="sha256:" + "a" * 64, mode="monitor",
                                 hmac_key="test-secret")
        self.assertTrue(verify_receipt(receipt, "test-secret")["valid"])
        self.assertEqual(verify_receipt(receipt)["reason"], "hmac_key_required")
        receipt["case_id"] = "TAMPERED"
        self.assertFalse(verify_receipt(receipt, "test-secret")["valid"])

    def test_receipt_chain_reference_is_checked(self):
        receipt = create_receipt(case_id="C1", action="quarantine_file",
                                 target_ref="sha256:" + "a" * 64,
                                 previous_receipt_hash="previous")
        self.assertTrue(verify_receipt(receipt, expected_previous_hash="previous")["valid"])
        self.assertEqual(verify_receipt(receipt, expected_previous_hash="wrong")["reason"],
                         "chain_mismatch")


if __name__ == "__main__":
    unittest.main()
