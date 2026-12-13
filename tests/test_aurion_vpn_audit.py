import unittest
from aurion_vpn_audit import audit

class WireGuardAuditTests(unittest.TestCase):
    def test_no_secret_disclosure(self):
        secret="EXAMPLE_SECRET_DO_NOT_USE"
        report=audit(f"""[Interface]\nPrivateKey = {secret}\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = example\nAllowedIPs = 10.8.0.0/24\n""")
        self.assertNotIn(secret,str(report))
        self.assertFalse(report["errors"])
    def test_warns_full_tunnel(self):
        report=audit("[Interface]\nPrivateKey = <GENERATE_LOCALLY>\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = example\nAllowedIPs = 0.0.0.0/0, ::/0\n")
        self.assertTrue(any("todo o tráfego" in x for x in report["warnings"]))
    def test_invalid_route(self):
        report=audit("[Interface]\nPrivateKey = placeholder\n[Peer]\nPublicKey = example\nAllowedIPs = invalid\n")
        self.assertTrue(report["errors"])
if __name__=="__main__": unittest.main()
