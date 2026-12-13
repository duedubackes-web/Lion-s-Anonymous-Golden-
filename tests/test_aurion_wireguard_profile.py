import base64
import unittest

from aurion_wireguard_profile import render_client, validate_endpoint, validate_key

KEY = base64.b64encode(bytes(range(32))).decode()


class WireGuardProfileTests(unittest.TestCase):
    def test_endpoint_validation(self):
        self.assertEqual(validate_endpoint("vpn.example.org:51820"), "vpn.example.org:51820")
        self.assertEqual(validate_endpoint("[2001:db8::1]:51820"), "[2001:db8::1]:51820")
        with self.assertRaises(ValueError):
            validate_endpoint("vpn.example.org:99999")

    def test_key_validation(self):
        self.assertEqual(validate_key(KEY, "key"), KEY)
        with self.assertRaises(ValueError):
            validate_key("not-a-key", "key")

    def test_client_profile_defaults_to_private_vpn_subnet(self):
        config = render_client(KEY, KEY, "vpn.example.org:51820", "10.66.66.2/32", "1.1.1.1", "10.66.66.0/24")
        self.assertIn("AllowedIPs = 10.66.66.0/24", config)
        self.assertIn("PersistentKeepalive = 25", config)

    def test_invalid_address_rejected(self):
        with self.assertRaises(ValueError):
            render_client(KEY, KEY, "vpn.example.org:51820", "not-an-ip", "1.1.1.1", "10.0.0.0/8")


if __name__ == "__main__":
    unittest.main()
