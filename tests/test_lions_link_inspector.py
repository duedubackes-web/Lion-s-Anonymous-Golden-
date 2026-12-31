import unittest
from unittest.mock import patch
from lions_link_inspector import InspectionBlocked, _resolve_public, inspect_public_url
class InspectorSafetyTests(unittest.TestCase):
    @patch("lions_link_inspector.socket.getaddrinfo")
    def test_blocks_loopback(self,dns):
        dns.return_value=[(2,1,6,"",("127.0.0.1",80))]
        with self.assertRaises(InspectionBlocked): _resolve_public("localhost",80)
    @patch("lions_link_inspector.socket.getaddrinfo")
    def test_blocks_private_network(self,dns):
        dns.return_value=[(2,1,6,"",("192.168.1.10",80))]
        with self.assertRaises(InspectionBlocked): _resolve_public("internal.test",80)
    def test_rejects_file_scheme(self):
        with self.assertRaises(InspectionBlocked): inspect_public_url("file:///etc/passwd")
    def test_rejects_embedded_credentials(self):
        with self.assertRaises(InspectionBlocked): inspect_public_url("https://user:pass@example.com")
    def test_rejects_nonstandard_port(self):
        with self.assertRaises(InspectionBlocked): inspect_public_url("https://example.com:8443")
if __name__=="__main__": unittest.main()
