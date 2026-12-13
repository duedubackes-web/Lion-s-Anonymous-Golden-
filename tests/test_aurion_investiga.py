import unittest
from aurion_investiga import analyze_text
class InvestigaTests(unittest.TestCase):
    def test_extracts_indicators(self):
        r=analyze_text("From: analista@example.org\nReceived: from mail.example.net (203.0.113.9)\nhttps://example.com/path","sample.eml")
        self.assertIn("203.0.113.9",r["ips"])
        self.assertIn("analista@example.org",r["emails"])
        self.assertIn("example.net",r["domains"])
        self.assertIn("example.com",r["domains"])
        self.assertIn("https://example.com/path",r["urls"])
    def test_ip_scope(self):
        r=analyze_text("10.0.0.8 8.8.8.8")
        self.assertEqual(r["ips"]["10.0.0.8"]["sources"][0]["scope"],"private")
        self.assertEqual(r["ips"]["8.8.8.8"]["sources"][0]["scope"],"global")
    def test_invalid_ipv4_ignored(self):
        self.assertEqual(analyze_text("999.999.999.999")["ips"],{})
if __name__=="__main__": unittest.main()
