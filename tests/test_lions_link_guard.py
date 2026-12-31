import unittest
from lions_link_guard import analyze_url, extract_urls, scan_message
class LinkGuardTests(unittest.TestCase):
    def test_extract_deduplicates_and_normalizes_www(self):
        self.assertEqual(extract_urls("Veja https://example.org/a. https://example.org/a e www.test.com"),["https://example.org/a","https://www.test.com"])
    def test_shortener_flagged(self): self.assertGreaterEqual(analyze_url("https://bit.ly/x")["risk_score"],20)
    def test_credentials_flagged(self): self.assertGreaterEqual(analyze_url("https://u:p@example.org/login")["risk_score"],35)
    def test_ip_flagged(self): self.assertGreaterEqual(analyze_url("http://192.0.2.10/a")["risk_score"],30)
    def test_non_http_scheme_flagged(self): self.assertGreaterEqual(analyze_url("javascript://example.org")["risk_score"],45)
    def test_ordinary_https_low_signal(self): self.assertEqual(analyze_url("https://example.org/")["risk_level"],"low")
    def test_report_declares_no_network_and_whatsapp_limit(self):
        r=scan_message("Recebi https://tinyurl.com/abc")
        self.assertFalse(r["results"][0]["checked_network"])
        self.assertTrue(any("Não intercepta" in x for x in r["limitations"]))
    def test_empty_rejected(self):
        with self.assertRaises(ValueError): analyze_url("")
if __name__=="__main__": unittest.main()
