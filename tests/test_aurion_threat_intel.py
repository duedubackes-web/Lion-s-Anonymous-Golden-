import unittest
from aurion_threat_intel import correlate
class ThreatIntelTests(unittest.TestCase):
    def test_exact_ioc_matches(self):
        r=correlate("connection from 203.0.113.8 to example.test",{"indicators":[
            {"type":"ipv4","value":"203.0.113.8","label":"synthetic"},
            {"type":"domain","value":"example.test","label":"synthetic"}]})
        self.assertEqual(r["match_count"],2)
        self.assertFalse(r["external_lookup_performed"])
    def test_invalid_ioc_ignored(self):
        r=correlate("host 999.999.999.999",{"indicators":[{"type":"ipv4","value":"999.999.999.999"}]})
        self.assertEqual(r["match_count"],0)
if __name__=="__main__": unittest.main()
