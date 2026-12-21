import json
import tempfile
import unittest
from pathlib import Path

from aurion_ai_guardian import audit_config, main


class AIGuardianTests(unittest.TestCase):
    def test_detects_embedded_secret_without_echoing_value(self):
        secret = "sk-" + "A" * 24
        report = audit_config({"api_key": secret})
        rendered = json.dumps(report)
        self.assertIn("AIG-001", rendered)
        self.assertNotIn(secret, rendered)

    def test_detects_wildcard_filesystem_and_open_network(self):
        report = audit_config({
            "permissions": {"allowed_path": "/"},
            "network": {"allowed_domains": "allow_all"},
        })
        rules = {item["rule_id"] for item in report["findings"]}
        self.assertIn("AIG-002", rules)
        self.assertIn("AIG-003", rules)

    def test_detects_risky_agent_tools_and_unpinned_mcp(self):
        report = audit_config({
            "tools": [{"name": "shell_exec", "description": "run command and delete files"}],
            "mcpServers": {"demo": {"command": "python", "version": "latest"}},
        })
        rules = {item["rule_id"] for item in report["findings"]}
        self.assertIn("AIG-005", rules)
        self.assertIn("AIG-006", rules)
        self.assertIn("AIG-004", rules)

    def test_clean_config_has_no_findings(self):
        report = audit_config({
            "tools": [{"name": "read_status", "description": "Read service status"}],
            "servers": {"local": {"version": "1.2.3"}},
        })
        self.assertEqual(report["summary"]["findings"], 0)

    def test_rejects_non_object(self):
        with self.assertRaises(ValueError):
            audit_config("not a config")

    def test_cli_creates_report_without_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "agent.json"
            output = root / "report.json"
            source.write_text(json.dumps({"tools": [{"name": "terminal"}]}), encoding="utf-8")
            self.assertEqual(main([str(source), "--output", str(output)]), 0)
            self.assertTrue(output.exists())
            with self.assertRaises(SystemExit) as raised:
                main([str(source), "--output", str(output)])
            self.assertEqual(raised.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
