import unittest
from pathlib import Path


class GatewaySystemdIsolationProfileTests(unittest.TestCase):
    def test_service_uses_unprivileged_identity_and_filesystem_hardening(self):
        unit = Path("deploy/systemd/aurion-agent-gateway.service").read_text()
        for directive in (
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "RestrictNamespaces=yes",
            "MemoryDenyWriteExecute=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "MemoryMax=256M",
            "TasksMax=32",
        ):
            with self.subTest(directive=directive):
                self.assertIn(directive, unit)

    def test_service_is_loopback_only_and_denies_external_ip(self):
        unit = Path("deploy/systemd/aurion-agent-gateway.service").read_text()
        self.assertIn("--host 127.0.0.1", unit)
        self.assertIn("IPAddressAllow=localhost", unit)
        self.assertIn("IPAddressDeny=any", unit)

    def test_audit_is_the_only_declared_persistent_write_path(self):
        unit = Path("deploy/systemd/aurion-agent-gateway.service").read_text()
        self.assertIn("StateDirectory=aurion-gateway", unit)
        self.assertIn("--audit /var/lib/aurion-gateway/audit.jsonl", unit)
        self.assertIn("ProtectSystem=strict", unit)


if __name__ == "__main__":
    unittest.main()
