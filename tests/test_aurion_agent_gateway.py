import hashlib
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import aurion_agent_gateway as gateway


TOKEN = "test-token-with-more-than-32-characters"
TOKEN_HASH = hashlib.sha256(TOKEN.encode()).hexdigest()


def policy():
    return {
        "schema": "aurion.agent-control-policy.v1",
        "mode": "supervised",
        "autonomy_budget": 5,
        "allowed_tools": ["read_inventory", "analyze_local_file"],
        "hitl_required_for": sorted(
            {"modify_endpoint", "isolate_network", "quarantine_file", "suspend_process"}
        ),
        "max_single_action_cost": 2,
    }


class GatewayUnitTests(unittest.TestCase):
    def test_policy_loader_honors_explicit_file_and_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_path = root / "policy.json"
            policy_path.write_text(json.dumps(policy()), encoding="utf-8")
            self.assertEqual(gateway.load_policy(policy_path), policy())
            link = root / "link.json"
            link.symlink_to(policy_path)
            with self.assertRaises(ValueError):
                gateway.load_policy(link)

    def test_token_hash_configuration_is_strict(self):
        self.assertEqual(gateway.load_agent_hashes(json.dumps({"agent-a": TOKEN_HASH})),
                         {"agent-a": TOKEN_HASH})
        with self.assertRaises(ValueError):
            gateway.load_agent_hashes('{"bad id":"abc"}')
        with self.assertRaises(ValueError):
            gateway.load_agent_hashes('{"agent-a":"' + TOKEN_HASH + '","agent-a":"' + TOKEN_HASH + '"}')

    def test_authentication_maps_secret_to_server_side_identity(self):
        tokens = {"agent-a": TOKEN_HASH}
        self.assertEqual(gateway.authenticate("Bearer " + TOKEN, tokens), "agent-a")
        self.assertIsNone(gateway.authenticate("Bearer wrong", tokens))
        self.assertIsNone(gateway.authenticate(None, tokens))

    def test_audit_chain_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            chain = gateway.AuditChain(path)
            chain.append({"agent_id": "agent-a", "decision": "deny"})
            gateway.AuditChain(path)  # valid chain can be reopened
            path.write_text(path.read_text() + '{"tampered":true}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                gateway.AuditChain(path)

    def test_audit_log_does_not_store_secrets_or_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            service = gateway.Gateway({"agent-a": TOKEN_HASH}, path, policy())
            status, _ = service.authorize("agent-a", {
                "request_id": "req-1", "tool": "analyze_local_file",
                "args": {"path": "/private/evidence.bin", "secret": "never-log-this"},
            })
            self.assertEqual(status, 200)
            log = path.read_text()
            self.assertNotIn(TOKEN, log)
            self.assertNotIn("never-log-this", log)
            self.assertNotIn("/private/evidence.bin", log)

    def test_replay_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = gateway.Gateway({"agent-a": TOKEN_HASH}, Path(tmp) / "audit.jsonl", policy())
            request = {"request_id": "req-1", "tool": "read_inventory"}
            self.assertEqual(service.authorize("agent-a", request)[0], 200)
            status, result = service.authorize("agent-a", request)
            self.assertEqual(status, 409)
            self.assertEqual(result["reason"], "replay_detected")

    def test_unknown_tool_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = gateway.Gateway({"agent-a": TOKEN_HASH}, Path(tmp) / "audit.jsonl", policy())
            status, result = service.authorize("agent-a", {
                "request_id": "req-2", "tool": "run_shell"
            })
            self.assertEqual(status, 200)
            self.assertEqual(result["decision"], "deny_or_recommend_only")
            self.assertEqual(result["reason"], "unknown_tool")

    def test_budget_is_reserved_across_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            limited_policy = policy()
            limited_policy["autonomy_budget"] = 1
            service = gateway.Gateway({"agent-a": TOKEN_HASH}, Path(tmp) / "audit.jsonl",
                                      limited_policy, rate_limit=10)
            first = service.authorize("agent-a", {
                "request_id": "budget-1", "tool": "analyze_local_file"
            })
            second = service.authorize("agent-a", {
                "request_id": "budget-2", "tool": "analyze_local_file"
            })
            self.assertEqual(first[1]["decision"], "eligible_for_separate_executor")
            self.assertEqual(second[1]["reason"], "autonomy_budget_exhausted")

    def test_rate_limit_applies_per_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = gateway.Gateway({"agent-a": TOKEN_HASH}, Path(tmp) / "audit.jsonl",
                                      policy(), rate_limit=1)
            service.authorize("agent-a", {"request_id": "a", "tool": "read_inventory"})
            status, result = service.authorize("agent-a", {
                "request_id": "b", "tool": "read_inventory"
            })
            self.assertEqual(status, 429)
            self.assertEqual(result["reason"], "rate_limit_exceeded")

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"tool":"read_inventory","tool":"run_shell"}',
                       object_pairs_hook=gateway._unique_object)

    def test_audit_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            service = gateway.Gateway({"agent-a": TOKEN_HASH}, path, policy())
            def fail_audit(_event):
                raise OSError("disk unavailable")
            service.audit.append = fail_audit
            status, result = service.authorize("agent-a", {
                "request_id": "req-3", "tool": "read_inventory"
            })
            self.assertEqual(status, 503)
            self.assertEqual(result["reason"], "audit_unavailable")

    def test_replay_and_budget_survive_gateway_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = root / "audit.jsonl"
            state = root / "state.sqlite3"
            limited = policy()
            limited["autonomy_budget"] = 1
            first_service = gateway.Gateway({"agent-a": TOKEN_HASH}, audit, limited,
                                            rate_limit=20, state_path=state)
            first = first_service.authorize("agent-a", {
                "request_id": "persistent-1", "tool": "analyze_local_file"
            })
            self.assertEqual(first[1]["decision"], "eligible_for_separate_executor")
            restarted = gateway.Gateway({"agent-a": TOKEN_HASH}, audit, limited,
                                        rate_limit=20, state_path=state)
            replay = restarted.authorize("agent-a", {
                "request_id": "persistent-1", "tool": "analyze_local_file"
            })
            self.assertEqual(replay[0], 409)
            exhausted = restarted.authorize("agent-a", {
                "request_id": "persistent-2", "tool": "analyze_local_file"
            })
            self.assertEqual(exhausted[1]["reason"], "autonomy_budget_exhausted")

    def test_state_database_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.sqlite3"
            gateway.PersistentSecurityLedger(real)
            link = root / "link.sqlite3"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                gateway.PersistentSecurityLedger(link)

    def test_corrupt_state_database_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "broken.sqlite3"
            state.write_bytes(b"not a sqlite database")
            with self.assertRaises(Exception):
                gateway.Gateway({"agent-a": TOKEN_HASH}, root / "audit.jsonl",
                                policy(), state_path=state)


class GatewayHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        service = gateway.Gateway({"agent-a": TOKEN_HASH},
                                  Path(self.tmp.name) / "audit.jsonl", policy())
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), gateway.make_handler(service))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def send(self, path, payload=None, token=None):
        data = None if payload is None else json.dumps(payload).encode()
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        req = Request(self.url + path, data=data, headers=headers, method="POST")
        try:
            with urlopen(req, timeout=2) as response:
                return response.status, json.loads(response.read())
        except HTTPError as error:
            return error.code, json.loads(error.read())

    def test_health_is_public_but_reports_no_execution(self):
        with urlopen(self.url + "/health", timeout=2) as response:
            data = json.loads(response.read())
        self.assertEqual(data["status"], "ready")
        self.assertFalse(data["tool_execution"])

    def test_authentication_required(self):
        status, result = self.send("/v1/authorize", {
            "request_id": "http-1", "tool": "read_inventory"
        })
        self.assertEqual(status, 401)
        self.assertEqual(result["reason"], "authentication_failed")

    def test_authenticated_request_is_admitted_but_never_executed(self):
        status, result = self.send("/v1/authorize", {
            "request_id": "http-2", "tool": "read_inventory", "args": {}
        }, TOKEN)
        self.assertEqual(status, 200)
        self.assertTrue(result["gateway_enforced"])
        self.assertFalse(result["executor_invoked"])
        self.assertEqual(result["decision"], "eligible_for_separate_executor")

    def test_unknown_route_and_content_type_are_rejected(self):
        self.assertEqual(self.send("/not-a-route", {}, TOKEN)[0], 404)
        req = Request(self.url + "/v1/authorize", data=b'{}',
                      headers={"Authorization": "Bearer " + TOKEN,
                               "Content-Type": "text/plain"}, method="POST")
        try:
            urlopen(req, timeout=2)
        except HTTPError as error:
            self.assertEqual(error.code, 415)


if __name__ == "__main__":
    unittest.main()
