"""Authenticated, fail-closed AURION agent policy gateway.

This service authenticates agents and enforces request admission policy. It does
NOT execute tools. Bind to loopback by default; remote exposure requires a
separately managed TLS-terminating reverse proxy and explicit opt-in.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aurion_agent_control_plane import DEFAULT_POLICY, evaluate_request

MAX_BODY = 64 * 1024
MAX_POLICY = 64 * 1024
REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
AGENT_ID = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
ZERO_HASH = "0" * 64


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def load_agent_hashes(raw: str | None = None) -> dict[str, str]:
    """Load {agent_id: sha256(token)}; plaintext tokens are never stored."""
    source = os.environ.get("AURION_GATEWAY_TOKEN_HASHES", "") if raw is None else raw
    if not source:
        return {}
    try:
        data = json.loads(source, object_pairs_hook=_unique_object)
    except json.JSONDecodeError as exc:
        raise ValueError("AURION_GATEWAY_TOKEN_HASHES must be valid JSON") from exc
    if not isinstance(data, dict) or not data:
        raise ValueError("token map must be a non-empty JSON object")
    result: dict[str, str] = {}
    for agent, digest in data.items():
        if (not isinstance(agent, str) or not AGENT_ID.fullmatch(agent)
                or not isinstance(digest, str)
                or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)):
            raise ValueError("invalid agent id or SHA-256 token hash")
        result[agent] = digest.lower()
    return result


def authenticate(header: str | None, token_hashes: dict[str, str]) -> str | None:
    if not isinstance(header, str) or not header.startswith("Bearer "):
        return None
    token = header[7:]
    if not 32 <= len(token) <= 512 or any(ch.isspace() for ch in token):
        return None
    candidate = hashlib.sha256(token.encode("utf-8")).hexdigest()
    matched = None
    # Always compare every configured digest; never accept an unknown identity.
    for agent, expected in token_hashes.items():
        if hmac.compare_digest(candidate, expected):
            matched = agent
    return matched


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def load_policy(path: str | Path | None = None) -> dict[str, Any] | None:
    """Load an explicitly selected bounded JSON policy; default remains safe."""
    if path is None:
        return None
    policy_path = Path(path)
    if policy_path.is_symlink() or not policy_path.is_file():
        raise ValueError("policy_file_required_without_symlink")
    raw = policy_path.read_text(encoding="utf-8")
    if len(raw.encode("utf-8")) > MAX_POLICY:
        raise ValueError("policy exceeds 64 KiB")
    policy = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(policy, dict):
        raise ValueError("policy must be a JSON object")
    return policy


class AuditChain:
    """Append-only, hash-chained metadata log; never records tokens or arguments."""
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.previous = self._verify_and_get_tail()

    def _verify_and_get_tail(self) -> str:
        if not self.path.exists():
            return ZERO_HASH
        previous = ZERO_HASH
        try:
            with self.path.open("r", encoding="utf-8") as stream:
                for line_number, line in enumerate(stream, 1):
                    if len(line) > 16 * 1024:
                        raise ValueError(f"audit_line_too_large:{line_number}")
                    record = json.loads(line, object_pairs_hook=_unique_object)
                    if not isinstance(record, dict):
                        raise ValueError(f"audit_record_not_object:{line_number}")
                    supplied = record.pop("event_sha256", None)
                    if record.get("previous_sha256") != previous:
                        raise ValueError(f"audit_chain_broken:{line_number}")
                    expected = hashlib.sha256(canonical(record)).hexdigest()
                    if not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
                        raise ValueError(f"audit_hash_invalid:{line_number}")
                    previous = supplied
        except (OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError, RecursionError) as exc:
            raise ValueError(f"audit_log_untrusted:{exc}") from exc
        return previous

    def append(self, event: dict[str, Any]) -> str:
        with self.lock:
            record = dict(event)
            record["previous_sha256"] = self.previous
            digest = hashlib.sha256(canonical(record)).hexdigest()
            record["event_sha256"] = digest
            payload = canonical(record) + b"\n"
            self.path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.path, flags, 0o600)
            try:
                # A single append write prevents interleaving between processes
                # only when the filesystem honors O_APPEND; service lock covers threads.
                written = os.write(fd, payload)
                if written != len(payload):
                    raise OSError("short_audit_write")
                os.fsync(fd)
            finally:
                os.close(fd)
            self.previous = digest
            return digest


class Gateway:
    def __init__(
        self,
        token_hashes: dict[str, str],
        audit_path: str | Path,
        policy: dict[str, Any] | None = None,
        rate_limit: int = 30,
        rate_window: int = 60,
        replay_ttl: int = 600,
    ):
        self.token_hashes = token_hashes
        self.policy = DEFAULT_POLICY if policy is None else policy
        self.audit = AuditChain(audit_path)
        self.rate_limit = rate_limit
        self.rate_window = rate_window
        self.replay_ttl = replay_ttl
        self.lock = threading.Lock()
        self.requests: dict[str, deque[float]] = defaultdict(deque)
        self.replays: dict[str, dict[str, float]] = defaultdict(dict)
        self.budgets: dict[str, int] = defaultdict(int)

    def _rate_limited(self, agent: str, now: float) -> bool:
        with self.lock:
            events = self.requests[agent]
            while events and events[0] <= now - self.rate_window:
                events.popleft()
            if len(events) >= self.rate_limit:
                return True
            events.append(now)
            return False

    def authorize(self, agent: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        now = time.monotonic()
        if self._rate_limited(agent, now):
            return 429, {"decision": "deny_or_recommend_only", "reason": "rate_limit_exceeded"}
        request_id = payload.get("request_id")
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            return 400, {"decision": "deny_or_recommend_only", "reason": "invalid_request_id"}
        tool = payload.get("tool")
        if not isinstance(tool, str) or len(tool) > 64:
            return 400, {"decision": "deny_or_recommend_only", "reason": "invalid_tool_name"}
        if set(payload) - {"request_id", "tool", "args"}:
            return 400, {"decision": "deny_or_recommend_only", "reason": "unexpected_request_fields"}
        args = payload.get("args", {})
        if not isinstance(args, dict):
            return 400, {"decision": "deny_or_recommend_only", "reason": "invalid_args"}
        try:
            request_bytes = canonical(payload)
        except (TypeError, ValueError):
            return 400, {"decision": "deny_or_recommend_only", "reason": "invalid_json_value"}
        if len(request_bytes) > MAX_BODY:
            return 413, {"decision": "deny_or_recommend_only", "reason": "request_too_large"}

        replay_key = f"{agent}:{request_id}"
        with self.lock:
            for key, expires in list(self.replays[agent].items()):
                if expires <= now:
                    del self.replays[agent][key]
            if request_id in self.replays[agent]:
                return 409, {"decision": "deny_or_recommend_only", "reason": "replay_detected"}
            self.replays[agent][request_id] = now + self.replay_ttl
            # Bound memory even if an authenticated client floods unique IDs.
            if len(self.replays[agent]) > 10000:
                oldest = min(self.replays[agent], key=self.replays[agent].get)
                del self.replays[agent][oldest]

        request = {"request_id": request_id, "tool": tool, "args": args}
        # Serialize budget evaluation and reservation so concurrent requests cannot
        # each spend the same remaining autonomy budget.
        with self.lock:
            used = self.budgets[agent]
            decision = evaluate_request(request, self.policy, budget_used=used)
            if decision["decision"] == "eligible_for_separate_executor":
                self.budgets[agent] = used + decision["risk_cost"]
        event = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "agent_id": agent,
            "request_id": request_id,
            "tool": tool,
            "request_sha256": decision.get("request_sha256"),
            "policy_sha256": decision.get("policy_sha256"),
            "decision": decision["decision"],
            "reason": decision["reason"],
            "executor_invoked": False,
        }
        try:
            decision["audit_event_sha256"] = self.audit.append(event)
        except OSError:
            # Do not return a positive decision if audit persistence fails.
            return 503, {"decision": "deny_or_recommend_only", "reason": "audit_unavailable"}
        except Exception:
            return 503, {"decision": "deny_or_recommend_only", "reason": "audit_unavailable"}
        decision["agent_id"] = agent
        decision["executor_invoked"] = False
        decision["gateway_enforced"] = True
        return 200, decision


def make_handler(gateway: Gateway):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AURION-Gateway"
        sys_version = ""

        def _send(self, status: int, value: dict[str, Any]) -> None:
            data = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if urlsplit(self.path).path == "/health":
                self._send(200, {"service": "aurion-agent-gateway", "status": "ready",
                                 "tool_execution": False, "authentication_required_for_authorize": True})
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self):
            if urlsplit(self.path).path != "/v1/authorize":
                self._send(404, {"error": "not_found"})
                return
            agent = authenticate(self.headers.get("Authorization"), gateway.token_hashes)
            if agent is None:
                self._send(401, {"decision": "deny_or_recommend_only", "reason": "authentication_failed"})
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._send(415, {"decision": "deny_or_recommend_only", "reason": "application_json_required"})
                return
            length_header = self.headers.get("Content-Length")
            if not length_header or not length_header.isdigit():
                self._send(411, {"decision": "deny_or_recommend_only", "reason": "content_length_required"})
                return
            length = int(length_header)
            if length < 1 or length > MAX_BODY:
                self._send(413, {"decision": "deny_or_recommend_only", "reason": "request_too_large"})
                return
            try:
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("incomplete_body")
                payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
                if not isinstance(payload, dict):
                    raise ValueError("json_object_required")
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                self._send(400, {"decision": "deny_or_recommend_only", "reason": "invalid_json"})
                return
            status, response = gateway.authorize(agent, payload)
            self._send(status, response)

        def log_message(self, fmt, *args):
            # Avoid leaking paths, payloads, or credentials into default logs.
            return

    return Handler


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION authenticated agent policy gateway")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--audit", default="aurion-gateway-audit.jsonl")
    parser.add_argument("--policy", help="Optional JSON policy; default remains recommend-only")
    parser.add_argument("--allow-remote", action="store_true",
                        help="permit non-loopback bind only behind a trusted TLS proxy")
    args = parser.parse_args(argv)
    try:
        token_hashes = load_agent_hashes()
    except ValueError as exc:
        parser.error(str(exc))
    if not token_hashes:
        parser.error("configure AURION_GATEWAY_TOKEN_HASHES before starting")
    if not 1 <= args.port <= 65535:
        parser.error("invalid port")
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        if not args.allow_remote or os.environ.get("AURION_GATEWAY_TRUSTED_TLS_PROXY") != "1":
            parser.error("remote bind requires --allow-remote and AURION_GATEWAY_TRUSTED_TLS_PROXY=1")
    try:
        active_policy = load_policy(args.policy)
        gateway = Gateway(token_hashes, args.audit, policy=active_policy)
        server = ThreadingHTTPServer((args.host, args.port), make_handler(gateway))
    except (OSError, ValueError) as exc:
        parser.error(f"gateway startup refused: {exc}")
    server.daemon_threads = True
    print(f"AURION gateway listening on {args.host}:{args.port}; tool execution disabled")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
