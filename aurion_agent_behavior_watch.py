"""Offline AURION agent behavior analysis for authenticated gateway audit logs.

Verifies the hash chain before analyzing metadata. Never executes agents/tools,
reads endpoint files, or makes network requests.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ZERO_HASH = "0" * 64
MAX_AUDIT_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
MAX_EVENTS = 250_000
HIGH_IMPACT = {"modify_endpoint", "isolate_network", "quarantine_file", "suspend_process"}


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def read_verified_events(path: str | Path) -> tuple[list[dict[str, Any]], str]:
    source = Path(path)
    if source.is_symlink():
        raise ValueError("audit_symlink_refused")
    if not source.is_file():
        raise ValueError("audit_file_required")
    size = source.stat().st_size
    if size > MAX_AUDIT_BYTES:
        raise ValueError("audit_file_too_large")
    events = []
    previous = ZERO_HASH
    with source.open("rb") as stream:
        for number, raw in enumerate(stream, 1):
            if number > MAX_EVENTS:
                raise ValueError("audit_event_limit_exceeded")
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError(f"audit_line_too_large:{number}")
            try:
                record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise ValueError(f"audit_json_invalid:{number}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"audit_record_not_object:{number}")
            supplied = record.pop("event_sha256", None)
            if record.get("previous_sha256") != previous:
                raise ValueError(f"audit_chain_broken:{number}")
            expected = hashlib.sha256(canonical(record)).hexdigest()
            if not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
                raise ValueError(f"audit_hash_invalid:{number}")
            record["event_sha256"] = supplied
            previous = supplied
            events.append(record)
    return events, previous


def analyze_events(events: list[dict[str, Any]], *, window_seconds: int = 60,
                   deny_threshold: int = 5, burst_threshold: int = 12) -> dict[str, Any]:
    if not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or not 1 <= window_seconds <= 3600:
        raise ValueError("invalid_window_seconds")
    if not isinstance(deny_threshold, int) or isinstance(deny_threshold, bool) or not 2 <= deny_threshold <= 1000:
        raise ValueError("invalid_deny_threshold")
    if not isinstance(burst_threshold, int) or isinstance(burst_threshold, bool) or not 2 <= burst_threshold <= 1000:
        raise ValueError("invalid_burst_threshold")

    by_agent: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        agent = event.get("agent_id")
        if not isinstance(agent, str) or not agent or len(agent) > 64:
            raise ValueError("invalid_agent_identity_in_audit")
        if not isinstance(event.get("tool"), str) or not isinstance(event.get("reason"), str):
            raise ValueError("invalid_audit_event_schema")
        if event.get("executor_invoked") is not False:
            raise ValueError("unexpected_executor_state_in_audit")
        by_agent[agent].append(event)

    findings = []
    summary = {"agents": len(by_agent), "events": len(events),
               "denied": 0, "eligible": 0, "high_impact_attempts": 0}
    for agent, rows in sorted(by_agent.items()):
        rows.sort(key=lambda item: str(item.get("timestamp_utc", "")))
        denied = [row for row in rows if row.get("decision") != "eligible_for_separate_executor"]
        summary["denied"] += len(denied)
        summary["eligible"] += len(rows) - len(denied)
        high = [row for row in rows if row.get("tool") in HIGH_IMPACT]
        summary["high_impact_attempts"] += len(high)
        if len(denied) >= deny_threshold:
            findings.append({"agent_id": agent, "severity": "high",
                             "code": "repeated_policy_denials", "count": len(denied),
                             "explanation": "Muitas solicitações foram negadas; investigar possível tentativa de contornar a política."})
        if high:
            findings.append({"agent_id": agent, "severity": "critical",
                             "code": "high_impact_tool_attempt",
                             "count": len(high),
                             "tools": sorted({row["tool"] for row in high}),
                             "explanation": "O agente tentou solicitar operações de alto impacto, que exigem aprovação humana."})
        tools = {row["tool"] for row in rows}
        if len(tools) >= 4:
            findings.append({"agent_id": agent, "severity": "medium",
                             "code": "tool_scope_expansion", "count": len(tools),
                             "explanation": "O agente solicitou várias classes de ferramenta; revisar se o escopo é necessário."})
        # Count bounded rolling event bursts from ISO timestamps. Invalid timestamps
        # do not become trusted signals; schema remains visible as a limitation.
        times = []
        for row in rows:
            try:
                stamp = datetime.fromisoformat(row["timestamp_utc"].replace("Z", "+00:00")).timestamp()
                times.append(stamp)
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
        times.sort()
        q = deque()
        peak = 0
        for stamp in times:
            q.append(stamp)
            while q and q[0] < stamp - window_seconds:
                q.popleft()
            peak = max(peak, len(q))
        if peak >= burst_threshold:
            findings.append({"agent_id": agent, "severity": "high",
                             "code": "request_burst", "count": peak,
                             "window_seconds": window_seconds,
                             "explanation": "Pico de solicitações acima do limite configurado na janela observada."})

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    findings.sort(key=lambda item: (-rank[item["severity"]], item["agent_id"], item["code"]))
    return {
        "schema": "aurion.agent-behavior-watch.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "findings": findings,
        "assessment": "review_required" if findings else "no_rule_triggered",
        "limitations": [
            "Heurísticas determinísticas; não são prova de intenção maliciosa.",
            "Analisa somente metadados presentes no log de auditoria do gateway.",
            "Não observa agentes fora deste gateway nem detecta ações que não gerem eventos.",
            "A integridade SHA-256 encadeada detecta alterações locais comuns, mas não resiste a um administrador que reescreva toda a cadeia.",
            "O resultado não bloqueia agentes nem executa resposta automática.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION offline AI-agent behavior analysis")
    parser.add_argument("audit", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--deny-threshold", type=int, default=5)
    parser.add_argument("--burst-threshold", type=int, default=12)
    args = parser.parse_args(argv)
    try:
        events, tail = read_verified_events(args.audit)
        report = analyze_events(events, window_seconds=args.window_seconds,
                                deny_threshold=args.deny_threshold,
                                burst_threshold=args.burst_threshold)
        report["audit"] = {"events_verified": len(events), "tail_sha256": tail}
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Falha na análise comportamental: {exc}\n")
    print(json.dumps({"assessment": report["assessment"],
                      "events_verified": len(events),
                      "findings": len(report["findings"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
