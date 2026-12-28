"""AURION Quantum-Inspired Correlator (QIC).

This is a deterministic, explainable correlation engine inspired by
probabilistic evidence fusion and graph analysis. It is NOT quantum computing,
a trained AI model, or proof that an event is malicious.

Input: newline-delimited AURION JSON events. Output: a JSON report.
Read-only: it never kills processes, blocks traffic, edits files, or changes
host security policy.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA = "aurion.qic.report.v1"
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_EVENTS = 100_000

# Conservative evidence weights. Multiple observations of the same class do
# not stack without limit; independent classes contribute more than repetition.
WEIGHTS = {
    "download_then_execute": 2.4,
    "reverse_shell_pattern": 2.8,
    "ransom_note_content": 2.7,
    "prompt_injection_text": 1.0,
    "yara_match": 2.0,
    "high_entropy_section": 0.35,
    "suspicious_autostart": 1.8,
    "unexpected_network_listener": 1.2,
    "process_parent_anomaly": 0.8,
    "upstream_high_risk": 1.2,
    "execution_from_temporary_path": 1.3,
    "shell_network_connection": 1.8,
    "web_service_spawned_shell": 2.6,
    "correlated_temp_execution_and_network": 2.8,
}
LINK_FIELDS = ("sha256", "pid", "ppid", "path", "process_name", "remote_ip", "domain")


def _timestamp(event: dict[str, Any]) -> float | None:
    raw = event.get("timestamp_utc") or event.get("timestamp")
    if isinstance(raw, (int, float)) and math.isfinite(raw):
        return float(raw)
    if isinstance(raw, str):
        try:
            value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return value.timestamp()
        except ValueError:
            return None
    return None


def _signals(event: dict[str, Any]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    findings = event.get("findings", [])
    if isinstance(findings, list):
        for finding in findings[:100]:
            if not isinstance(finding, dict):
                continue
            category = str(finding.get("category") or finding.get("rule") or "").lower()
            if category in WEIGHTS:
                signals.append({
                    "class": category,
                    "weight": WEIGHTS[category],
                    "source": "finding",
                    "detail": str(finding.get("description") or finding.get("message") or category)[:240],
                })
    event_type = str(event.get("type", "")).lower()
    if event_type in ("process_start", "file_triage") and event.get("risk_label") in ("high", "critical"):
        signals.append({
            "class": "upstream_high_risk",
            "weight": 1.2 if event.get("risk_label") == "high" else 1.8,
            "source": "upstream_assessment",
            "detail": "Classificação de risco recebida de outro módulo; requer validação independente.",
        })
    if event.get("unexpected_listener") is True:
        signals.append({
            "class": "unexpected_network_listener", "weight": WEIGHTS["unexpected_network_listener"],
            "source": "event_field", "detail": "Evento marcado como listener inesperado.",
        })
    return signals


def _entity_tokens(event: dict[str, Any]) -> set[str]:
    tokens = set()
    for field in LINK_FIELDS:
        value = event.get(field)
        if isinstance(value, (str, int)) and str(value).strip():
            raw = str(value).strip().lower()
            if len(raw) <= 512:
                tokens.add(f"{field}:{raw}")
    return tokens


def _score(signals: list[dict[str, Any]], linked_events: int) -> tuple[int, str, str]:
    # Cap each evidence class to reduce duplicate-event amplification.
    by_class: dict[str, float] = {}
    for signal in signals:
        key = signal["class"]
        by_class[key] = max(by_class.get(key, 0.0), float(signal["weight"]))
    evidence = sum(by_class.values())
    diversity = len(by_class)
    correlation_bonus = min(1.5, max(0, linked_events - 1) * 0.35)
    raw = evidence + correlation_bonus + max(0, diversity - 1) * 0.25
    score = min(100, round(100 * (1 - math.exp(-raw / 5.0))))
    if score >= 65:
        label = "high"
    elif score >= 40:
        label = "medium"
    elif score >= 18:
        label = "low"
    else:
        label = "informational"
    confidence = "moderate" if diversity >= 2 and linked_events >= 2 else "limited"
    return score, label, confidence


def correlate(events: Iterable[dict[str, Any]], window_seconds: int = 300) -> dict[str, Any]:
    if not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds deve estar entre 1 e 86400")
    rows = []
    for index, event in enumerate(events):
        if index >= MAX_EVENTS:
            raise ValueError(f"Entrada excede o limite de {MAX_EVENTS} eventos.")
        if not isinstance(event, dict):
            continue
        rows.append((event, _timestamp(event), _signals(event), _entity_tokens(event)))

    by_asset: dict[str, list[int]] = defaultdict(list)
    for index, (event, _, _, _) in enumerate(rows):
        asset = str(event.get("asset") or event.get("hostname") or "unknown")[:256]
        by_asset[asset].append(index)

    clusters = []
    for asset, indices in sorted(by_asset.items()):
        # Greedy temporal clusters; each event joins the current cluster when
        # it falls within the window of that cluster's first timestamp.
        indices.sort(key=lambda i: (rows[i][1] is None, rows[i][1] or 0))
        groups: list[list[int]] = []
        for idx in indices:
            ts = rows[idx][1]
            if not groups:
                groups.append([idx])
                continue
            first_ts = rows[groups[-1][0]][1]
            # Missing or invalid timestamps cannot establish temporal proximity.
            # Keep each such event isolated instead of falsely correlating it.
            if ts is None or first_ts is None:
                groups.append([idx])
            elif ts - first_ts <= window_seconds:
                groups[-1].append(idx)
            else:
                groups.append([idx])

        for group in groups:
            all_signals = [s for idx in group for s in rows[idx][2]]
            if not all_signals:
                continue
            token_owners: dict[str, list[int]] = defaultdict(list)
            for idx in group:
                for token in rows[idx][3]:
                    token_owners[token].append(idx)
            shared = [
                {"entity": token, "event_count": len(set(owners))}
                for token, owners in sorted(token_owners.items())
                if len(set(owners)) > 1
            ]
            score, label, confidence = _score(all_signals, len(group))
            clusters.append({
                "asset": asset,
                "event_count": len(group),
                "risk_score": score,
                "risk_label": label,
                "confidence": confidence,
                "signal_classes": sorted({s["class"] for s in all_signals}),
                "shared_entities": shared[:50],
                "evidence": all_signals[:100],
                "event_indices": group,
                "interpretation": "Correlação heurística explicável; não é confirmação de comprometimento.",
                "recommended_action": "review_and_collect_context" if label in ("medium", "high") else "continue_observing",
            })

    clusters.sort(key=lambda item: (-item["risk_score"], item["asset"]))
    return {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "method": "deterministic_weighted_evidence_fusion",
        "quantum_status": "quantum_inspired_only_no_quantum_hardware",
        "read_only": True,
        "events_received": len(rows),
        "clusters": clusters,
        "limitations": [
            "Scores are heuristic prioritization values, not probabilities.",
            "Missing telemetry can hide relationships; benign software can trigger heuristics.",
            "No automatic containment or remediation is performed.",
        ],
    }


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"Entrada excede {MAX_INPUT_BYTES} bytes.")
    result = []
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if len(result) >= MAX_EVENTS:
                raise ValueError(f"Arquivo excede o limite de {MAX_EVENTS} eventos.")
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"JSON inválido na linha {line_number}: {error.msg}") from error
            if isinstance(item, dict):
                result.append(item)
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Correlação heurística explicável AURION QIC.")
    parser.add_argument("input", type=Path, help="Arquivo JSONL de eventos AURION.")
    parser.add_argument("--output", type=Path, help="Arquivo JSON novo; não sobrescreve.")
    parser.add_argument("--window", type=int, default=300, help="Janela temporal em segundos.")
    args = parser.parse_args(argv)
    try:
        report = correlate(load_jsonl(args.input), args.window)
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(payload)
        else:
            print(payload, end="")
    except (OSError, ValueError) as error:
        parser.exit(2, f"Erro: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
