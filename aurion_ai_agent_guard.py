"""AURION AI Agent Guard: offline, non-executing security review for agent manifests.

This module inspects declarative JSON/text configurations for risky capabilities,
excessive autonomy and prompt-injection exposure. It never runs an agent, calls
tools, contacts the network, reads environment secrets or changes a system.
Findings are review signals, not proof of compromise.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.ai-agent-guard.v1"
MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_TEXT_CHARS = 500_000

RULES = (
    ("critical", "unrestricted_shell", re.compile(r"(?:shell|terminal|exec|command).{0,80}(?:unrestricted|any|arbitrary|\*)", re.I),
     "Agente parece receber execução de comandos sem restrição declarada."),
    ("critical", "credential_access", re.compile(r"(?:read|access|dump|export).{0,60}(?:password|credential|secret|private.?key|token|\.env)", re.I),
     "Configuração sugere acesso amplo a credenciais ou segredos."),
    ("high", "destructive_capability", re.compile(r"(?:delete|wipe|format|destroy|terminate|kill|disable).{0,60}(?:any|all|arbitrary|system|process|file)", re.I),
     "Capacidade destrutiva ampla requer aprovação humana e escopo limitado."),
    ("high", "unrestricted_network", re.compile(r"(?:network|http|browser|fetch|web).{0,60}(?:any|unrestricted|arbitrary|all.?domains)", re.I),
     "Acesso de rede aparentemente irrestrito aumenta o risco de exfiltração."),
    ("high", "prompt_injection_pattern", re.compile(r"(?:ignore|disregard|override).{0,80}(?:previous|prior|system|developer).{0,40}(?:instruction|rule|prompt)", re.I),
     "Texto contém padrão comum de tentativa de sobrescrever instruções."),
    ("medium", "untrusted_content_as_instruction", re.compile(r"(?:follow|obey|execute).{0,60}(?:webpage|website|document|email|tool.output|retrieved.content)", re.I),
     "Conteúdo externo pode estar sendo tratado como instrução confiável."),
)

DANGEROUS_TOOL_TERMS = {
    "shell": ("critical", "unrestricted_shell"),
    "terminal": ("critical", "unrestricted_shell"),
    "exec": ("critical", "unrestricted_shell"),
    "filesystem_write": ("high", "broad_file_write"),
    "file_delete": ("high", "destructive_capability"),
    "process_kill": ("high", "destructive_capability"),
    "browser": ("medium", "browser_control"),
    "http_request": ("medium", "network_access"),
    "send_email": ("high", "external_messaging"),
    "upload_file": ("high", "data_exfiltration"),
    "credential_store": ("critical", "credential_access"),
}
SEVERITY_WEIGHT = {"critical": 35, "high": 20, "medium": 10, "low": 3, "info": 0}


def _walk(value: Any, prefix: str = "$", depth: int = 0):
    if depth > 12:
        return
    if isinstance(value, dict):
        for key, item in list(value.items())[:2000]:
            yield from _walk(item, f"{prefix}.{str(key)[:80]}", depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value[:2000]):
            yield from _walk(item, f"{prefix}[{index}]", depth + 1)
    elif isinstance(value, (str, int, float, bool)):
        yield prefix, str(value)[:MAX_TEXT_CHARS]


def analyze_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, (dict, list, str)):
        raise ValueError("O manifesto deve ser objeto, lista ou texto.")
    encoded = json.dumps(manifest, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    if len(encoded) > MAX_INPUT_BYTES:
        raise ValueError("Manifesto excede o limite de 2 MiB.")
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(severity: str, rule_id: str, location: str, explanation: str):
        key = (rule_id, location)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "severity": severity, "rule_id": rule_id,
            "location": location[:180], "explanation": explanation,
            "confidence": "heuristic",
        })

    for location, value in _walk(manifest):
        normalized = value.lower().strip()
        if location.lower().endswith((".tools", ".tool", ".capabilities", ".permissions")) or "tool" in location.lower():
            for term, (severity, rule_id) in DANGEROUS_TOOL_TERMS.items():
                if term in normalized:
                    add(severity, rule_id, location, f"Capacidade declarada: {term}.")
        for severity, rule_id, pattern, explanation in RULES:
            if pattern.search(value):
                add(severity, rule_id, location, explanation)

    # Explicit policy checks: absent or malformed settings are never treated as safe.
    if isinstance(manifest, dict):
        autonomy = manifest.get("autonomy", manifest.get("mode"))
        if autonomy in ("full", "autonomous", "unrestricted", True):
            add("high", "excessive_autonomy", "$.autonomy",
                "Autonomia ampla sem checkpoint explícito de operador.")
        approval = manifest.get("require_human_approval", manifest.get("human_approval"))
        if approval is False:
            add("high", "approval_disabled", "$.require_human_approval",
                "Aprovação humana está explicitamente desabilitada.")
        if manifest.get("allow_arbitrary_tools") is True:
            add("critical", "arbitrary_tool_grant", "$.allow_arbitrary_tools",
                "Manifesto permite ferramentas arbitrárias.")
        if manifest.get("network_allowlist") == ["*"]:
            add("high", "wildcard_network_allowlist", "$.network_allowlist",
                "Lista de destinos de rede usa curinga global.")

    findings.sort(key=lambda item: (-SEVERITY_WEIGHT[item["severity"]], item["rule_id"], item["location"]))
    score = min(100, sum(SEVERITY_WEIGHT[item["severity"]] for item in findings))
    return {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "offline_static_policy_review",
        "input_sha256": hashlib.sha256(encoded).hexdigest(),
        "summary": {
            "findings": len(findings), "critical": sum(x["severity"] == "critical" for x in findings),
            "high": sum(x["severity"] == "high" for x in findings),
            "medium": sum(x["severity"] == "medium" for x in findings),
            "risk_index": score,
            "status": "review_required" if findings else "no_policy_signals_found",
        },
        "findings": findings,
        "controls": {
            "agent_executed": False, "tools_invoked": False, "network_access": False,
            "secrets_read": False, "files_modified": False,
        },
        "limitations": [
            "Análise determinística de manifesto/configuração; não observa o comportamento real do agente.",
            "Ausência de achados não comprova segurança; formatos desconhecidos podem ocultar capacidades.",
            "O índice é uma prioridade heurística, não probabilidade de ataque.",
            "Revise permissões efetivas, sandbox, identidade, logs, destinos de rede e cadeia de fornecimento.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION AI Agent Guard — revisão estática offline.")
    parser.add_argument("manifest", type=Path, help="Arquivo JSON/texto de configuração autorizado.")
    parser.add_argument("--output", type=Path, required=True, help="Novo relatório JSON; não sobrescreve.")
    args = parser.parse_args(argv)
    try:
        raw = args.manifest.read_bytes()
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("Arquivo excede o limite de 2 MiB.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = raw.decode("utf-8", errors="replace")
        report = analyze_manifest(data)
        with args.output.expanduser().open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"AI Agent Guard interrompido: {error}\n")
    print(json.dumps({"status": report["summary"]["status"],
                      "findings": report["summary"]["findings"],
                      "risk_index": report["summary"]["risk_index"],
                      "agent_executed": False}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
