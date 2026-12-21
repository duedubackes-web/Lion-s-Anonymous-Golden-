"""AURION AI Guardian: static audit of AI-agent and MCP configuration files.

Audits operator-selected JSON configuration. It never connects to agents,
invokes tools, executes commands, changes permissions, or transmits secrets.
Findings are indicators for human review, not proof of compromise.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.ai-agent-audit.v1"
MAX_CONFIG_BYTES = 8 * 1024 * 1024
MAX_NODES = 100_000
SECRET_KEY = re.compile(r"(api[_-]?key|secret|password|token|private[_-]?key|credential)", re.I)
SECRET_VALUE = re.compile(r"(?i)(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
DANGEROUS_TOOL = re.compile(r"\b(shell|terminal|exec|execute|run_command|powershell|bash|python|javascript|eval)\b", re.I)
WRITE_TOOL = re.compile(r"\b(delete|remove|write|overwrite|send|publish|transfer|payment|deploy|admin|sudo)\b", re.I)
UNBOUNDED = re.compile(r"(^\*$|^/\*\*$|^/|^[A-Z]:\\\\$|all[_ -]?files|unrestricted|wildcard)", re.I)
NETWORK_WIDE = re.compile(r"(0\.0\.0\.0/0|::/0|allow[_ -]?all|any[_ -]?host|all[_ -]?domains)", re.I)
UNPINNED = {"latest", "*", "main", "master", "stable", "edge"}

def _walk(value: Any, pointer: str = "$", depth: int = 0):
    if depth > 40:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_pointer = pointer + "/" + str(key).replace("~", "~0").replace("/", "~1")
            yield child_pointer, str(key), child
            yield from _walk(child, child_pointer, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, pointer + "/" + str(index), depth + 1)

def _add(findings: list[dict[str, Any]], rule: str, severity: str,
         pointer: str, title: str, detail: str, recommendation: str):
    findings.append({
        "rule_id": rule, "severity": severity, "location": pointer[:500],
        "title": title, "evidence": detail,
        "recommendation": recommendation, "status": "review_required",
    })

def audit_config(config: Any, source_sha256: str | None = None) -> dict[str, Any]:
    if not isinstance(config, (dict, list)):
        raise ValueError("A configuração precisa ser um objeto ou lista JSON.")
    nodes = list(_walk(config))
    if len(nodes) > MAX_NODES:
        raise ValueError("Configuração excede o limite de nós.")
    findings: list[dict[str, Any]] = []
    tool_entries = []
    server_entries = []

    for pointer, key, value in nodes:
        lower = key.lower()
        if SECRET_KEY.search(key) and isinstance(value, str) and value.strip():
            _add(findings, "AIG-001", "high", pointer,
                 "Possível segredo embutido na configuração",
                 "Campo sensível contém valor; o valor foi omitido do relatório.",
                 "Remover o segredo do arquivo, rotacioná-lo se foi versionado e usar cofre/variável de ambiente.")
        elif isinstance(value, str) and SECRET_VALUE.search(value):
            _add(findings, "AIG-001", "high", pointer,
                 "Formato semelhante a credencial encontrado",
                 "Possível token/chave privada; conteúdo não é reproduzido.",
                 "Revogar/rotacionar a credencial e armazená-la fora da configuração.")

        if lower in {"tools", "tool_definitions", "functions"} and isinstance(value, list):
            tool_entries.extend((pointer + "/" + str(i), item) for i, item in enumerate(value) if isinstance(item, dict))
        if lower in {"mcpservers", "mcp_servers", "servers"} and isinstance(value, dict):
            server_entries.extend((pointer + "/" + str(name), item) for name, item in value.items() if isinstance(item, dict))

        if isinstance(value, str):
            if lower in {"path", "root", "allowed_path", "filesystem_root", "directory"} and UNBOUNDED.search(value.strip()):
                _add(findings, "AIG-002", "high", pointer,
                     "Acesso amplo ao sistema de arquivos",
                     "Caminho parece apontar para raiz, curinga ou escopo irrestrito.",
                     "Restringir a diretórios específicos, com leitura/escrita separadas e menor privilégio.")
            if lower in {"host", "hostname", "cidr", "egress", "allowed_hosts", "allowed_domains"} and NETWORK_WIDE.search(value):
                _add(findings, "AIG-003", "high", pointer,
                     "Saída de rede potencialmente irrestrita",
                     "Regra de host/rede parece permitir qualquer destino.",
                     "Usar allowlist de destinos e bloquear saída por padrão.")
            if lower in {"version", "tag", "ref", "revision"} and value.lower() in UNPINNED:
                _add(findings, "AIG-004", "medium", pointer,
                     "Dependência sem versão imutável",
                     "Referência mutável ou genérica detectada.",
                     "Fixar versão e, quando disponível, digest/hash verificado.")
            if lower in {"command", "executable", "shell", "interpreter"} and DANGEROUS_TOOL.search(value):
                _add(findings, "AIG-005", "high", pointer,
                     "Configuração habilita execução de comandos",
                     "Foi identificada referência a shell, interpretador ou execução.",
                     "Desabilitar por padrão; se indispensável, usar sandbox, comandos fixos e aprovação humana.")

    for pointer, tool in tool_entries:
        name = str(tool.get("name") or tool.get("title") or "unnamed_tool")[:120]
        description = str(tool.get("description") or "")[:2000]
        haystack = name + " " + description
        if DANGEROUS_TOOL.search(haystack):
            _add(findings, "AIG-005", "high", pointer,
                 "Ferramenta com capacidade de execução",
                 "Nome/descrição sugere shell, terminal ou execução de código.",
                 "Usar sandbox isolado, allowlist estrita e aprovação antes de efeitos externos.")
        if WRITE_TOOL.search(haystack):
            _add(findings, "AIG-006", "medium", pointer,
                 "Ferramenta com potencial de alteração externa",
                 "Nome/descrição sugere escrita, exclusão, publicação ou transferência.",
                 "Separar leitura de escrita e exigir aprovação por ação com prévia dos parâmetros.")
        schema = tool.get("inputSchema") or tool.get("input_schema")
        if isinstance(schema, dict):
            serialized = json.dumps(schema, ensure_ascii=False).lower()
            if '"type": "string"' in serialized and ("path" in serialized or "command" in serialized) and ("enum" not in serialized):
                _add(findings, "AIG-007", "medium", pointer,
                     "Parâmetro sensível sem enumeração aparente",
                     "Schema contém campo path/command livre sem enum evidente.",
                     "Validar schema, restringir valores e validar autorização no servidor.")

    for pointer, server in server_entries:
        version = server.get("version") or server.get("tag") or server.get("ref")
        if isinstance(version, str) and version.lower() in UNPINNED:
            _add(findings, "AIG-004", "medium", pointer,
                 "Servidor MCP usa referência mutável",
                 "Versão/tag não está fixada.",
                 "Fixar versão/revisão e verificar origem e integridade.")
        command = server.get("command")
        if isinstance(command, str) and DANGEROUS_TOOL.search(command):
            _add(findings, "AIG-005", "high", pointer + "/command",
                 "Servidor MCP inicia interpretador ou shell",
                 "Comando de inicialização referencia interpretador/execução.",
                 "Auditar binário e argumentos, fixar versão, isolar execução e limitar permissões.")

    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda item: (order[item["severity"]], item["rule_id"], item["location"]))
    return {
        "schema": SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_sha256": source_sha256,
        "method": "static_configuration_audit",
        "summary": {
            "findings": len(findings),
            "high": sum(x["severity"] == "high" for x in findings),
            "medium": sum(x["severity"] == "medium" for x in findings),
            "low": sum(x["severity"] == "low" for x in findings),
            "tool_definitions_seen": len(tool_entries),
            "mcp_servers_seen": len(server_entries),
        },
        "findings": findings,
        "disclaimer": "Auditoria estática heurística. Não detecta todo abuso em runtime nem confirma comprometimento.",
        "actions_executed": 0,
        "network_requests": 0,
    }

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Auditoria local de configurações de agentes IA/MCP.")
    parser.add_argument("config", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.config.stat().st_size > MAX_CONFIG_BYTES:
            raise ValueError("Arquivo excede 8 MiB.")
        raw = args.config.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        config = json.loads(raw.decode("utf-8"))
        report = audit_config(config, digest)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as error:
        parser.exit(1, f"Falha na auditoria AI Guardian: {error}\n")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
