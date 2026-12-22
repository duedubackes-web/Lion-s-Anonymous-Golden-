"""AURION Evidence Constellation: explainable cross-report correlation.

Consumes explicitly selected local AURION JSON/JSONL reports. It never scans the
host, executes samples, connects to a network, changes files, or performs response
actions. Correlations are evidence links, not proof of malware or causality.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.evidence-constellation.v1"
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 256 * 1024 * 1024
MAX_SOURCES = 30
MAX_EVENTS = 100_000
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

SUPPORTED_SCHEMAS = {
    "aurion.full_scan.v1",
    "aurion.file-scan.v1",
    "aurion.risk-fusion.v1",
    "aurion.endpoint.scan.v1",
    "aurion.anomaly-report.v1",
    "aurion.event.v1",
}


class CorrelationError(ValueError):
    """Raised when a source report is invalid or outside the supported scope."""


def _sha(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if SHA256_RE.fullmatch(value) else None


def _text(value: Any, limit: int = 220) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = " ".join("".join(ch for ch in value if ch >= " " or ch in "\t").split())
    return cleaned[:limit]


def _basename(value: Any) -> str | None:
    raw = _text(value, 2048)
    if not raw:
        return None
    return raw.replace("\\", "/").rstrip("/").split("/")[-1][:160] or None


def _path_ref(value: Any) -> str | None:
    raw = _text(value, 4096)
    if not raw:
        return None
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def _stable_id(prefix: str, value: str) -> str:
    return prefix + hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:20]

def _safe_excerpt(value: Any, limit: int = 220) -> str:
    """Keep short explanatory labels while redacting absolute path-like tokens."""
    raw = _text(value, limit * 2)
    raw = re.sub(r"(?<![A-Za-z0-9])/(?:[^\s,;]+)", "[caminho omitido]", raw)
    raw = re.sub(r"\b[A-Za-z]:\\(?:[^\s,;]+)", "[caminho omitido]", raw)
    return raw[:limit]




def _read_source(path: Path) -> tuple[dict[str, Any] | list[dict[str, Any]], str, int]:
    """Read one regular local file without following a symlink; return parsed data and digest."""
    try:
        before = path.lstat()
    except OSError as exc:
        raise CorrelationError(f"Não foi possível consultar {path.name}: {type(exc).__name__}") from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise CorrelationError(f"Fonte não é arquivo regular sem link simbólico: {path.name}")
    if before.st_size > MAX_SOURCE_BYTES:
        raise CorrelationError(f"Fonte excede 64 MiB: {path.name}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise CorrelationError(f"Não foi possível abrir {path.name}: {type(exc).__name__}") from exc

    try:
        opened = os.fstat(descriptor)
        if (not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
            raise CorrelationError(f"Fonte mudou durante a abertura: {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SOURCE_BYTES:
                raise CorrelationError(f"Fonte excede 64 MiB: {path.name}")
            chunks.append(chunk)
    finally:
        os.close(descriptor)

    raw = b"".join(chunks)
    digest = hashlib.sha256(raw).hexdigest()
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorrelationError(f"Fonte não está em UTF-8: {path.name}") from exc

    try:
        value = json.loads(decoded)
        if isinstance(value, dict):
            return value, digest, 1
    except json.JSONDecodeError:
        pass

    rows: list[dict[str, Any]] = []
    malformed = 0
    for line in decoded.splitlines():
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > 1_000_000 or len(rows) >= MAX_EVENTS:
            malformed += 1
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(item, dict):
            rows.append(item)
        else:
            malformed += 1

    if rows and all(row.get("schema") == "aurion.event.v1" for row in rows):
        if malformed:
            raise CorrelationError(
                f"JSONL contém {malformed} linha(s) inválida(s): {path.name}"
            )
        return rows, digest, len(rows)
    raise CorrelationError(
        f"JSON/JSONL não reconhecido em {path.name}; linhas inválidas: {malformed}"
    )


def _severity_score(value: Any) -> int:
    label = _text(value, 24).lower()
    return {
        "critical": 100, "high": 75, "medium": 45, "review": 35,
        "low": 20, "info": 5, "test": 0,
    }.get(label, 0)


def _number(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return max(0, min(100, int(value)))


def _row_score(row: dict[str, Any]) -> int:
    explicit = _number(row.get("risk_score"))
    if explicit is None:
        explicit = _number(row.get("fusion_score"))
    scores = [explicit or 0]
    raw_findings = row.get("findings") if isinstance(row.get("findings"), list) else []
    scores.extend(_severity_score(f.get("severity")) for f in raw_findings if isinstance(f, dict))
    scores.append(_severity_score(row.get("risk_label")))
    scores.append(_severity_score(row.get("risk_band")))
    return max(scores)


def _finding_record(source_id: str, index: int, finding: Any,
                    artifact_id: str | None = None) -> dict[str, Any] | None:
    if isinstance(finding, str):
        title, severity, rule_id, evidence = _safe_excerpt(finding), "info", None, ""
    elif isinstance(finding, dict):
        title = _safe_excerpt(finding.get("title") or finding.get("category")
                              or finding.get("rule_id") or finding.get("explanation")
                              or finding.get("reason"), 180)
        severity = _text(finding.get("severity") or finding.get("risk_band"), 24).lower() or "info"
        rule_id = _text(finding.get("rule_id"), 80) or None
        evidence = _safe_excerpt(finding.get("evidence") or finding.get("explanation")
                                 or finding.get("detail"), 220)
    else:
        return None
    if not title:
        return None
    identity = f"{source_id}|{index}|{artifact_id or ''}|{title}|{rule_id or ''}"
    return {
        "id": _stable_id("f_", identity),
        "source_id": source_id,
        "artifact_id": artifact_id,
        "title": title,
        "severity": severity,
        "severity_score": _severity_score(severity),
        "rule_id": rule_id,
        "evidence_summary": ("Detalhe mantido na fonte original; não copiado por privacidade." if evidence else None),
    }


def correlate_reports(inputs: list[str | Path], case_id: str = "CASE-UNASSIGNED") -> dict[str, Any]:
    """Build an explainable evidence graph from explicitly supplied AURION reports."""
    if not inputs:
        raise CorrelationError("Informe pelo menos um relatório.")
    if len(inputs) > MAX_SOURCES:
        raise CorrelationError(f"Máximo de {MAX_SOURCES} relatórios por caso.")
    case_id = re.sub(r"[^A-Za-z0-9_.-]", "-", _text(case_id, 80))[:80] or "CASE-UNASSIGNED"

    source_rows: list[dict[str, Any]] = []
    parsed_sources: list[tuple[str, dict[str, Any] | list[dict[str, Any]]]] = []
    total_source_bytes = 0
    for index, raw_path in enumerate(inputs):
        path = Path(raw_path).expanduser()
        try:
            total_source_bytes += path.lstat().st_size
        except OSError as exc:
            raise CorrelationError(f"Não foi possível consultar {path.name}: {type(exc).__name__}") from exc
        if total_source_bytes > MAX_TOTAL_SOURCE_BYTES:
            raise CorrelationError("Volume total de relatórios excede 256 MiB.")
        parsed, digest, count = _read_source(path)
        if isinstance(parsed, dict):
            schema = _text(parsed.get("schema"), 100)
            if schema not in SUPPORTED_SCHEMAS:
                raise CorrelationError(f"Schema não suportado em {path.name}: {schema or 'ausente'}")
        else:
            schema = "aurion.event.v1"
        source_id = f"s{index + 1}"
        source_rows.append({
            "id": source_id, "name": _basename(path.name) or f"report-{index + 1}",
            "schema": schema, "sha256": digest, "record_count": count,
        })
        parsed_sources.append((source_id, parsed))

    source_nodes = [
        {"id": row["id"], "type": "source", "label": row["name"],
         "schema": row["schema"], "sha256": row["sha256"]}
        for row in source_rows
    ]
    artifacts: dict[str, dict[str, Any]] = {}
    processes: dict[str, dict[str, Any]] = {}
    listeners: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    event_indexes: dict[str, list[dict[str, Any]]] = {}

    def edge(source: str, target: str, relation: str, note: str) -> None:
        key = (source, target, relation)
        edges[key] = {"from": source, "to": target, "relation": relation, "basis": note}

    def add_finding(source_id: str, index: int, finding: Any,
                    artifact_id: str | None = None,
                    related_node: str | None = None) -> None:
        record = _finding_record(source_id, index, finding, artifact_id)
        if not record:
            return
        if any(old["id"] == record["id"] for old in findings):
            return
        findings.append(record)
        if related_node:
            edge(related_node, record["id"], "has_finding", "Achado contido no relatório de origem.")
        edge(source_id, record["id"], "reports", "Registro presente na fonte local.")

    def add_artifact(source_id: str, index: int, row: dict[str, Any]) -> None:
        hashes = row.get("hashes") if isinstance(row.get("hashes"), dict) else {}
        digest = _sha(row.get("sha256") or hashes.get("sha256"))
        if not digest:
            return
        node_id = _stable_id("a_", digest)
        item = artifacts.setdefault(digest, {
            "id": node_id, "type": "artifact", "sha256": digest,
            "names": set(), "path_refs": set(), "source_ids": set(),
            "observations": 0, "source_scores": {}, "finding_ids": [],
        })
        name = _basename(row.get("path") or row.get("name"))
        if name:
            item["names"].add(name)
        ref = _path_ref(row.get("path"))
        if ref:
            item["path_refs"].add(ref)
        item["source_ids"].add(source_id)
        item["observations"] += 1
        score = _row_score(row)
        item["source_scores"][source_id] = max(item["source_scores"].get(source_id, 0), score)
        edge(source_id, node_id, "observed_artifact", "SHA-256 exato extraído de relatório estático.")
        raw_findings = row.get("findings") if isinstance(row.get("findings"), list) else []
        for finding_index, finding in enumerate(raw_findings):
            before = len(findings)
            add_finding(source_id, index * 1000 + finding_index, finding, node_id, node_id)
            if len(findings) > before:
                item["finding_ids"].append(findings[-1]["id"])
        if row.get("risk_band") or row.get("risk_label") or score >= 30:
            add_finding(source_id, index * 1000 + 900,
                        {"title": "Pontuação de risco reportada pela origem",
                         "severity": row.get("risk_band") or row.get("risk_label") or
                                     ("high" if score >= 70 else "medium" if score >= 30 else "info"),
                         "explanation": f"Score de origem: {score}/100."},
                        node_id, node_id)

    def add_process(source_id: str, process: dict[str, Any]) -> str | None:
        pid_value = process.get("pid")
        pid = pid_value if isinstance(pid_value, int) and not isinstance(pid_value, bool) and pid_value >= 0 else None
        name = _text(process.get("name") or process.get("process_name"), 128) or "processo-desconhecido"
        exe = process.get("exe") or process.get("path")
        path_ref = _path_ref(exe)
        exe_name = _basename(exe)
        if pid is None and not path_ref:
            return None
        identity = f"{pid if pid is not None else 'no-pid'}|{path_ref or name.lower()}"
        node_id = _stable_id("p_", identity)
        item = processes.setdefault(identity, {
            "id": node_id, "type": "process", "pid": pid,
            "name": name, "parent_pid": process.get("ppid") if isinstance(process.get("ppid"), int) else None,
            "executable_name": exe_name, "executable_path_ref": path_ref,
            "source_ids": set(), "event_ids": [], "max_observed_risk": 0,
        })
        item["source_ids"].add(source_id)
        edge(source_id, node_id, "observed_process", "Metadados de processo; PID e caminho de executável.")
        return node_id

    def add_listener(source_id: str, listener: dict[str, Any]) -> None:
        port = listener.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            return
        family = _text(listener.get("table"), 12) or "tcp"
        address = _text(listener.get("local_address_hex"), 80)
        address_fingerprint = hashlib.sha256(address.encode()).hexdigest() if address else None
        identity = f"{family}|{port}|{address}"
        node_id = _stable_id("l_", identity)
        item = listeners.setdefault(identity, {
            "id": node_id, "type": "listener", "family": family,
            "port": port, "state": _text(listener.get("state"), 20) or "unknown",
            "address_fingerprint": address_fingerprint, "source_ids": set(),
        })
        item["source_ids"].add(source_id)
        edge(source_id, node_id, "observed_listener",
             "Mesmo endereço local/porta/família no snapshot; não indica serviço malicioso.")

    for source_id, parsed in parsed_sources:
        source_schema = next(row["schema"] for row in source_rows if row["id"] == source_id)
        if source_schema == "aurion.event.v1":
            event_rows = [parsed] if isinstance(parsed, dict) else parsed
            event_indexes[source_id] = []
            for index, event in enumerate(event_rows):
                event_type = _text(event.get("type"), 80) or "unknown"
                process_name = _text(event.get("process_name"), 128) or None
                process = None
                if process_name or event.get("pid") is not None:
                    process = add_process(source_id, {
                        "pid": event.get("pid"), "ppid": event.get("ppid"),
                        "name": process_name, "path": event.get("path"),
                    })
                event_id = _stable_id("ev_", f"{source_id}|{index}|{event_type}")
                risk = _number(event.get("risk_score"))
                assessment = event.get("assessment") if isinstance(event.get("assessment"), dict) else {}
                assessed = _number(assessment.get("risk_score"))
                score = max(risk or 0, assessed or 0)
                record = {
                    "id": event_id, "source_id": source_id, "record_index": index,
                    "timestamp_utc": _text(event.get("timestamp_utc") or event.get("timestamp"), 64) or None,
                    "event_type": event_type, "process_name": process_name,
                    "pid": event.get("pid") if isinstance(event.get("pid"), int) else None,
                    "parent_name": _text(event.get("parent_name"), 128) or None,
                    "risk_score": score or None,
                    "asset": _text(event.get("asset"), 100) or None,
                }
                events.append(record)
                event_indexes[source_id].append(record)
                edge(source_id, event_id, "reports_event", "Evento JSONL preservado por índice de registro.")
                if process:
                    process_record = next((p for p in processes.values() if p["id"] == process), None)
                    edge(event_id, process, "associated_process", "PID/caminho obtidos do mesmo evento.")
                    if process_record:
                        process_record["event_ids"].append(event_id)
                        process_record["max_observed_risk"] = max(
                            process_record["max_observed_risk"], score
                        )
                raw_findings = event.get("findings") if isinstance(event.get("findings"), list) else []
                for finding_index, finding in enumerate(raw_findings):
                    add_finding(source_id, index * 1000 + finding_index, finding, None, event_id)
                if score >= 18:
                    add_finding(source_id, index * 1000 + 950,
                                {"title": "Evento com score de risco de origem",
                                 "severity": "high" if score >= 70 else "medium" if score >= 35 else "low",
                                 "explanation": f"Score reportado: {score}/100."},
                                None, event_id)
            continue

        if not isinstance(parsed, dict):
            continue
        if source_schema in {"aurion.full_scan.v1", "aurion.file-scan.v1", "aurion.risk-fusion.v1"}:
            if source_schema == "aurion.full_scan.v1":
                rows = parsed.get("file_results", [])
            elif source_schema == "aurion.file-scan.v1":
                rows = parsed.get("results", [])
            else:
                rows = parsed.get("items", [])
            if isinstance(rows, list):
                for index, row in enumerate(rows[:MAX_EVENTS]):
                    if isinstance(row, dict) and row.get("status") in (None, "scanned", "allowlisted"):
                        add_artifact(source_id, index, row)

        if source_schema in {"aurion.full_scan.v1", "aurion.endpoint.scan.v1"}:
            endpoint = parsed.get("resource_snapshot") if source_schema == "aurion.full_scan.v1" else parsed
            if isinstance(endpoint, dict):
                process_rows = endpoint.get("processes", [])
                if isinstance(process_rows, list):
                    for process in process_rows[:MAX_EVENTS]:
                        if isinstance(process, dict):
                            add_process(source_id, process)
                listener_rows = endpoint.get("listening_tcp", [])
                if isinstance(listener_rows, list):
                    for listener in listener_rows[:MAX_EVENTS]:
                        if isinstance(listener, dict):
                            add_listener(source_id, listener)


    # Process anomaly reports only after all event buses have been indexed.
    # This keeps event_index links independent of input file order.
    for source_id, parsed in parsed_sources:
        if not isinstance(parsed, dict) or parsed.get("schema") != "aurion.anomaly-report.v1":
            continue
        anomaly_rows = parsed.get("findings", [])
        candidate_buses = list(event_indexes)
        bus_id = candidate_buses[0] if len(candidate_buses) == 1 else None
        for index, finding in enumerate(anomaly_rows[:MAX_EVENTS] if isinstance(anomaly_rows, list) else []):
            if not isinstance(finding, dict):
                continue
            event_index = finding.get("event_index")
            linked_event = None
            if bus_id and isinstance(event_index, int) and 0 <= event_index < len(event_indexes[bus_id]):
                linked_event = event_indexes[bus_id][event_index]
            related_id = linked_event["id"] if linked_event else None
            add_finding(source_id, index, {
                "title": "Anomalia estatística: " + (_text(finding.get("event_type"), 80) or "evento"),
                "severity": finding.get("severity"),
                "explanation": "; ".join(_text(x, 140) for x in finding.get("reasons", []) if isinstance(x, str)),
            }, None, related_id)
            if linked_event:
                edge(source_id, linked_event["id"], "annotates_event",
                     "Vínculo por event_index; válido somente para um único barramento incluído.")

    for artifact in artifacts.values():
        for process in processes.values():
            if artifact["path_refs"] and process["executable_path_ref"] in artifact["path_refs"]:
                edge(artifact["id"], process["id"], "same_path_file_and_executable",
                     "Fingerprint SHA-256 do caminho igual; não comprova que o conteúdo do arquivo é o mesmo.")

    artifact_rows = []
    source_digest = {row["id"]: row["sha256"] for row in source_rows}
    for item in artifacts.values():
        source_scores = item["source_scores"]
        base_score = max(source_scores.values(), default=0)
        distinct_scored_reports = len({
            source_digest[sid] for sid, value in source_scores.items()
            if value >= 30
        })
        bonus = min(20, max(0, distinct_scored_reports - 1) * 10)
        priority = min(100, base_score + bonus)
        artifact_rows.append({
            "id": item["id"], "sha256": item["sha256"],
            "names": sorted(item["names"])[:12],
            "path_fingerprints": sorted(item["path_refs"])[:8],
            "source_ids": sorted(item["source_ids"]),
            "observation_count": item["observations"],
            "max_source_score": base_score,
            "additional_report_bonus": bonus,
            "priority_score": priority,
            "priority_label": "high" if priority >= 70 else "review" if priority >= 30 else "context",
            "finding_ids": sorted(set(item["finding_ids"])),
            "score_is_probability": False,
        })
    artifact_rows.sort(key=lambda row: (-row["priority_score"], row["sha256"]))

    process_rows = []
    for item in processes.values():
        process_rows.append({
            **item, "source_ids": sorted(item["source_ids"]),
            "event_ids": sorted(set(item["event_ids"])),
            "priority_score": item["max_observed_risk"],
            "priority_label": "review" if item["max_observed_risk"] >= 30 else "context",
        })
    process_rows.sort(key=lambda row: (-row["priority_score"], row["name"].lower(), row["pid"] or -1))

    listener_rows = [
        {**item, "source_ids": sorted(item["source_ids"])}
        for item in listeners.values()
    ]
    listener_rows.sort(key=lambda row: (row["port"], row["family"], row["id"]))

    source_map = {row["id"]: row["name"] for row in source_rows}
    clusters = []
    for artifact in artifact_rows:
        if artifact["finding_ids"] or artifact["observation_count"] > 1:
            clusters.append({
                "id": artifact["id"], "kind": "artifact",
                "title": ", ".join(artifact["names"][:2]) or "Artefato sem nome",
                "sha256": artifact["sha256"], "priority_score": artifact["priority_score"],
                "priority_label": artifact["priority_label"],
                "source_names": [source_map[sid] for sid in artifact["source_ids"]],
                "finding_count": len(artifact["finding_ids"]),
                "basis": (
                    f"Score máximo da origem {artifact['max_source_score']}; "
                    f"bônus por relatórios com conteúdo distinto {artifact['additional_report_bonus']}."
                ),
            })
    for process in process_rows:
        if process["event_ids"] or process["priority_score"] >= 30:
            related_findings = {
                edge_row["to"] for edge_row in edges.values()
                if edge_row["from"] == process["id"] and edge_row["relation"] == "has_finding"
            }
            clusters.append({
                "id": process["id"], "kind": "process",
                "title": f"{process['name']} (PID {process['pid'] if process['pid'] is not None else 'n/d'})",
                "sha256": None, "priority_score": process["priority_score"],
                "priority_label": process["priority_label"],
                "source_names": [source_map[sid] for sid in process["source_ids"]],
                "finding_count": len(related_findings),
                "basis": "Vínculo por PID e fingerprint do caminho; PID pode ser reutilizado.",
            })
    clusters.sort(key=lambda row: (-row["priority_score"], row["kind"], row["title"].lower()))

    graph_nodes = source_nodes + artifact_rows + process_rows + listener_rows + events + findings
    graph_edges = list(edges.values())
    return {
        "schema": SCHEMA,
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "case_id": case_id,
        "read_only": True,
        "method": "deterministic_cross_source_evidence_linking",
        "summary": {
            "sources": len(source_rows), "artifacts": len(artifact_rows),
            "process_entities": len(process_rows), "listeners": len(listener_rows),
            "events": len(events), "findings": len(findings),
            "clusters_for_review": sum(row["priority_score"] >= 30 for row in clusters),
            "graph_nodes": len(graph_nodes), "evidence_links": len(graph_edges),
        },
        "sources": source_rows,
        "artifacts": artifact_rows,
        "processes": process_rows,
        "listeners": listener_rows,
        "events": events,
        "findings": findings,
        "clusters": clusters,
        "graph": {"nodes": graph_nodes, "edges": graph_edges},
        "scoring": {
            "meaning": "Prioridade de revisão, não probabilidade de malware.",
            "formula": "máximo score reportado ou severidade; +10 por relatório adicional de conteúdo distinto com score >=30; bônus limitado a 20; teto 100.",
            "identity_rule": "SHA-256 idêntico indica conteúdo idêntico na amostra examinada, não intenção ou malícia.",
        },
        "limitations": [
            "Correlação determinística; não é uma rede neural, agente autônomo nem inteligência artificial generativa.",
            "Relatórios de entrada não são autenticados; o SHA-256 da fonte identifica os bytes importados, não prova quem os produziu.",
            "PID pode ser reutilizado; correspondência de caminho é apenas um indício e caminhos podem mudar.",
            "Mesma porta ou mesmo nome de processo não prova relação maliciosa.",
            "Uma correlação ou score não prova invasão, causalidade, autoria ou malware.",
            "Não captura tráfego, não examina memória privada, não executa, não bloqueia, não apaga e não coloca arquivos em quarentena.",
            "Caminhos completos não são exportados; o relatório conserva apenas nomes e fingerprints SHA-256 de caminhos.",
            "Nenhuma conexão de rede é realizada; nenhum dado é enviado para fora do computador.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AURION Evidence Constellation: correlação local e explicável de relatórios."
    )
    parser.add_argument("--input", action="append", required=True,
                        help="Relatório JSON/JSONL local; repita para adicionar outras fontes.")
    parser.add_argument("--case-id", default="CASE-UNASSIGNED")
    parser.add_argument("--output", type=Path, required=True,
                        help="Novo JSON de saída; não sobrescreve arquivos existentes.")
    args = parser.parse_args(argv)
    try:
        report = correlate_reports(args.input, args.case_id)
        if any(Path(item).expanduser().resolve() == args.output.expanduser().resolve()
               for item in args.input):
            raise CorrelationError("O arquivo de saída não pode ser uma das fontes.")
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, CorrelationError) as exc:
        parser.exit(1, f"Falha na Evidence Constellation: {exc}\n")
    print(json.dumps({"output": args.output.name, **report["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
