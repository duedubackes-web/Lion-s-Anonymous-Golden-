"""AURION Intelligence Core: defensive file triage, behavior scoring and evidence ledger.

Optional YARA support is loaded only when yara-python is installed and a
trusted rules file is explicitly supplied. No scanned file is executed.
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import getpass
import hashlib
import json
import math
import os
import re
import stat
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA = "aurion.intelligence.result.v1"
MAX_FILE_BYTES = 32 * 1024 * 1024
READ_CHUNK = 1024 * 1024
_LEDGER_LOCK = threading.Lock()

PROMPT_INJECTION = re.compile(
    rb"(?i)(ignore\s+(all\s+)?previous\s+instructions|reveal\s+(the\s+)?system\s+prompt|"
    rb"disregard\s+(all\s+)?prior\s+rules|exfiltrate\s+(the\s+)?secrets)"
)
DOWNLOAD_EXEC = re.compile(
    rb"(?is)(?:curl|wget)\b[^\n;|]{0,500}(?:\|\s*(?:sh|bash)\b|;\s*chmod\s+\+x|&&\s*chmod\s+\+x)"
)
REVERSE_SHELL = re.compile(
    rb"(?is)(?:/dev/tcp/|nc\s+(?:-[a-zA-Z]*e|-e)\s|ncat\s+.*--exec|"
    rb"python(?:3)?\s+-c\s+.{0,300}(?:socket|subprocess))"
)
RANSOM_TERMS = re.compile(
    rb"(?i)(your files (?:are|have been) encrypted|pay\s+(?:the\s+)?ransom|"
    rb"decrypt your files|bitcoin wallet|files were encrypted)"
)
RANSOM_NAMES = re.compile(r"(?i)(read.?me|decrypt|recover|restore).{0,20}\.(txt|html?|hta)$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def multi_hash_file(path: Path) -> dict[str, str]:
    digests = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(READ_CHUNK), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for value in data:
        counts[value] += 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length)
                for count in counts if count)


def _pe_sections(data: bytes) -> list[dict[str, Any]]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        return []
    coff = pe_offset + 4
    count = int.from_bytes(data[coff + 2:coff + 4], "little")
    optional_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    table = coff + 20 + optional_size
    sections = []
    for index in range(min(count, 96)):
        offset = table + index * 40
        if offset + 40 > len(data):
            break
        header = data[offset:offset + 40]
        name = header[:8].split(b"\0", 1)[0].decode("ascii", "replace")
        raw_size = int.from_bytes(header[16:20], "little")
        raw_offset = int.from_bytes(header[20:24], "little")
        if not raw_size or raw_offset >= len(data):
            continue
        end = min(raw_offset + raw_size, len(data))
        sample = data[raw_offset:end]
        sections.append({"name": name, "size": len(sample),
                         "entropy": round(shannon_entropy(sample), 4)})
    return sections


def _elf_sections(data: bytes) -> list[dict[str, Any]]:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return []
    elf_class, encoding = data[4], data[5]
    endian = "<" if encoding == 1 else ">" if encoding == 2 else None
    if endian is None or elf_class not in (1, 2):
        return []
    try:
        if elf_class == 2:
            shoff = int.from_bytes(data[40:48], "little" if endian == "<" else "big")
            entsize = int.from_bytes(data[58:60], "little" if endian == "<" else "big")
            count = int.from_bytes(data[60:62], "little" if endian == "<" else "big")
            names_index = int.from_bytes(data[62:64], "little" if endian == "<" else "big")
            fmt = endian + "IIQQQQIIQQ"
        else:
            shoff = int.from_bytes(data[32:36], "little" if endian == "<" else "big")
            entsize = int.from_bytes(data[46:48], "little" if endian == "<" else "big")
            count = int.from_bytes(data[48:50], "little" if endian == "<" else "big")
            names_index = int.from_bytes(data[50:52], "little" if endian == "<" else "big")
            fmt = endian + "IIIIIIIIII"
        import struct
        expected = struct.calcsize(fmt)
        if entsize < expected or count > 4096 or shoff + entsize * count > len(data):
            return []
        headers = [struct.unpack_from(fmt, data, shoff + i * entsize) for i in range(count)]
        if names_index >= len(headers):
            return []
        names_header = headers[names_index]
        names_offset, names_size = names_header[4], names_header[5]
        names = data[names_offset:min(names_offset + names_size, len(data))]
        result = []
        for header in headers:
            name_offset, section_type, flags, addr, offset, size = header[:6]
            if not size or section_type == 8 or offset >= len(data):
                continue
            end = min(offset + size, len(data))
            sample = data[offset:end]
            raw_name = names[name_offset:names.find(b"\0", name_offset)] if name_offset < len(names) else b""
            name = raw_name.decode("utf-8", "replace")[:128]
            result.append({"name": name, "size": len(sample),
                           "entropy": round(shannon_entropy(sample), 4)})
        return result
    except (IndexError, ValueError, OverflowError):
        return []


def analyze_sections(data: bytes) -> dict[str, Any]:
    kind = "PE" if data.startswith(b"MZ") else "ELF" if data.startswith(b"\x7fELF") else "unknown"
    sections = _pe_sections(data) if kind == "PE" else _elf_sections(data) if kind == "ELF" else []
    return {
        "format": kind,
        "file_entropy": round(shannon_entropy(data), 4),
        "sections": sections,
        "high_entropy_sections": [
            section["name"] for section in sections if section["entropy"] >= 7.2
        ],
        "entropy_note": "Entropia elevada pode indicar compressão ou criptografia; não confirma malware.",
    }


def _load_yara(rules_path: str | None):
    if not rules_path:
        return None, "YARA não configurado; análise heurística continua disponível."
    try:
        import yara
        return yara.compile(filepath=rules_path), None
    except ImportError:
        return None, "yara-python não instalado; regras YARA não foram executadas."
    except Exception as error:
        return None, f"Não foi possível carregar o conjunto YARA: {type(error).__name__}"


def _is_python_detector_rule_literal(data: bytes, match, filename: str) -> bool:
    """Avoid flagging a detector's own regex literal as a threat sample.

    This suppression applies only when the matched bytes fall inside an AST
    assignment to one of this engine's named detector-rule constants. It does
    not suppress matching text in ordinary documents, scripts, or binaries.
    """
    if not filename.lower().endswith(".py"):
        return False
    try:
        source = data.decode("utf-8")
        tree = ast.parse(source)
    except (UnicodeDecodeError, SyntaxError, ValueError):
        return False
    line_number = data[:match.start()].count(b"\\n") + 1
    rule_names = {"PROMPT_INJECTION", "DOWNLOAD_EXEC", "REVERSE_SHELL", "RANSOM_TERMS"}
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
        if rule_names.intersection(targets):
            if getattr(node, "lineno", 0) <= line_number <= getattr(node, "end_lineno", 0):
                return True
    return False


def _heuristics(data: bytes, filename: str) -> list[dict[str, Any]]:
    findings = []
    checks = [
        ("download_then_execute", DOWNLOAD_EXEC.search(data),
         "Padrão textual compatível com download seguido de execução", 25),
        ("reverse_shell_pattern", REVERSE_SHELL.search(data),
         "Padrão textual compatível com shell remoto", 30),
        ("ransom_note_content", RANSOM_TERMS.search(data) or RANSOM_NAMES.search(filename),
         "Texto ou nome compatível com nota de extorsão", 35),
        ("prompt_injection_text", PROMPT_INJECTION.search(data),
         "Texto compatível com tentativa de manipular instruções de agente de IA", 12),
    ]
    for category, match, explanation, score in checks:
        if match and not _is_python_detector_rule_literal(data, match, filename):
            findings.append({"category": category, "severity": "medium",
                             "score": score, "explanation": explanation,
                             "confidence": "heuristic"})
    return findings


def scan_file(path: str | Path, rules=None, allowlist: dict | None = None,
              max_bytes: int = MAX_FILE_BYTES) -> dict[str, Any]:
    source = Path(path)
    try:
        info = source.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return {"path": str(source), "status": "skipped", "reason": "not_regular_file"}
        if info.st_size > max_bytes:
            return {"path": str(source), "status": "skipped", "reason": "size_limit",
                    "size": info.st_size}
        hashes = multi_hash_file(source)
        approved = allowlist or {}
        if hashes["sha256"] in set(approved.get("sha256", [])) or str(source.resolve()) in set(approved.get("paths", [])):
            return {"path": str(source), "status": "allowlisted", "hashes": hashes,
                    "findings": [], "risk_score": 0}
        data = source.read_bytes()
        analysis = analyze_sections(data)
        findings = _heuristics(data, source.name)
        yara_matches = []
        if rules is not None:
            try:
                yara_matches = [{"rule": match.rule, "tags": list(match.tags)}
                                for match in rules.match(data=data)]
                for match in yara_matches:
                    findings.append({"category": "yara_match", "severity": "high",
                                     "score": 40, "explanation": f"Regra YARA acionada: {match['rule']}",
                                     "confidence": "signature"})
            except Exception as error:
                findings.append({"category": "yara_error", "severity": "info", "score": 0,
                                 "explanation": f"Falha na análise YARA: {type(error).__name__}",
                                 "confidence": "diagnostic"})
        for name in analysis["high_entropy_sections"]:
            findings.append({"category": "high_entropy_section", "severity": "info",
                             "score": 5, "explanation": f"Seção {name} tem entropia >= 7.2 bits/byte",
                             "confidence": "heuristic"})
        score = min(100, sum(item["score"] for item in findings))
        return {"path": str(source), "status": "scanned", "size": len(data),
                "hashes": hashes, "binary_analysis": analysis, "yara_matches": yara_matches,
                "findings": findings, "risk_score": score,
                "risk_label": "high" if score >= 60 else "medium" if score >= 30 else "low",
                "disclaimer": "Triagem estática; não é veredito de malware."}
    except (OSError, PermissionError) as error:
        return {"path": str(source), "status": "error",
                "reason": type(error).__name__}


def scan_paths(paths: Iterable[str | Path], rules_path: str | None = None,
               allowlist: dict | None = None, workers: int = 4,
               max_bytes: int = MAX_FILE_BYTES) -> dict[str, Any]:
    rules, warning = _load_yara(rules_path)
    safe_workers = max(1, min(int(workers), 16))
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=safe_workers) as pool:
        futures = [pool.submit(scan_file, path, rules, allowlist, max_bytes) for path in paths]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda item: item["path"])
    return {"schema": SCHEMA, "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine": "AURION Intelligence Core", "workers": safe_workers,
            "yara_status": warning or "YARA carregado e executado.",
            "scanned": sum(item["status"] == "scanned" for item in results),
            "skipped": sum(item["status"] == "skipped" for item in results),
            "results": results}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def add_evidence(ledger: str | Path, source: str | Path, case_id: str,
                 module: str = "aurion-intelligence") -> dict[str, Any]:
    source_path = Path(source)
    hashes = multi_hash_file(source_path)
    previous = "0" * 64
    ledger_path = Path(ledger)
    with _LEDGER_LOCK:
        if ledger_path.exists():
            verification = verify_ledger(ledger_path)
            if not verification["valid"]:
                raise ValueError("Ledger inválido; nenhuma nova evidência foi adicionada.")
            previous = verification["last_hash"] or previous
        record = {
            "schema": "aurion.evidence.record.v1",
            "case_id": case_id,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "system_user": getpass.getuser(),
            "source_path": str(source_path.resolve()),
            "size_bytes": source_path.stat().st_size,
            "module": module,
            "hashes": hashes,
            "previous_record_hash": previous,
        }
        record["record_hash"] = hashlib.sha256(_canonical(record)).hexdigest()
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(str(ledger_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            payload = _canonical(record) + b"\n"
            written = os.write(descriptor, payload)
            if written != len(payload):
                raise OSError("Escrita incompleta no ledger.")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    return record


def verify_ledger(ledger: str | Path) -> dict[str, Any]:
    path = Path(ledger)
    previous = "0" * 64
    count = 0
    try:
        if not path.exists():
            return {"valid": True, "records": 0, "last_hash": None}
        with path.open("rb") as stream:
            for raw in stream:
                if not raw.endswith(b"\n"):
                    return {"valid": False, "records": count, "reason": "incomplete_final_record"}
                record = json.loads(raw)
                claimed = record.pop("record_hash", None)
                if record.get("previous_record_hash") != previous:
                    return {"valid": False, "records": count, "reason": "chain_mismatch"}
                actual = hashlib.sha256(_canonical(record)).hexdigest()
                if claimed != actual:
                    return {"valid": False, "records": count, "reason": "record_hash_mismatch"}
                previous = claimed
                count += 1
        return {"valid": True, "records": count, "last_hash": previous if count else None}
    except (OSError, ValueError, json.JSONDecodeError, TypeError):
        return {"valid": False, "records": count, "reason": "unreadable_or_invalid_record"}


class BehaviorEngine:
    """Small stateful correlator. Accepts normalized, authorized metadata events."""
    def __init__(self, window_seconds: int = 300):
        self.window_seconds = max(1, window_seconds)
        self.events = deque(maxlen=10000)
        self._lock = threading.Lock()

    def ingest(self, event: dict[str, Any]) -> dict[str, Any]:
        now = float(event.get("timestamp", datetime.now(timezone.utc).timestamp()))
        kind = str(event.get("type", "unknown"))[:64]
        normalized = {
            "timestamp": now, "type": kind,
            "process_name": str(event.get("process_name", ""))[:128],
            "parent_name": str(event.get("parent_name", ""))[:128],
            "path": str(event.get("path", ""))[:512],
            "destination": str(event.get("destination", ""))[:128],
        }
        with self._lock:
            while self.events and now - self.events[0]["timestamp"] > self.window_seconds:
                self.events.popleft()
            self.events.append(normalized)
            recent = list(self.events)
        signals = []
        if kind == "process_start" and normalized["path"].startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            signals.append(("execution_from_temporary_path", 15, "Processo iniciado em diretório temporário"))
        if kind == "network_connect" and normalized["process_name"] in {"sh", "bash", "dash", "zsh"}:
            signals.append(("shell_network_connection", 35, "Shell associado a evento de conexão de rede"))
        if kind == "process_start" and normalized["parent_name"] in {"nginx", "apache2", "httpd", "php-fpm"} and normalized["process_name"] in {"sh", "bash", "dash"}:
            signals.append(("web_service_spawned_shell", 45, "Serviço web iniciou um shell"))
        rename_events = [item for item in recent if item["type"] == "file_rename"]
        if len(rename_events) >= 20:
            signals.append(("rename_burst", 40, "Rajada de renomeações de arquivos na janela temporal"))
        temp_exec = any(item["type"] == "process_start" and item["path"].startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) for item in recent)
        shell_net = any(item["type"] == "network_connect" and item["process_name"] in {"sh", "bash", "dash", "zsh"} for item in recent)
        if temp_exec and shell_net:
            signals.append(("correlated_temp_execution_and_network", 35, "Execução em diretório temporário correlacionada com conexão de shell"))
        score = min(100, sum(item[1] for item in signals))
        return {
            "timestamp": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "event_type": kind,
            "signals": [{"category": item[0], "score": item[1], "explanation": item[2]} for item in signals],
            "risk_score": score,
            "risk_label": "high" if score >= 60 else "medium" if score >= 30 else "low",
            "action": "observe_and_alert",
            "note": "Correlação heurística; validar contexto antes de concluir comprometimento.",
        }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION Intelligence Core - triagem estática.")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--rules", help="Arquivo YARA local, fornecido pelo operador.")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--output", type=Path, help="Novo arquivo JSON; não sobrescreve.")
    args = parser.parse_args(argv)
    if not 1 <= args.workers <= 16:
        parser.error("--workers deve estar entre 1 e 16")
    report = scan_paths(args.paths, args.rules, workers=args.workers)
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(payload)
        except OSError as error:
            parser.exit(1, f"Não foi possível criar relatório: {error}\n")
    else:
        print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
