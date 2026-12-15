"""AURION reversible quarantine for explicitly approved local files.

No deletion, process termination, network isolation, or background action.
Quarantine requires a SHA-256 confirmation, an explicit operator flag, an
Enforce receipt with HMAC, and same-filesystem atomic rename. Symlinks,
non-regular files, hard-linked files and unsafe quarantine directories are
refused. Restore is explicit and verifies the original SHA-256.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aurion_containment_receipt import create_receipt, verify_receipt

SCHEMA = "aurion.quarantine-action.v1"
CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_exclusive(path: Path, payload: dict[str, Any]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        data = (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)


def _private_root(raw: Path) -> Path:
    raw.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw_info = raw.lstat()
    if stat.S_ISLNK(raw_info.st_mode) or not stat.S_ISDIR(raw_info.st_mode):
        raise ValueError("A pasta de quarentena não pode ser link simbólico.")
    root = raw.resolve(strict=True)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError("A pasta de quarentena precisa ser um diretório real.")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise ValueError("A pasta de quarentena precisa pertencer ao usuário atual.")
    if info.st_mode & 0o077:
        raise ValueError("A pasta de quarentena precisa ter permissão privada 0700; ajuste-a antes.")
    return root


def quarantine_file(source: Path, quarantine_root: Path, *, case_id: str,
                    confirm_sha256: str, confidence: float, threshold: float,
                    operator_approved: bool, hmac_key: str) -> dict[str, Any]:
    if not operator_approved:
        raise ValueError("Aprovação explícita do operador é obrigatória.")
    if not hmac_key or len(hmac_key) < 24:
        raise ValueError("Configure AURION_RECEIPT_HMAC_KEY com segredo de pelo menos 24 caracteres.")
    original = source.expanduser()
    try:
        original_info = original.lstat()
    except OSError as error:
        raise ValueError(f"Arquivo inacessível: {type(error).__name__}") from error
    if stat.S_ISLNK(original_info.st_mode) or not stat.S_ISREG(original_info.st_mode):
        raise ValueError("Somente arquivo regular; links simbólicos e outros tipos são recusados.")
    if original_info.st_nlink != 1:
        raise ValueError("Arquivo com hard links; quarentena recusada para não afetar outros caminhos.")
    original = original.resolve(strict=True)
    root = _private_root(quarantine_root)
    if original == root or root in original.parents:
        raise ValueError("O arquivo já está dentro da pasta de quarentena.")
    digest = sha256_file(original)
    if len(confirm_sha256) != 64 or digest.lower() != confirm_sha256.lower():
        raise ValueError("SHA-256 não corresponde à confirmação digitada; nenhuma alteração feita.")
    if original.stat().st_dev != root.stat().st_dev:
        raise ValueError("Origem e quarentena precisam estar no mesmo sistema de arquivos para movimentação atômica.")

    case_dir = root / digest
    case_dir.mkdir(mode=0o700)
    receipt_path = case_dir / "containment-receipt.json"
    action_path = case_dir / "quarantine-action.json"
    receipt = create_receipt(
        case_id=case_id, action="quarantine_file", target_ref="sha256:" + digest,
        mode="enforce", confidence=confidence, threshold=threshold,
        operator_approved=True, impact={"critical_service": False, "evidence_only": False},
        hmac_key=hmac_key,
    )
    verification = verify_receipt(receipt, hmac_key=hmac_key)
    if not verification.get("valid") or receipt["decision"] != "eligible_for_separate_human_controlled_executor":
        case_dir.rmdir()
        raise ValueError("Recibo ou política não aprovados; arquivo não foi movido.")
    _write_exclusive(receipt_path, receipt)

    destination = case_dir / "quarantined.bin"
    try:
        # link() creates the destination atomically without overwriting an
        # existing path; unlink the source only after the destination hash
        # has been verified. A crash in between leaves two copies, not zero.
        os.link(original, destination, follow_symlinks=False)
        moved_hash = sha256_file(destination)
        if moved_hash != digest:
            os.unlink(destination)
            raise ValueError("Hash mudou durante a movimentação; original preservado.")
        os.unlink(original)
        record = {
            "schema": SCHEMA,
            "action": "quarantine",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "case_id": case_id,
            "sha256": digest,
            "original_path": str(original),
            "quarantine_path": str(destination),
            "receipt_sha256": receipt["receipt_sha256"],
            "result": "quarantined_reversibly",
            "file_deleted": False,
        }
        _write_exclusive(action_path, record)
    except Exception:
        if destination.exists() and not original.exists():
            try:
                os.link(destination, original, follow_symlinks=False)
                os.unlink(destination)
            except OSError:
                pass
        raise
    return record


def restore_file(case_dir: Path, destination: Path, *, confirm_sha256: str,
                 hmac_key: str) -> dict[str, Any]:
    raw_case_dir = case_dir.expanduser()
    raw_info = raw_case_dir.lstat()
    if stat.S_ISLNK(raw_info.st_mode) or not stat.S_ISDIR(raw_info.st_mode):
        raise ValueError("Pasta de caso não pode ser link simbólico.")
    case_dir = raw_case_dir.resolve(strict=True)
    info = case_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError("Pasta de caso inválida.")
    receipt_path = case_dir / "containment-receipt.json"
    action_path = case_dir / "quarantine-action.json"
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        action = json.loads(action_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("Recibo ou registro de quarentena ausente/inválido.") from error
    if not verify_receipt(receipt, hmac_key=hmac_key).get("valid"):
        raise ValueError("Integridade do recibo inválida; restauração recusada.")
    if action.get("schema") != SCHEMA or action.get("action") != "quarantine":
        raise ValueError("Registro de quarentena inválido.")
    source = Path(action.get("quarantine_path", ""))
    if source.parent != case_dir or source.name != "quarantined.bin":
        raise ValueError("Referência de arquivo em quarentena inválida.")
    source_info = source.lstat()
    if stat.S_ISLNK(source_info.st_mode) or not stat.S_ISREG(source_info.st_mode):
        raise ValueError("Objeto em quarentena não é arquivo regular.")
    digest = sha256_file(source)
    if digest != action.get("sha256") or digest.lower() != confirm_sha256.lower():
        raise ValueError("SHA-256 não confere; restauração interrompida.")
    target = destination.expanduser()
    if target.exists() or target.is_symlink():
        raise ValueError("O destino já existe; nenhum arquivo será sobrescrito.")
    target.parent.mkdir(parents=True, exist_ok=True)
    target_parent = target.parent.resolve(strict=True)
    target = target_parent / target.name
    if source.stat().st_dev != target_parent.stat().st_dev:
        raise ValueError("Origem e destino precisam estar no mesmo sistema de arquivos.")
    # Exclusive hard-link creation prevents overwriting a file created after
    # the earlier existence check. Keep the quarantine copy until verified.
    os.link(source, target, follow_symlinks=False)
    if sha256_file(target) != digest:
        os.unlink(target)
        raise ValueError("Verificação pós-restauração falhou; arquivo permaneceu em quarentena.")
    os.unlink(source)
    record = {
        "schema": SCHEMA,
        "action": "restore",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": action["case_id"],
        "sha256": digest,
        "restored_path": str(target),
        "quarantine_receipt_sha256": receipt["receipt_sha256"],
        "result": "restored_and_hash_verified",
        "file_deleted": False,
    }
    try:
        _write_exclusive(case_dir / "restore-action.json", record)
    except Exception:
        if target.exists() and not source.exists():
            try:
                os.link(target, source, follow_symlinks=False)
                os.unlink(target)
            except OSError:
                pass
        raise
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AURION: quarentena local reversível, com aprovação e recibo.")
    sub = parser.add_subparsers(dest="command", required=True)
    quarantine = sub.add_parser("quarantine")
    quarantine.add_argument("file", type=Path)
    quarantine.add_argument("--quarantine-dir", type=Path, required=True)
    quarantine.add_argument("--case-id", required=True)
    quarantine.add_argument("--confirm-sha256", required=True)
    quarantine.add_argument("--confidence", type=float, required=True)
    quarantine.add_argument("--threshold", type=float, default=0.90)
    quarantine.add_argument("--operator-approved", action="store_true")
    restore = sub.add_parser("restore")
    restore.add_argument("case-dir", type=Path)
    restore.add_argument("--destination", type=Path, required=True)
    restore.add_argument("--confirm-sha256", required=True)
    args = parser.parse_args(argv)
    key = os.environ.get("AURION_RECEIPT_HMAC_KEY", "")
    try:
        if args.command == "quarantine":
            result = quarantine_file(
                args.file, args.quarantine_dir, case_id=args.case_id,
                confirm_sha256=args.confirm_sha256, confidence=args.confidence,
                threshold=args.threshold, operator_approved=args.operator_approved,
                hmac_key=key,
            )
        else:
            if not key or len(key) < 24:
                raise ValueError("Configure AURION_RECEIPT_HMAC_KEY com segredo de pelo menos 24 caracteres.")
            result = restore_file(args.case_dir, args.destination,
                                  confirm_sha256=args.confirm_sha256, hmac_key=key)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"AURION não concluiu a operação: {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
