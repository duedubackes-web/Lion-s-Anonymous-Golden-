#!/usr/bin/env python3
"""AURION Evidence Vault: local SHA-256 inventory and integrity verification.

This tool records file metadata and hashes only. It never copies evidence,
executes files, follows symlinks, or modifies source evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

SCHEMA = "aurion-evidence-vault/v1"
DEFAULT_MAX_FILES = 10000
DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024


class VaultError(ValueError):
    pass


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hash_file(path: Path, max_bytes: int) -> tuple[str, int]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    digest = hashlib.sha256()
    size = 0
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise VaultError(f"Not a regular file: {path.name}")
        if before.st_size > max_bytes:
            raise VaultError(f"File exceeds size limit ({max_bytes} bytes): {path.name}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise VaultError(f"File exceeds size limit ({max_bytes} bytes): {path.name}")
                digest.update(chunk)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ) or size != after.st_size:
            raise VaultError(f"File changed while being hashed: {path.name}")
    finally:
        os.close(fd)
    return digest.hexdigest(), size


def _safe_relative(value: str) -> PurePosixPath:
    rel = PurePosixPath(value)
    if rel.is_absolute() or not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
        raise VaultError(f"Unsafe evidence path: {value!r}")
    if "\\" in value or "\x00" in value:
        raise VaultError(f"Unsafe evidence path: {value!r}")
    return rel


def _collect(root: Path, max_files: int, max_file_bytes: int) -> list[dict]:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise VaultError("Evidence source must be a directory")
    entries: list[dict] = []
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept_dirs = []
        for name in sorted(dirs):
            candidate = current_path / name
            if candidate.is_symlink():
                continue
            kept_dirs.append(name)
        dirs[:] = kept_dirs
        for name in sorted(files):
            candidate = current_path / name
            if candidate.is_symlink():
                continue
            try:
                rel = candidate.relative_to(root).as_posix()
                _safe_relative(rel)
                digest, size = _hash_file(candidate, max_file_bytes)
            except (OSError, VaultError) as exc:
                raise VaultError(f"Could not safely inventory {candidate.name}: {exc}") from exc
            entries.append({"path": rel, "size_bytes": size, "sha256": digest})
            if len(entries) > max_files:
                raise VaultError(f"File count exceeds limit ({max_files})")
    entries.sort(key=lambda item: item["path"])
    return entries


def create_manifest(source: str | Path, output: str | Path, case_id: str,
                    max_files: int = DEFAULT_MAX_FILES,
                    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> dict:
    if not case_id or len(case_id) > 128 or any(ord(ch) < 32 for ch in case_id):
        raise VaultError("case_id must contain 1-128 printable characters")
    source_path = Path(source).resolve(strict=True)
    output_path = Path(output).absolute()
    try:
        if output_path.resolve(strict=False).is_relative_to(source_path):
            raise VaultError("Manifest output must be outside the evidence source directory")
    except AttributeError:
        if str(output_path.resolve(strict=False)).startswith(str(source_path) + os.sep):
            raise VaultError("Manifest output must be outside the evidence source directory")
    payload = {
        "schema": SCHEMA,
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "algorithm": "SHA-256",
        "source_directory_name": source_path.name,
        "entry_count": 0,
        "entries": _collect(source_path, max_files, max_file_bytes),
    }
    payload["entry_count"] = len(payload["entries"])
    payload["manifest_sha256"] = hashlib.sha256(_canonical_bytes(payload)).hexdigest()
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(encoded)
    return payload


def verify_manifest(manifest_path: str | Path, source: str | Path,
                    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> dict:
    try:
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VaultError(f"Cannot read manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise VaultError("Unsupported or invalid manifest schema")
    expected_manifest_hash = manifest.get("manifest_sha256")
    unsigned = dict(manifest)
    unsigned.pop("manifest_sha256", None)
    actual_manifest_hash = hashlib.sha256(_canonical_bytes(unsigned)).hexdigest()
    if not isinstance(expected_manifest_hash, str) or expected_manifest_hash != actual_manifest_hash:
        raise VaultError("Manifest integrity check failed")
    entries = manifest.get("entries")
    if not isinstance(entries, list) or manifest.get("entry_count") != len(entries):
        raise VaultError("Manifest entry count is inconsistent")
    root = Path(source).resolve(strict=True)
    if not root.is_dir():
        raise VaultError("Evidence source must be a directory")
    seen: set[str] = set()
    results = []
    for item in entries:
        if not isinstance(item, dict):
            raise VaultError("Invalid manifest entry")
        rel = _safe_relative(str(item.get("path", ""))).as_posix()
        if rel in seen:
            raise VaultError(f"Duplicate manifest path: {rel}")
        seen.add(rel)
        candidate = root.joinpath(*PurePosixPath(rel).parts)
        try:
            # Reject symlinks in every path component, not just the final file.
            cursor = root
            for part in PurePosixPath(rel).parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise VaultError(f"Symlink encountered: {rel}")
            digest, size = _hash_file(candidate, max_file_bytes)
            expected_hash = item.get("sha256")
            expected_size = item.get("size_bytes")
            status = "match" if digest == expected_hash and size == expected_size else "changed"
        except (OSError, VaultError):
            digest, size, status = None, None, "missing_or_unreadable"
        results.append({"path": rel, "status": status, "expected_sha256": item.get("sha256"),
                        "actual_sha256": digest, "expected_size_bytes": item.get("size_bytes"),
                        "actual_size_bytes": size})
    # Detect files added after the manifest was created; symlinks remain excluded.
    current_entries = _collect(root, DEFAULT_MAX_FILES, max_file_bytes)
    for current in current_entries:
        if current["path"] not in seen:
            results.append({"path": current["path"], "status": "added",
                            "expected_sha256": None, "actual_sha256": current["sha256"],
                            "expected_size_bytes": None, "actual_size_bytes": current["size_bytes"]})
    results.sort(key=lambda row: row["path"])
    return {
        "schema": SCHEMA,
        "case_id": manifest.get("case_id"),
        "manifest_sha256": expected_manifest_hash,
        "checked_count": len(results),
        "match_count": sum(row["status"] == "match" for row in results),
        "issue_count": sum(row["status"] != "match" for row in results),
        "results": results,
        "verification": "intact" if all(row["status"] == "match" for row in results) else "review_required",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Evidence Vault — SHA-256 local integrity manifest")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="Create a new manifest without changing source evidence")
    create.add_argument("source", help="Evidence directory")
    create.add_argument("--output", required=True, help="New manifest JSON path (must not exist)")
    create.add_argument("--case-id", required=True, help="Operator-defined case identifier")
    create.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    create.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    verify = sub.add_parser("verify", help="Verify a manifest against the evidence directory")
    verify.add_argument("manifest")
    verify.add_argument("source")
    verify.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            if args.max_files < 1 or args.max_file_bytes < 1:
                raise VaultError("Limits must be positive")
            result = create_manifest(args.source, args.output, args.case_id, args.max_files, args.max_file_bytes)
        else:
            result = verify_manifest(args.manifest, args.source, args.max_file_bytes)
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return 0 if args.command == "create" or result["verification"] == "intact" else 2
    except (VaultError, OSError) as exc:
        print(f"AURION Evidence Vault: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
