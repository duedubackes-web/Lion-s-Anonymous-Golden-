"""AURION local live endpoint sensor: periodic read-only Linux snapshots."""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aurion_endpoint_scan import scan_endpoint

SCHEMA = "aurion.endpoint.live.v1"
_STOP = False


def _stop(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(path.name + f".tmp-{os.getpid()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600)
    try:
        payload = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise


def collect_once(output_dir: Path) -> dict[str, Any]:
    snapshot = scan_endpoint()
    result = {
        "schema": SCHEMA,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sensor_status": "collecting",
        "interval_seconds": None,
        "snapshot": snapshot,
        "transport": "local_only",
        "privacy": {
            "network_upload": False,
            "traffic_capture": False,
            "file_content_collection": False,
            "read_only": True,
        },
    }
    _atomic_json(output_dir / "latest.json", result)
    return result


def run(output_dir: Path, interval: int) -> int:
    if interval < 15 or interval > 3600:
        raise ValueError("interval must be between 15 and 3600 seconds")
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    while not _STOP:
        started = time.monotonic()
        try:
            data = collect_once(output_dir)
            data["interval_seconds"] = interval
            _atomic_json(output_dir / "latest.json", data)
            print(json.dumps({
                "event": "snapshot_written",
                "collected_at": data["collected_at"],
                "process_count": data["snapshot"]["metrics"]["process_count"],
                "signals": len(data["snapshot"]["signals"]),
            }), flush=True)
        except Exception as exc:
            # Do not silently claim a healthy sensor when collection/storage fails.
            print(json.dumps({"event": "collection_error", "error": type(exc).__name__}), file=sys.stderr, flush=True)
            return 1
        remaining = max(0.0, interval - (time.monotonic() - started))
        deadline = time.monotonic() + remaining
        while not _STOP and time.monotonic() < deadline:
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION live local endpoint sensor (read-only).")
    parser.add_argument("--output-dir", default="~/.local/share/aurion/reports")
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--once", action="store_true", help="write one snapshot and exit")
    args = parser.parse_args(argv)
    directory = Path(args.output_dir).expanduser()
    if args.once:
        collect_once(directory)
        return 0
    return run(directory, args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
