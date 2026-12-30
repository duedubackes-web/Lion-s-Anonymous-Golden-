"""LIONS SENTINEL 24/7: persistent local read-only process/network guardian."""
from __future__ import annotations
import argparse, json, os, signal, sys, time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from aurion_endpoint_scan import scan_endpoint
from aurion_sentinel import run_sentinel
from aurion_full_scan import run_full_scan

SCHEMA = "lions.sentinel.247.v1"
MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_FILES = 2000
_STOP = False

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _stop(_signum: int, _frame: Any) -> None:
    global _STOP
    _STOP = True

def _state_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try: path.chmod(0o700)
    except OSError: pass
    return path

def append_event(state_dir: Path, event: dict[str, Any], max_bytes: int = MAX_LOG_BYTES) -> None:
    state = _state_dir(state_dir)
    target = state / "sentinel-247.jsonl"
    payload = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > max_bytes: raise ValueError("Evento excede o limite do log.")
    try: size = target.stat().st_size
    except FileNotFoundError: size = 0
    if size + len(payload) > max_bytes:
        rotated = state / "sentinel-247.jsonl.1"
        try: rotated.unlink()
        except FileNotFoundError: pass
        try: target.replace(rotated)
        except FileNotFoundError: pass
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally: os.close(fd)

def collect_cycle(scan_roots: list[Path] | None = None,
                  max_files: int = MAX_FILES, watch_seconds: int = 0) -> dict[str, Any]:
    endpoint = scan_endpoint()
    # Keep one BehaviorEngine window alive across multiple samples in this cycle.
    sentinel = run_sentinel(watch_seconds=watch_seconds, interval_seconds=2.0)
    scan = run_full_scan(scan_roots, max_files=max_files) if scan_roots else None
    signals = endpoint.get("signals", [])
    alerts = sentinel.get("alerts", [])
    event: dict[str, Any] = {
        "schema": SCHEMA, "timestamp_utc": _now(), "type": "monitor_cycle",
        "status": "observed", "read_only": True,
        "process_count": endpoint.get("metrics", {}).get("process_count"),
        "listening_tcp_count": endpoint.get("metrics", {}).get("listening_tcp_count"),
        "tcp_connection_count": sentinel.get("summary", {}).get("tcp_connections_last_sample"),
        "endpoint_signal_count": len(signals), "behavior_alert_count": len(alerts),
        "signals": [{"category": x.get("category", "unknown"),
                     "severity": x.get("severity", "info"),
                     "title": str(x.get("title", "Sinal observado"))[:120]}
                    for x in signals if isinstance(x, dict)],
        "behavior_alerts": [{"pid": x.get("pid"),
                             "signals": [str(y.get("category", "unknown"))[:80]
                                         for y in x.get("signals", []) if isinstance(y, dict)][:10]}
                            for x in alerts if isinstance(x, dict)],
    }
    if scan is not None:
        event["scheduled_scan"] = {
            key: scan.get("summary", {}).get(key, 0)
            for key in ("files_discovered", "files_scanned", "files_with_findings", "files_with_errors")
        }
    return event

def run_service(*, state_dir: Path, interval: int = 60, scan_every: int = 21600,
                scan_roots: list[Path] | None = None, max_files: int = MAX_FILES,
                once: bool = False) -> int:
    if not 10 <= interval <= 3600: raise ValueError("interval deve estar entre 10 e 3600 segundos.")
    if not 3600 <= scan_every <= 604800: raise ValueError("scan_every deve estar entre 3600 e 604800 segundos.")
    if not 1 <= max_files <= MAX_FILES: raise ValueError(f"max_files deve estar entre 1 e {MAX_FILES}.")
    roots = scan_roots or []
    for root in roots:
        if not root.exists() or root.is_symlink(): raise ValueError(f"Raiz inválida ou simbólica: {root}")
    global _STOP
    _STOP = False
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    state = _state_dir(state_dir)
    last_scan = 0.0
    while not _STOP:
        started = time.monotonic()
        due = bool(roots) and (last_scan == 0.0 or started - last_scan >= scan_every)
        try:
            event = collect_cycle(roots if due else None, max_files, watch_seconds=0 if once else interval)
            if due: last_scan = time.monotonic()
            append_event(state, event)
            print(json.dumps(event, ensure_ascii=False), flush=True)
        except Exception as exc:
            failure = {"schema": SCHEMA, "timestamp_utc": _now(),
                       "type": "monitor_error", "status": "degraded",
                       "error_type": type(exc).__name__, "message": str(exc)[:200],
                       "read_only": True}
            try: append_event(state, failure)
            except OSError: pass
            print(json.dumps(failure, ensure_ascii=False), file=sys.stderr, flush=True)
        if once: break
        time.sleep(max(0.0, interval - (time.monotonic() - started)))
    return 0

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LIONS Sentinel 24/7 — monitor local read-only.")
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--scan-every", type=int, default=21600)
    parser.add_argument("--scan-root", action="append", type=Path, default=[])
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    parser.add_argument("--state-dir", type=Path, default=Path.home()/".local"/"state"/"lions-sentinel")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    try:
        return run_service(state_dir=args.state_dir, interval=args.interval,
                           scan_every=args.scan_every, scan_roots=args.scan_root,
                           max_files=args.max_files, once=args.once)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Falha no Sentinel 24/7: {type(exc).__name__}: {exc}\n")

if __name__ == "__main__":
    raise SystemExit(main())
