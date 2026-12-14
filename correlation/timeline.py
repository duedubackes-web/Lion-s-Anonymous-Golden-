"""Normalize evidence events into a deterministic UTC timeline."""
from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any


TIMESTAMP_FIELDS = ("timestamp_utc", "timestamp", "data", "date")


def normalize_timestamp(value: Any) -> datetime:
    """Convert an aware ISO-8601 timestamp or epoch seconds to UTC.

    Naive date/time strings are rejected because they do not identify an instant.
    Numeric timestamps are interpreted as seconds, never guessed to be milliseconds.
    """
    if isinstance(value, bool):
        raise ValueError("timestamp must not be a boolean")

    if isinstance(value, (int, float)):
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("timestamp must be finite")
        try:
            return datetime.fromtimestamp(numeric, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as error:
            raise ValueError("timestamp is outside the supported range") from error

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("timestamp is empty")
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as error:
            raise ValueError("timestamp must be ISO-8601 or epoch seconds") from error
    else:
        raise ValueError("timestamp must be ISO-8601 or epoch seconds")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include a timezone offset")
    return parsed.astimezone(timezone.utc)


def _first_timestamp(event: Mapping[str, Any]) -> tuple[str, Any]:
    for field in TIMESTAMP_FIELDS:
        if event.get(field) is not None:
            return field, event[field]
    raise ValueError("event has no supported timestamp field")


def _text(value: Any, fallback: str = "") -> str:
    return value.strip() if isinstance(value, str) else fallback


def normalize_timeline(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Normalize legacy Aurion and canonical event records into UTC order.

    Legacy keys (data/origem/ativo/mensagem) are retained and mirrored to
    timestamp_utc/source/asset/summary for a common downstream contract.
    Invalid entries are reported separately; they are never silently assigned
    the machine's local timezone.
    """
    normalized: list[tuple[datetime, int, dict[str, Any]]] = []
    rejected: list[dict[str, Any]] = []

    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            rejected.append({"index": index, "reason": "event must be an object"})
            continue
        try:
            timestamp_field, raw_timestamp = _first_timestamp(event)
            instant = normalize_timestamp(raw_timestamp)
        except ValueError as error:
            rejected.append({"index": index, "reason": str(error)})
            continue

        item = dict(event)
        item["timestamp_utc"] = instant.isoformat().replace("+00:00", "Z")
        item["timestamp_source_field"] = timestamp_field
        item["source"] = _text(event.get("source")) or _text(event.get("origem"), "unknown")
        item["asset"] = _text(event.get("asset")) or _text(event.get("ativo"))
        item["summary"] = _text(event.get("summary")) or _text(event.get("mensagem"))
        normalized.append((instant, index, item))

    normalized.sort(key=lambda row: (row[0], row[1]))
    return {
        "events": [item for _, _, item in normalized],
        "rejected": rejected,
        "total_received": len(normalized) + len(rejected),
        "total_normalized": len(normalized),
        "total_rejected": len(rejected),
        "timezone": "UTC",
    }
