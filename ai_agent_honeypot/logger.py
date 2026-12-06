"""Structured, append-only JSONL event logging with secret redaction.

One JSON object per line, safe to tail or ship to a SIEM. Sensitive
payload fields are redacted before anything touches disk, unless the
owner explicitly disabled masking in the config. A logging failure
never raises into the interception pipeline; it is counted instead.
Standard library only, Python 3.9+.
"""

from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Dict, List

from .models import HoneypotEvent

REDACTED = "***REDACTED***"

#: Payload key fragments whose values are never written raw.
SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "credential",
    "authorization",
    "auth",
    "key",
)

#: Secret-looking values redacted even under innocent key names.
_SECRET_VALUE_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS access key id shape
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),  # GitHub token shape
    re.compile(r"sk-[A-Za-z0-9]{20,}"),  # OpenAI-style key shape
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{10,}"),
)

_MAX_DEPTH = 6


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def _redact_value(value: Any, depth: int) -> Any:
    if depth > _MAX_DEPTH:
        return REDACTED
    if isinstance(value, dict):
        return {
            str(key): (
                REDACTED
                if _is_sensitive_key(str(key))
                else _redact_value(item, depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, depth + 1) for item in value]
    if isinstance(value, str):
        cleaned = value
        for pattern in _SECRET_VALUE_PATTERNS:
            cleaned = pattern.sub(REDACTED, cleaned)
        return cleaned
    return value


def redact_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of ``payload`` with sensitive values redacted."""
    result = _redact_value(payload, 0)
    return result if isinstance(result, dict) else {}


class EventLogger:
    """Thread-safe append-only JSONL writer for honeypot events."""

    def __init__(self, log_path: str, mask_secrets: bool = True) -> None:
        self._log_path = log_path
        self._mask_secrets = mask_secrets
        self._lock = threading.Lock()
        self._dropped = 0

    @property
    def log_path(self) -> str:
        """Path of the JSONL file this logger appends to."""
        return self._log_path

    @property
    def dropped_events(self) -> int:
        """Events that could not be written (disk full, permissions...)."""
        with self._lock:
            return self._dropped

    def write(self, event: HoneypotEvent) -> bool:
        """Append one event. Returns success; never raises."""
        record = event.to_dict()
        if self._mask_secrets:
            record["payload"] = redact_payload(event.payload)
        try:
            line = json.dumps(record, default=str, ensure_ascii=False)
        except (TypeError, ValueError):
            with self._lock:
                self._dropped += 1
            return False
        with self._lock:
            try:
                parent = os.path.dirname(os.path.abspath(self._log_path))
                os.makedirs(parent, exist_ok=True)
                with open(self._log_path, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                    handle.flush()
            except OSError:
                self._dropped += 1
                return False
        return True


def read_events(log_path: str) -> List[Dict[str, Any]]:
    """Read back a JSONL event log (missing file -> empty list)."""
    events: List[Dict[str, Any]] = []
    try:
        with open(log_path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                except ValueError:
                    continue
                if isinstance(parsed, dict):
                    events.append(parsed)
    except OSError:
        return []
    return events
