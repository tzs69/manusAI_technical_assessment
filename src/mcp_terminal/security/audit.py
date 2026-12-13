"""Structured audit events; raw terminal I/O and authentication material are not log data."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import sys
from datetime import UTC, datetime
from threading import Lock
from typing import Any

from ..config import Settings

_WRITE_LOCK = Lock()
_REDACTED = "[REDACTED]"
_SECRET_FIELD = re.compile(r"token|secret|passw(?:or)?d|key|authorization|hmac|credential|cookie|nonce", re.I)
_RAW_FIELDS = frozenset({"args", "argv", "env", "overrides", "command", "initial_command", "input", "output", "text", "data", "stdin", "stdout", "stderr", "body", "headers"})
_BEARER = re.compile(r"\bBearer[ \t]+[^\s\"'<>;,]+", re.I)
_ASSIGNMENT = re.compile(r"(?:token|secret|passw(?:or)?d|key|authorization|hmac|credential|cookie)[\w.-]{0,128}[\"']?\s*[:=]", re.I)


class AuditLogger:
    """Both sinks receive the same sanitized record. Configured I/O errors propagate."""

    def __init__(self, settings: Settings) -> None:
        self._path = settings.audit_log_path
        self._stderr = settings.audit_stderr
        self._master = settings.auth_key

    def _text(self, value: str) -> str:
        if self._master:
            value = value.replace(self._master, _REDACTED)
        # Drop free-form assignments as a unit; guessing where a quoted secret ends can leak its suffix.
        if _ASSIGNMENT.search(value):
            return _REDACTED
        value = _BEARER.sub("Bearer " + _REDACTED, value)
        return value[:4096]

    def _clean(self, value: Any, depth: int = 0) -> Any:
        if depth >= 12:
            return "[OMITTED]"
        if isinstance(value, dict):
            return {
                self._text(k): (_REDACTED if _SECRET_FIELD.search(k) or k.casefold() in _RAW_FIELDS
                                else self._clean(v, depth + 1))
                for k, v in value.items() if isinstance(k, str)
            }
        if isinstance(value, (list, tuple)):
            return [self._clean(item, depth + 1) for item in value]
        if isinstance(value, str):
            return self._text(value)
        if value is None or isinstance(value, (int, bool)):
            return value
        if isinstance(value, float) and math.isfinite(value):
            return value
        # repr()/str() of arbitrary objects (including Settings) may contain secrets.
        return "[OMITTED]"

    def _append(self, line: str) -> None:
        assert self._path is not None
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self._path, flags, 0o600)
        with os.fdopen(fd, "ab") as stream:
            target = os.fstat(fd)
            if not stat.S_ISREG(target.st_mode):
                raise OSError("Audit destination must be a regular file")
            try:
                stdout_stat = os.fstat(1)
            except OSError:  # GUI processes may have no stdout descriptor.
                stdout_stat = None
            if stdout_stat is not None and os.path.samestat(target, stdout_stat):
                raise OSError("Audit destination may not be redirected stdout")
            stream.write(line.encode("utf-8"))

    def log(self, event: str, outcome: str, **fields: Any) -> dict[str, Any]:
        record = self._clean(fields)
        # Reserved fields are authoritative even if a caller supplies a timestamp.
        record.update(ts=datetime.now(UTC).isoformat(), event=self._text(event), outcome=self._text(outcome))
        line = json.dumps(record, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"
        with _WRITE_LOCK:
            if self._path is not None:
                self._append(line)
            if self._stderr:
                sys.stderr.write(line)
                sys.stderr.flush()
        return record
