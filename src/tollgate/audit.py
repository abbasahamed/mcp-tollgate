"""Tamper-evident audit log: JSON lines, each one HMAC-chained to the line before it.

Editing, reordering or deleting a line breaks the chain. Removing lines from the *end* does not, so
ship records off the host (`audit.stdout`) and compare the head reported by `tollgate audit`.
"""

import fcntl
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, BinaryIO

from .canonical import canonical

GENESIS = "0" * 64


def _mac(key: bytes, record: dict[str, Any]) -> str:
    return hmac.new(key, canonical(record), hashlib.sha256).hexdigest()


class AuditError(Exception):
    pass


class AuditLog:
    def __init__(self, path: Path, key: bytes, *, stdout: bool = False) -> None:
        if len(key) < 32:
            raise AuditError("the audit key must be at least 32 bytes")
        self._key = key
        self._stdout = stdout
        self._lock = threading.Lock()
        self.recent: deque[dict[str, Any]] = deque(maxlen=200)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Resume only from a log that still verifies. A torn or edited log needs a human.
        self._seq, self._head = verify(path, key) if path.exists() else (0, GENESIS)
        self._file: BinaryIO = os.fdopen(os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600), "ab")
        try:
            fcntl.flock(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise AuditError(f"{path} is in use by another gateway") from exc

    def write(self, event: str, **fields: Any) -> None:
        """Append a record. Raises if it cannot be stored, and callers must then refuse the action."""
        with self._lock:
            record = {**fields, "event": event, "ts": time.time(), "seq": self._seq + 1, "prev": self._head}
            record["mac"] = _mac(self._key, record)
            line = canonical(record)
            self._file.write(line + b"\n")
            self._file.flush()
            self._seq, self._head = record["seq"], record["mac"]
            self.recent.append(record)
        if self._stdout:
            sys.stdout.write(line.decode() + "\n")
            sys.stdout.flush()

    def close(self) -> None:
        self._file.close()


def verify(path: Path, key: bytes) -> tuple[int, str]:
    """Check the whole chain. Returns (record count, head MAC) or raises AuditError."""
    seq, head = 0, GENESIS
    with path.open("rb") as file:
        for number, line in enumerate(file, 1):
            try:
                record = json.loads(line)
                mac = record.pop("mac")
            except (ValueError, KeyError, AttributeError, TypeError) as exc:
                raise AuditError(f"line {number}: unreadable record") from exc
            if record.get("seq") != seq + 1 or record.get("prev") != head:
                raise AuditError(f"line {number}: chain broken (record removed, added or reordered)")
            if not isinstance(mac, str) or not hmac.compare_digest(mac, _mac(key, record)):
                raise AuditError(f"line {number}: record was modified, or the key is wrong")
            seq, head = record["seq"], mac
    return seq, head
