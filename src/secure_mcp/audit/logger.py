"""Audit logging."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import threading
from typing import BinaryIO

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from secure_mcp.schemas import AuditEvent


class AuditLogger:
    """Appends structured JSONL audit events to disk."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_event_hash: str | None = None
        self._last_file_size = 0
        self._cache_ready = False

    def record(self, event: AuditEvent) -> str:
        with self._lock:
            with self.path.open("a+b") as handle:
                self._lock_handle(handle)
                handle.seek(0, os.SEEK_END)
                current_size = handle.tell()
                previous_hash = self._previous_hash(handle, current_size)

                chained_event = event.model_copy(update={"previous_event_hash": previous_hash})
                payload_without_hash = json.dumps(chained_event.model_dump(mode="json"), sort_keys=True)
                event_hash = hashlib.sha256(payload_without_hash.encode("utf-8")).hexdigest()
                payload = json.dumps(
                    chained_event.model_copy(update={"event_hash": event_hash}).model_dump(mode="json"),
                    sort_keys=True,
                ).encode("utf-8")

                handle.write(payload)
                handle.write(b"\n")
                handle.flush()

                self._last_event_hash = event_hash
                handle.seek(0, os.SEEK_END)
                self._last_file_size = handle.tell()
                self._cache_ready = True
                self._unlock_handle(handle)

        return f"{event.request_id}:{event.timestamp.isoformat()}"

    def _previous_hash(self, handle: BinaryIO, current_size: int) -> str | None:
        if self._cache_ready and current_size == self._last_file_size:
            return self._last_event_hash
        previous_hash = self._last_event_hash_from_tail(handle)
        self._last_event_hash = previous_hash
        self._last_file_size = current_size
        self._cache_ready = True
        return previous_hash

    def _last_event_hash_from_tail(self, handle: BinaryIO) -> str | None:
        handle.seek(0, os.SEEK_END)
        position = handle.tell() - 1
        if position < 0:
            return None

        buffer = bytearray()
        while position >= 0:
            handle.seek(position)
            current = handle.read(1)
            if current == b"\n":
                if buffer:
                    break
                position -= 1
                continue
            buffer.extend(current)
            position -= 1

        if not buffer:
            return None

        try:
            payload = json.loads(bytes(reversed(buffer)).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return payload.get("event_hash")

    @staticmethod
    def _lock_handle(handle: BinaryIO) -> None:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)

    @staticmethod
    def _unlock_handle(handle: BinaryIO) -> None:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
