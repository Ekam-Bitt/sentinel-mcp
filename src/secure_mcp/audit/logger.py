"""Audit logging."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import BinaryIO

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from secure_mcp.schemas import AuditEvent


class AuditLogger:
    """Appends structured JSONL audit events to disk and maintains an indexed sidecar."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.index_path = self._derive_index_path(path)
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_line_hash: str | None = None
        self._last_file_size = 0
        self._cache_ready = False
        self._ensure_index_schema()
        self._prime_cache_from_state()

    def record(self, event: AuditEvent) -> str:
        with self._lock:
            with self.path.open("a+b") as handle:
                self._lock_handle(handle)
                try:
                    handle.seek(0, os.SEEK_END)
                    file_offset = handle.tell()
                    previous_hash = self._previous_hash(handle, file_offset)

                    chained_event = event.model_copy(
                        update={"previous_event_hash": previous_hash}
                    )
                    body_payload = json.dumps(
                        chained_event.model_dump(mode="json", exclude={"event_hash"}),
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    event_hash = hashlib.sha256(body_payload).hexdigest()
                    payload = json.dumps(
                        chained_event.model_copy(
                            update={"event_hash": event_hash}
                        ).model_dump(mode="json"),
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    line_hash = hashlib.sha256(payload).hexdigest()

                    handle.write(payload)
                    handle.write(b"\n")
                    handle.flush()

                    file_size = file_offset + len(payload) + 1
                    self._index_event(
                        request_id=event.request_id,
                        timestamp=event.timestamp.isoformat(),
                        file_offset=file_offset,
                        line_length=len(payload),
                        previous_hash=previous_hash,
                        event_hash=event_hash,
                        line_hash=line_hash,
                    )
                    self._persist_state(file_size=file_size, last_line_hash=line_hash)
                    self._last_line_hash = line_hash
                    self._last_file_size = file_size
                    self._cache_ready = True
                finally:
                    self._unlock_handle(handle)

        return f"{event.request_id}:{event.timestamp.isoformat()}"

    def events_for_request(self, request_id: str) -> list[AuditEvent]:
        with self._connect_index() as conn:
            rows = conn.execute(
                """
                SELECT file_offset, line_length
                FROM audit_event_index
                WHERE request_id = ?
                ORDER BY file_offset ASC
                """,
                (request_id,),
            ).fetchall()

        if not rows or not self.path.exists():
            return []

        events: list[AuditEvent] = []
        with self.path.open("rb") as handle:
            for file_offset, line_length in rows:
                handle.seek(int(file_offset))
                payload = handle.read(int(line_length))
                events.append(AuditEvent.model_validate_json(payload.decode("utf-8")))
        return events

    def _ensure_index_schema(self) -> None:
        with self._connect_index() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_event_index (
                    file_offset INTEGER PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    line_length INTEGER NOT NULL,
                    previous_event_hash TEXT,
                    event_hash TEXT,
                    line_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log_state (
                    state_key TEXT PRIMARY KEY,
                    file_size INTEGER NOT NULL,
                    last_line_hash TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_event_index_request_id "
                "ON audit_event_index(request_id, timestamp)"
            )
            conn.commit()

    def _index_event(
        self,
        *,
        request_id: str,
        timestamp: str,
        file_offset: int,
        line_length: int,
        previous_hash: str | None,
        event_hash: str,
        line_hash: str,
    ) -> None:
        with self._connect_index() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_event_index(
                    file_offset,
                    request_id,
                    timestamp,
                    line_length,
                    previous_event_hash,
                    event_hash,
                    line_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    file_offset,
                    request_id,
                    timestamp,
                    line_length,
                    previous_hash,
                    event_hash,
                    line_hash,
                ),
            )
            conn.commit()

    def _prime_cache_from_state(self) -> None:
        file_size, last_line_hash = self._load_state()
        if file_size is None:
            return
        self._last_file_size = file_size
        self._last_line_hash = last_line_hash
        self._cache_ready = True

    def _persist_state(self, *, file_size: int, last_line_hash: str | None) -> None:
        with self._connect_index() as conn:
            conn.execute(
                """
                INSERT INTO audit_log_state(state_key, file_size, last_line_hash)
                VALUES ('current', ?, ?)
                ON CONFLICT(state_key) DO UPDATE SET
                    file_size = excluded.file_size,
                    last_line_hash = excluded.last_line_hash
                """,
                (file_size, last_line_hash),
            )
            conn.commit()

    def _load_state(self) -> tuple[int | None, str | None]:
        with self._connect_index() as conn:
            row = conn.execute(
                "SELECT file_size, last_line_hash FROM audit_log_state WHERE state_key = 'current'"
            ).fetchone()
        if row is None:
            return None, None
        return int(row[0]), row[1]

    def _previous_hash(self, handle: BinaryIO, current_size: int) -> str | None:
        if self._cache_ready and current_size == self._last_file_size:
            return self._last_line_hash

        state_size, state_hash = self._load_state()
        if state_size == current_size:
            self._last_file_size = current_size
            self._last_line_hash = state_hash
            self._cache_ready = True
            return state_hash

        previous_hash = self._last_line_hash_from_tail(handle)
        self._last_line_hash = previous_hash
        self._last_file_size = current_size
        self._cache_ready = True
        return previous_hash

    def _last_line_hash_from_tail(self, handle: BinaryIO) -> str | None:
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

        return hashlib.sha256(bytes(reversed(buffer))).hexdigest()

    def _connect_index(self) -> sqlite3.Connection:
        return sqlite3.connect(self.index_path, timeout=5.0)

    @staticmethod
    def _derive_index_path(path: Path) -> Path:
        if path.suffix:
            return path.with_suffix(f"{path.suffix}.idx.sqlite")
        return path.with_name(f"{path.name}.idx.sqlite")

    @staticmethod
    def _lock_handle(handle: BinaryIO) -> None:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)

    @staticmethod
    def _unlock_handle(handle: BinaryIO) -> None:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
