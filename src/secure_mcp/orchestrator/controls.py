"""Execution quotas and concurrency controls."""

from __future__ import annotations

import asyncio
import random
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from secure_mcp.errors import (
    ConcurrencyLimitError,
    ControlPlaneBusyError,
    RateLimitExceededError,
)


@dataclass
class ControlSnapshot:
    active_global: int
    active_session: int
    requests_in_window: int
    global_limit: int
    session_limit: int
    rate_limit: int
    lease_id: str
    request_id: str

    def to_metadata(self) -> dict[str, int | str]:
        return {
            "active_global": self.active_global,
            "active_session": self.active_session,
            "requests_in_window": self.requests_in_window,
            "global_limit": self.global_limit,
            "session_limit": self.session_limit,
            "rate_limit": self.rate_limit,
            "request_id": self.request_id,
        }


class ExecutionControls:
    """Enforces SQLite-backed quotas and active execution caps across workers."""

    def __init__(
        self,
        store_path: Path,
        max_concurrent_executions: int,
        max_concurrent_per_session: int,
        session_rate_limit: int,
        session_rate_limit_window_seconds: int,
        lease_ttl_seconds: int = 300,
        sqlite_busy_timeout_seconds: float = 0.2,
        lock_retry_attempts: int = 3,
        retry_base_delay_seconds: float = 0.05,
        retry_jitter_seconds: float = 0.02,
    ) -> None:
        self._store_path = Path(store_path)
        self._store_path.parent.mkdir(parents=True, exist_ok=True)
        self._max_concurrent_executions = max_concurrent_executions
        self._max_concurrent_per_session = max_concurrent_per_session
        self._session_rate_limit = session_rate_limit
        self._session_rate_limit_window_seconds = session_rate_limit_window_seconds
        self._lease_ttl_seconds = lease_ttl_seconds
        self._sqlite_busy_timeout_seconds = sqlite_busy_timeout_seconds
        self._lock_retry_attempts = lock_retry_attempts
        self._retry_base_delay_seconds = retry_base_delay_seconds
        self._retry_jitter_seconds = retry_jitter_seconds
        self._lock = asyncio.Lock()
        self._ensure_schema()

    async def acquire(self, session_id: str, request_id: str) -> ControlSnapshot:
        async with self._lock:
            for attempt in range(self._lock_retry_attempts + 1):
                try:
                    return self._acquire_once(session_id, request_id)
                except sqlite3.OperationalError as exc:
                    if not self._is_lock_contention(exc):
                        raise
                    if attempt >= self._lock_retry_attempts:
                        raise ControlPlaneBusyError(
                            "Execution controls backend is busy; retry the request"
                        ) from exc
                    await asyncio.sleep(self._retry_delay(attempt))
        return None  # Unreachable but satisfies lint

    async def heartbeat(self, lease_id: str) -> bool:
        async with self._lock:
            for attempt in range(self._lock_retry_attempts + 1):
                try:
                    return self._heartbeat_once(lease_id)
                except sqlite3.OperationalError as exc:
                    if not self._is_lock_contention(exc):
                        raise
                    if attempt >= self._lock_retry_attempts:
                        raise ControlPlaneBusyError(
                            "Execution controls backend is busy while heartbeating a lease"
                        ) from exc
                    await asyncio.sleep(self._retry_delay(attempt))
        return False  # Unreachable but satisfies lint

    async def release(self, session_id: str, lease_id: str | None = None) -> None:
        async with self._lock:
            for attempt in range(self._lock_retry_attempts + 1):
                try:
                    self._release_once(session_id, lease_id)
                    return
                except sqlite3.OperationalError as exc:
                    if not self._is_lock_contention(exc):
                        raise
                    if attempt >= self._lock_retry_attempts:
                        raise ControlPlaneBusyError(
                            "Execution controls backend is busy while releasing a lease"
                        ) from exc
                    await asyncio.sleep(self._retry_delay(attempt))

    def tracked_session_count(self) -> int:
        for attempt in range(self._lock_retry_attempts + 1):
            try:
                now = time.time()
                with self._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    self._prune_locked(conn, now)
                    count = conn.execute(
                        """
                        SELECT COUNT(DISTINCT session_id) FROM (
                            SELECT session_id FROM session_rate_events
                            UNION ALL
                            SELECT session_id FROM active_leases
                        )
                        """
                    ).fetchone()[0]
                    conn.commit()
                return int(count)
            except sqlite3.OperationalError as exc:
                if not self._is_lock_contention(exc):
                    raise
                if attempt >= self._lock_retry_attempts:
                    raise ControlPlaneBusyError(
                        "Execution controls backend is busy while inspecting session state"
                    ) from exc
                time.sleep(self._retry_delay(attempt))
        return 0  # Unreachable but satisfies lint

    def active_request_ids(self) -> set[str]:
        for attempt in range(self._lock_retry_attempts + 1):
            try:
                now = time.time()
                with self._connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    self._prune_locked(conn, now)
                    rows = conn.execute(
                        """
                        SELECT request_id
                        FROM active_leases
                        WHERE request_id IS NOT NULL AND request_id != ''
                        """
                    ).fetchall()
                    conn.commit()
                return {str(row[0]) for row in rows}
            except sqlite3.OperationalError as exc:
                if not self._is_lock_contention(exc):
                    raise
                if attempt >= self._lock_retry_attempts:
                    raise ControlPlaneBusyError(
                        "Execution controls backend is busy while loading active requests"
                    ) from exc
                time.sleep(self._retry_delay(attempt))
        return set()  # Unreachable but satisfies lint

    async def reap_missing_request_ids(self, running_request_ids: set[str]) -> int:
        async with self._lock:
            for attempt in range(self._lock_retry_attempts + 1):
                try:
                    return self._reap_missing_request_ids_once(running_request_ids)
                except sqlite3.OperationalError as exc:
                    if not self._is_lock_contention(exc):
                        raise
                    if attempt >= self._lock_retry_attempts:
                        raise ControlPlaneBusyError(
                            "Execution controls backend is busy while reaping stale leases"
                        ) from exc
                    await asyncio.sleep(self._retry_delay(attempt))
        return 0  # Unreachable but satisfies lint

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS session_rate_events (
                    session_id TEXT NOT NULL,
                    requested_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS active_leases (
                    lease_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    request_id TEXT,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    last_heartbeat_at REAL
                )
                """
            )
            columns = {
                row[1]
                for row in conn.execute("PRAGMA table_info(active_leases)").fetchall()
            }
            if "request_id" not in columns:
                conn.execute("ALTER TABLE active_leases ADD COLUMN request_id TEXT")
            if "last_heartbeat_at" not in columns:
                conn.execute(
                    "ALTER TABLE active_leases ADD COLUMN last_heartbeat_at REAL"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_session_rate_events_session "
                "ON session_rate_events(session_id, requested_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_active_leases_session "
                "ON active_leases(session_id, expires_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_active_leases_request_id "
                "ON active_leases(request_id, expires_at)"
            )
            conn.commit()

    def _prune_locked(self, conn: sqlite3.Connection, now: float) -> None:
        conn.execute(
            "DELETE FROM session_rate_events WHERE requested_at < ?",
            (now - self._session_rate_limit_window_seconds,),
        )
        conn.execute("DELETE FROM active_leases WHERE expires_at < ?", (now,))

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(
            self._store_path,
            timeout=self._sqlite_busy_timeout_seconds,
            isolation_level=None,
        )

    def _acquire_once(self, session_id: str, request_id: str) -> ControlSnapshot:
        now = time.time()
        lease_id = str(uuid4())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._prune_locked(conn, now)

            requests_in_window = conn.execute(
                "SELECT COUNT(*) FROM session_rate_events WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]
            if requests_in_window >= self._session_rate_limit:
                raise RateLimitExceededError(
                    f"Session '{session_id}' exceeded {self._session_rate_limit} requests in "
                    f"{self._session_rate_limit_window_seconds}s"
                )

            active_global = conn.execute(
                "SELECT COUNT(*) FROM active_leases"
            ).fetchone()[0]
            if active_global >= self._max_concurrent_executions:
                raise ConcurrencyLimitError(
                    f"Global concurrency limit reached "
                    f"({active_global}/{self._max_concurrent_executions})"
                )

            active_session = conn.execute(
                "SELECT COUNT(*) FROM active_leases WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]
            if active_session >= self._max_concurrent_per_session:
                raise ConcurrencyLimitError(
                    f"Session concurrency limit reached for '{session_id}' "
                    f"({active_session}/{self._max_concurrent_per_session})"
                )

            conn.execute(
                "INSERT INTO session_rate_events(session_id, requested_at) VALUES (?, ?)",
                (session_id, now),
            )
            conn.execute(
                """
                INSERT INTO active_leases(
                    lease_id,
                    session_id,
                    request_id,
                    acquired_at,
                    expires_at,
                    last_heartbeat_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    lease_id,
                    session_id,
                    request_id,
                    now,
                    now + self._lease_ttl_seconds,
                    now,
                ),
            )
            conn.commit()

        return ControlSnapshot(
            active_global=active_global + 1,
            active_session=active_session + 1,
            requests_in_window=requests_in_window + 1,
            global_limit=self._max_concurrent_executions,
            session_limit=self._max_concurrent_per_session,
            rate_limit=self._session_rate_limit,
            lease_id=lease_id,
            request_id=request_id,
        )

    def _heartbeat_once(self, lease_id: str) -> bool:
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._prune_locked(conn, now)
            cursor = conn.execute(
                """
                UPDATE active_leases
                SET expires_at = ?, last_heartbeat_at = ?
                WHERE lease_id = ?
                """,
                (now + self._lease_ttl_seconds, now, lease_id),
            )
            conn.commit()
        return cursor.rowcount > 0

    def _release_once(self, session_id: str, lease_id: str | None) -> None:
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if lease_id is not None:
                conn.execute(
                    "DELETE FROM active_leases WHERE lease_id = ?", (lease_id,)
                )
            else:
                conn.execute(
                    """
                    DELETE FROM active_leases
                    WHERE lease_id = (
                        SELECT lease_id
                        FROM active_leases
                        WHERE session_id = ?
                        ORDER BY acquired_at ASC
                        LIMIT 1
                    )
                    """,
                    (session_id,),
                )
            self._prune_locked(conn, now)
            conn.commit()

    def _reap_missing_request_ids_once(self, running_request_ids: set[str]) -> int:
        now = time.time()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._prune_locked(conn, now)
            if running_request_ids:
                placeholders = ", ".join("?" for _ in running_request_ids)
                cursor = conn.execute(
                    f"""
                    DELETE FROM active_leases
                    WHERE request_id IS NULL
                       OR request_id = ''
                       OR request_id NOT IN ({placeholders})
                    """,  # noqa: S608
                    tuple(sorted(running_request_ids)),
                )
            else:
                cursor = conn.execute("DELETE FROM active_leases")
            conn.commit()
        return int(cursor.rowcount)

    def _retry_delay(self, attempt: int) -> float:
        base = self._retry_base_delay_seconds * (attempt + 1)
        jitter = random.uniform(0.0, self._retry_jitter_seconds)  # noqa: S311
        return base + jitter

    @staticmethod
    def _is_lock_contention(exc: sqlite3.OperationalError) -> bool:
        message = str(exc).lower()
        return "database is locked" in message or "database table is locked" in message
