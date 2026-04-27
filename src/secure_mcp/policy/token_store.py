"""SQLite-backed capability token storage."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from secure_mcp.errors import CapabilityTokenError
from secure_mcp.schemas import (
    CapabilityToken,
    CapabilityTokenInventory,
    CapabilityTokenRotationResult,
)


class SQLiteCapabilityTokenStore:
    """Simple persistent token store with per-process locking."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._ensure_schema()

    def upsert_many(self, tokens: dict[str, CapabilityToken]) -> None:
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO capability_tokens (
                    token_id,
                    token,
                    description,
                    allowed_capabilities,
                    allowed_tools,
                    session_prefix,
                    expires_at,
                    created_at,
                    updated_at,
                    last_used_at,
                    revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(token_id) DO UPDATE SET
                    description = excluded.description,
                    allowed_capabilities = excluded.allowed_capabilities,
                    allowed_tools = excluded.allowed_tools,
                    session_prefix = excluded.session_prefix,
                    expires_at = excluded.expires_at,
                    created_at = COALESCE(capability_tokens.created_at, excluded.created_at),
                    updated_at = excluded.updated_at
                """,
                [
                    (
                        token.token_id,
                        token.token,
                        token.description,
                        json.dumps(sorted(token.allowed_capabilities)),
                        json.dumps(sorted(token.allowed_tools)),
                        token.session_prefix,
                        token.expires_at.isoformat() if token.expires_at else None,
                        token.created_at.isoformat() if token.created_at else now,
                        now,
                        token.last_used_at.isoformat() if token.last_used_at else None,
                        token.revoked_at.isoformat() if token.revoked_at else None,
                    )
                    for token in tokens.values()
                ],
            )
            conn.execute(
                """
                UPDATE capability_tokens
                SET created_at = COALESCE(created_at, updated_at, ?)
                WHERE created_at IS NULL
                """,
                (now,),
            )
            conn.commit()

    def get_by_secret(self, raw_token: str) -> CapabilityToken | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    token_id, token, description, allowed_capabilities,
                    allowed_tools, session_prefix, expires_at, created_at,
                    updated_at, last_used_at, revoked_at
                FROM capability_tokens
                WHERE token = ?
                """,
                (raw_token,),
            ).fetchone()
        return self._row_to_token(row) if row else None

    def touch_last_used(self, token_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE capability_tokens SET last_used_at = ?, updated_at = ? WHERE token_id = ?",
                (
                    datetime.now(UTC).isoformat(),
                    datetime.now(UTC).isoformat(),
                    token_id,
                ),
            )
            conn.commit()

    def list_tokens(self) -> list[CapabilityTokenInventory]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT token_id, description, allowed_capabilities, allowed_tools, session_prefix,
                       expires_at, created_at, updated_at, last_used_at, revoked_at
                FROM capability_tokens
                ORDER BY token_id
                """
            ).fetchall()
        return [self._row_to_inventory(row) for row in rows]

    def rotate_token(self, token_id: str) -> CapabilityTokenRotationResult:
        new_token = secrets.token_urlsafe(24)
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE capability_tokens
                SET token = ?, revoked_at = NULL, updated_at = ?
                WHERE token_id = ?
                """,
                (new_token, now, token_id),
            )
            if cursor.rowcount == 0:
                raise CapabilityTokenError(
                    f"Capability token '{token_id}' does not exist"
                )
            row = conn.execute(
                """
                SELECT token_id, description, allowed_capabilities, allowed_tools, session_prefix,
                       expires_at, created_at, updated_at, last_used_at, revoked_at
                FROM capability_tokens
                WHERE token_id = ?
                """,
                (token_id,),
            ).fetchone()
            conn.commit()
        assert row is not None
        return CapabilityTokenRotationResult(
            token_id=token_id,
            token=new_token,
            inventory=self._row_to_inventory(row),
        )

    def revoke_token(self, token_id: str) -> CapabilityTokenInventory:
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE capability_tokens
                SET revoked_at = ?, updated_at = ?
                WHERE token_id = ?
                """,
                (now, now, token_id),
            )
            if cursor.rowcount == 0:
                raise CapabilityTokenError(
                    f"Capability token '{token_id}' does not exist"
                )
            row = conn.execute(
                """
                SELECT token_id, description, allowed_capabilities, allowed_tools, session_prefix,
                       expires_at, created_at, updated_at, last_used_at, revoked_at
                FROM capability_tokens
                WHERE token_id = ?
                """,
                (token_id,),
            ).fetchone()
            conn.commit()
        assert row is not None
        return self._row_to_inventory(row)

    def _ensure_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS capability_tokens (
                    token_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL UNIQUE,
                    description TEXT,
                    allowed_capabilities TEXT NOT NULL,
                    allowed_tools TEXT NOT NULL,
                    session_prefix TEXT,
                    expires_at TEXT,
                    created_at TEXT,
                    updated_at TEXT,
                    last_used_at TEXT,
                    revoked_at TEXT
                )
                """
            )
            columns = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(capability_tokens)"
                ).fetchall()
            }
            for column in ("created_at", "updated_at", "last_used_at", "revoked_at"):
                if column not in columns:
                    conn.execute(
                        f"ALTER TABLE capability_tokens ADD COLUMN {column} TEXT"
                    )
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=5.0)

    @staticmethod
    def _row_to_token(row: sqlite3.Row | tuple) -> CapabilityToken:
        return CapabilityToken(
            token_id=row[0],
            token=row[1],
            description=row[2] or "",
            allowed_capabilities=set(json.loads(row[3] or "[]")),
            allowed_tools=set(json.loads(row[4] or "[]")),
            session_prefix=row[5],
            expires_at=row[6],
            created_at=row[7],
            updated_at=row[8],
            last_used_at=row[9],
            revoked_at=row[10],
        )

    @staticmethod
    def _row_to_inventory(row: sqlite3.Row | tuple) -> CapabilityTokenInventory:
        revoked_at = row[9]
        return CapabilityTokenInventory(
            token_id=row[0],
            description=row[1] or "",
            allowed_capabilities=sorted(json.loads(row[2] or "[]")),
            allowed_tools=sorted(json.loads(row[3] or "[]")),
            session_prefix=row[4],
            expires_at=row[5],
            created_at=row[6],
            updated_at=row[7],
            last_used_at=row[8],
            revoked_at=revoked_at,
            active=revoked_at is None,
        )
