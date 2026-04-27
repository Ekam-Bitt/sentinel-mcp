"""Capability token resolution."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from secure_mcp.errors import CapabilityTokenError, CapabilityTokenSessionScopeError
from secure_mcp.policy.token_store import SQLiteCapabilityTokenStore
from secure_mcp.schemas import (
    CapabilityToken,
    CapabilityTokenInventory,
    CapabilityTokenRotationResult,
)


class CapabilityTokenManager:
    """Resolves and validates locally configured capability tokens."""

    def __init__(
        self, store_path: Path, seed_tokens: dict[str, CapabilityToken] | None = None
    ) -> None:
        self._store = SQLiteCapabilityTokenStore(store_path)
        if seed_tokens:
            self._store.upsert_many(seed_tokens)

    def resolve_for_request(self, raw_token: str | None) -> CapabilityToken | None:
        if raw_token is None:
            return None
        token = self._store.get_by_secret(raw_token)
        if token is None:
            raise CapabilityTokenError("Capability token is invalid")
        if token.revoked_at is not None:
            raise CapabilityTokenError("Capability token has been revoked")
        if token.expires_at is not None and token.expires_at <= datetime.now(UTC):
            raise CapabilityTokenError("Capability token has expired")
        return token

    @staticmethod
    def ensure_tool_allowed(token: CapabilityToken | None, tool_name: str) -> None:
        if (
            token is not None
            and token.allowed_tools
            and tool_name not in token.allowed_tools
        ):
            raise CapabilityTokenError(
                f"Capability token does not allow tool '{tool_name}'"
            )

    @staticmethod
    def ensure_session_allowed(token: CapabilityToken | None, session_id: str) -> None:
        if token is None or not token.session_prefix:
            return
        if not session_id.startswith(token.session_prefix):
            raise CapabilityTokenSessionScopeError(
                f"Capability token is not valid for session '{session_id}'"
            )

    def record_use(self, token_id: str | None) -> None:
        if token_id is None:
            return
        self._store.touch_last_used(token_id)

    def list_tokens(self) -> list[CapabilityTokenInventory]:
        return self._store.list_tokens()

    def rotate_token(self, token_id: str) -> CapabilityTokenRotationResult:
        return self._store.rotate_token(token_id)

    def revoke_token(self, token_id: str) -> CapabilityTokenInventory:
        return self._store.revoke_token(token_id)
