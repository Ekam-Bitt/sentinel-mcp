from __future__ import annotations

import pytest

from secure_mcp.errors import CapabilityTokenError, CapabilityTokenSessionScopeError
from secure_mcp.policy import CapabilityTokenManager
from secure_mcp.schemas import CapabilityToken


def test_capability_tokens_persist_in_sqlite(settings) -> None:
    seed_tokens = settings.load_capability_tokens()

    writer = CapabilityTokenManager(settings.token_store_path, seed_tokens)
    token = writer.resolve_for_request("demo-network-token")
    assert token is not None
    assert token.token_id == "demo-network"

    reader = CapabilityTokenManager(settings.token_store_path, {})
    persisted = reader.resolve_for_request("demo-network-token")
    inventory = reader.list_tokens()

    assert persisted is not None
    assert persisted.token_id == "demo-network"
    assert "network:egress:https" in persisted.allowed_capabilities
    assert all(item.created_at is not None for item in inventory)


def test_capability_tokens_can_be_listed_rotated_and_revoked(settings) -> None:
    manager = CapabilityTokenManager(settings.token_store_path, settings.load_capability_tokens())

    inventory = manager.list_tokens()
    assert {token.token_id for token in inventory} >= {"demo-network", "demo-python"}

    rotated = manager.rotate_token("demo-network")
    assert rotated.token_id == "demo-network"
    assert rotated.token
    assert rotated.inventory.active is True

    resolved = manager.resolve_for_request(rotated.token)
    assert resolved is not None
    assert resolved.token_id == "demo-network"

    revoked = manager.revoke_token("demo-network")
    assert revoked.active is False
    assert revoked.revoked_at is not None

    with pytest.raises(CapabilityTokenError):
        manager.resolve_for_request("demo-network-token")

    with pytest.raises(CapabilityTokenError):
        manager.resolve_for_request(rotated.token)


def test_capability_tokens_enforce_session_prefix_when_configured(settings) -> None:
    manager = CapabilityTokenManager(
        settings.token_store_path,
        {
            "scoped": CapabilityToken(
                token_id="scoped",
                token="scoped-token",
                allowed_capabilities={"tool:http_fetch"},
                allowed_tools={"http_fetch"},
                session_prefix="session-",
            )
        },
    )

    token = manager.resolve_for_request("scoped-token")

    manager.ensure_session_allowed(token, "session-123")
    with pytest.raises(CapabilityTokenSessionScopeError):
        manager.ensure_session_allowed(token, "other-123")


def test_empty_session_prefix_preserves_current_behavior(settings) -> None:
    manager = CapabilityTokenManager(
        settings.token_store_path,
        {
            "unscoped": CapabilityToken(
                token_id="unscoped",
                token="unscoped-token",
                allowed_capabilities={"tool:python"},
                allowed_tools={"run_python"},
                session_prefix="",
            )
        },
    )

    token = manager.resolve_for_request("unscoped-token")
    manager.ensure_session_allowed(token, "any-session-id")
