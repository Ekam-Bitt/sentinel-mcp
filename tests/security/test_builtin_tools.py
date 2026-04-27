from __future__ import annotations

import pytest

from secure_mcp.errors import ToolValidationError
from secure_mcp.tools import build_command, compute_required_capabilities


def test_shell_tool_rejects_non_allowlisted_command() -> None:
    with pytest.raises(ToolValidationError):
        build_command("run_shell", {"command": "rm -rf /"})


def test_http_fetch_command_rejects_private_address_resolution_and_redirects() -> None:
    command = build_command(
        "http_fetch", {"url": "https://www.google.com", "headers": {}}
    )
    script = command[-1]

    assert "target host is not permitted" in script
    assert "redirects are not allowed for http_fetch" in script


def test_http_fetch_rejects_literal_ip_targets() -> None:
    with pytest.raises(ToolValidationError):
        compute_required_capabilities(
            "http_fetch", {"url": "https://1.1.1.1", "headers": {}}
        )
