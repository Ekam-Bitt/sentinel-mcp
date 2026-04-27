from __future__ import annotations

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from secure_mcp.app import create_app
from secure_mcp.config import Settings


@pytest.mark.asyncio
async def test_mcp_tool_invocation(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)
    app = create_app()

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1"
        ) as http_client:
            async with streamable_http_client(
                "http://127.0.0.1/mcp/", http_client=http_client
            ) as streams:
                read_stream, write_stream, _session_id = streams
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    tool_names = {tool.name for tool in tools.tools}
                    result = await session.call_tool(
                        "run_python", {"code": "print('hi')"}
                    )

    assert "run_python" in tool_names
    assert result.isError is False
    assert result.structuredContent["status"] == "succeeded"


@pytest.mark.asyncio
async def test_mcp_requires_bearer_auth_when_configured(
    monkeypatch, runtime, tmp_path
) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)
    app = create_app(
        Settings(
            execution_auth_mode="bearer",
            execution_bearer_token="top-secret",
            audit_log_path=tmp_path / "audit.log",
            token_store_path=tmp_path / "capability_tokens.db",
            controls_store_path=tmp_path / "execution_controls.db",
            policy_file=Settings().policy_file,
        )
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://127.0.0.1"
        ) as http_client:
            unauthorized = await http_client.post(
                "/mcp/",
                json={
                    "jsonrpc": "2.0",
                    "id": "1",
                    "method": "tools/list",
                    "params": {},
                },
            )

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1",
            headers={"authorization": "Bearer top-secret"},
        ) as authorized_http_client:
            async with streamable_http_client(
                "http://127.0.0.1/mcp/",
                http_client=authorized_http_client,
            ) as streams:
                read_stream, write_stream, _session_id = streams
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()

    assert unauthorized.status_code == 401
    assert {tool.name for tool in tools.tools} >= {
        "run_python",
        "run_shell",
        "http_fetch",
    }
