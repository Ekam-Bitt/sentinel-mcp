"""FastMCP server construction."""

from __future__ import annotations

from uuid import uuid4

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from secure_mcp.orchestrator import ToolOrchestrator
from secure_mcp.schemas import ExecutionRequest, ExecutionResult


def build_mcp_server(orchestrator: ToolOrchestrator) -> FastMCP:
    mcp = FastMCP(
        "Secure MCP Tool Execution Platform",
        instructions=(
            "Expose sandboxed tools with default-deny policy enforcement, audit logging, "
            "and ephemeral Docker-backed execution."
        ),
        stateless_http=True,
        json_response=True,
        streamable_http_path="/",
        transport_security=TransportSecuritySettings(
            allowed_hosts=[
                "127.0.0.1",
                "127.0.0.1:8000",
                "localhost",
                "localhost:8000",
                "testserver",
            ],
        ),
    )

    @mcp.tool(
        name="run_python",
        description="Execute a constrained Python snippet in an isolated container.",
    )
    async def run_python(
        code: str,
        session_id: str = "mcp-session",
        caller_id: str = "mcp-client",
        capability_token: str | None = None,
    ) -> ExecutionResult:
        return await orchestrator.execute(
            ExecutionRequest(
                request_id=str(uuid4()),
                tool_name="run_python",
                arguments={"code": code},
                caller_id=caller_id,
                session_id=session_id,
                capability_token=capability_token,
            )
        )

    @mcp.tool(
        name="run_shell",
        description="Execute an allowlisted shell command in an isolated container.",
    )
    async def run_shell(
        command: str,
        session_id: str = "mcp-session",
        caller_id: str = "mcp-client",
        capability_token: str | None = None,
    ) -> ExecutionResult:
        return await orchestrator.execute(
            ExecutionRequest(
                request_id=str(uuid4()),
                tool_name="run_shell",
                arguments={"command": command},
                caller_id=caller_id,
                session_id=session_id,
                capability_token=capability_token,
            )
        )

    @mcp.tool(
        name="http_fetch",
        description="Fetch an HTTP or HTTPS resource in an isolated container.",
    )
    async def http_fetch(
        url: str,
        headers: dict[str, str] | None = None,
        session_id: str = "mcp-session",
        caller_id: str = "mcp-client",
        capability_token: str | None = None,
    ) -> ExecutionResult:
        return await orchestrator.execute(
            ExecutionRequest(
                request_id=str(uuid4()),
                tool_name="http_fetch",
                arguments={"url": url, "headers": headers or {}},
                caller_id=caller_id,
                session_id=session_id,
                capability_token=capability_token,
            )
        )

    return mcp
