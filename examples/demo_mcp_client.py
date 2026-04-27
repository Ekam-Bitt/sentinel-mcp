"""Minimal MCP streamable HTTP demo client."""

from __future__ import annotations

import anyio
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

MCP_URL = "http://127.0.0.1:8000/mcp/"


async def run_demo() -> None:
    async with streamable_http_client(MCP_URL) as streams:
        read_stream, write_stream, _session_id = streams
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("== tools ==")
            for tool in tools.tools:
                print(f"- {tool.name}: {tool.description}")

            result = await session.call_tool(
                "run_python", {"code": "print('hello from mcp')"}
            )
            print("\n== run_python result ==")
            print(result.model_dump_json(indent=2))


def main() -> None:
    anyio.run(run_demo)


if __name__ == "__main__":
    main()
