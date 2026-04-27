"""Tool registration and resolution."""

from __future__ import annotations

from typing import Any

from secure_mcp.errors import ToolNotFoundError
from secure_mcp.hooks import HookManager
from secure_mcp.schemas import ToolDefinition
from secure_mcp.tools import (
    build_command,
    compute_required_capabilities,
    validate_arguments,
)


class ToolRegistry:
    """In-memory registry for local declarative tool definitions."""

    def __init__(self, hook_manager: HookManager) -> None:
        self._hook_manager = hook_manager
        self._tools: dict[str, ToolDefinition] = {}

    async def register(self, tool: ToolDefinition) -> None:
        self._tools[tool.name] = tool
        await self._hook_manager.on_register(tool, tool.hook_chain)

    def get(self, name: str) -> ToolDefinition:
        try:
            return self._tools[name]
        except KeyError as exc:
            raise ToolNotFoundError(f"Tool not registered: {name}") from exc

    def list_tools(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    def validate_arguments(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        self.get(tool_name)
        return validate_arguments(tool_name, arguments)

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> list[str]:
        self.get(tool_name)
        return build_command(tool_name, arguments)

    def compute_required_capabilities(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> set[str]:
        self.get(tool_name)
        return compute_required_capabilities(tool_name, arguments)
