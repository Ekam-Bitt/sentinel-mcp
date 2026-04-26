"""Hook interfaces."""

from __future__ import annotations

from secure_mcp.schemas import ExecutionContext, ExecutionResult, ToolDefinition


class Hook:
    """Base hook implementation."""

    name = "hook"

    async def on_register(self, tool: ToolDefinition) -> None:
        return None

    async def before_execute(self, ctx: ExecutionContext) -> None:
        return None

    async def after_execute(self, result: ExecutionResult, ctx: ExecutionContext) -> None:
        return None

    async def on_error(self, err: Exception, ctx: ExecutionContext | None = None) -> None:
        return None

    async def on_cleanup(self, ctx: ExecutionContext | None = None) -> None:
        return None
