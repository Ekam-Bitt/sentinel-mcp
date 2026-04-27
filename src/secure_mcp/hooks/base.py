"""Hook interfaces."""

from __future__ import annotations

from secure_mcp.schemas import ExecutionContext, ExecutionResult, ToolDefinition


class Hook:
    """Base hook implementation."""

    name = "hook"

    async def on_register(self, _tool: ToolDefinition) -> None:
        return None

    async def before_execute(self, _ctx: ExecutionContext) -> None:
        return None

    async def after_execute(
        self, _result: ExecutionResult, _ctx: ExecutionContext
    ) -> None:
        return None

    async def on_error(
        self, _err: Exception, _ctx: ExecutionContext | None = None
    ) -> None:
        return None

    async def on_cleanup(self, _ctx: ExecutionContext | None = None) -> None:
        return None
