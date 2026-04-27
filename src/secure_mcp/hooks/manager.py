"""Hook orchestration."""

from __future__ import annotations

import logging
from collections.abc import Iterable

from secure_mcp.errors import HookExecutionError
from secure_mcp.hooks.base import Hook
from secure_mcp.schemas import (
    ExecutionContext,
    ExecutionResult,
    HookBinding,
    HookFailureMode,
    ToolDefinition,
)

logger = logging.getLogger(__name__)


class HookManager:
    """Runs hooks with fail-open or fail-closed behavior per binding."""

    def __init__(self, hooks: Iterable[Hook] | None = None) -> None:
        self._hooks = {hook.name: hook for hook in hooks or []}

    def register(self, hook: Hook) -> None:
        self._hooks[hook.name] = hook

    async def on_register(
        self, tool: ToolDefinition, bindings: list[HookBinding]
    ) -> None:
        for binding in bindings:
            await self._call(binding, "on_register", tool)

    async def before_execute(
        self, ctx: ExecutionContext, bindings: list[HookBinding]
    ) -> None:
        for binding in bindings:
            await self._call(binding, "before_execute", ctx)

    async def after_execute(
        self,
        result: ExecutionResult,
        ctx: ExecutionContext,
        bindings: list[HookBinding],
    ) -> None:
        for binding in bindings:
            await self._call(binding, "after_execute", result, ctx)

    async def on_error(
        self,
        err: Exception,
        ctx: ExecutionContext | None,
        bindings: list[HookBinding],
    ) -> None:
        for binding in bindings:
            await self._call(binding, "on_error", err, ctx)

    async def on_cleanup(
        self, ctx: ExecutionContext | None, bindings: list[HookBinding]
    ) -> None:
        for binding in bindings:
            await self._call(binding, "on_cleanup", ctx)

    async def _call(
        self, binding: HookBinding, method_name: str, *args: object
    ) -> None:
        hook = self._hooks.get(binding.name)
        if hook is None:
            if binding.failure_mode == HookFailureMode.FAIL:
                raise HookExecutionError(f"Hook not registered: {binding.name}")
            return

        try:
            await getattr(hook, method_name)(*args)
        except Exception as exc:
            logger.exception("Hook '%s' failed during '%s'", binding.name, method_name)
            if binding.failure_mode == HookFailureMode.FAIL:
                raise HookExecutionError(
                    f"Hook {binding.name} failed at {method_name}"
                ) from exc
