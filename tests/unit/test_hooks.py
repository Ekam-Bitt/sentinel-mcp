from __future__ import annotations

import pytest

from secure_mcp.errors import HookExecutionError
from secure_mcp.hooks import HookManager
from secure_mcp.hooks.base import Hook
from secure_mcp.schemas import HookBinding, HookFailureMode, ToolDefinition


class FailingHook(Hook):
    name = "failing"

    async def on_register(self, tool: ToolDefinition) -> None:
        raise RuntimeError("boom")


@pytest.mark.asyncio
async def test_hook_manager_fails_closed() -> None:
    manager = HookManager([FailingHook()])
    tool = ToolDefinition(
        name="x",
        description="x",
        input_schema={},
        image="alpine",
        command=["echo"],
    )

    with pytest.raises(HookExecutionError):
        await manager.on_register(
            tool, [HookBinding(name="failing", failure_mode=HookFailureMode.FAIL)]
        )


@pytest.mark.asyncio
async def test_hook_manager_can_continue_on_noncritical_failure() -> None:
    manager = HookManager([FailingHook()])
    tool = ToolDefinition(
        name="x",
        description="x",
        input_schema={},
        image="alpine",
        command=["echo"],
    )

    await manager.on_register(
        tool, [HookBinding(name="failing", failure_mode=HookFailureMode.CONTINUE)]
    )


@pytest.mark.asyncio
async def test_hook_manager_logs_continue_failures(caplog) -> None:
    manager = HookManager([FailingHook()])
    tool = ToolDefinition(
        name="x",
        description="x",
        input_schema={},
        image="alpine",
        command=["echo"],
    )

    with caplog.at_level("ERROR"):
        await manager.on_register(
            tool, [HookBinding(name="failing", failure_mode=HookFailureMode.CONTINUE)]
        )

    assert "Hook 'failing' failed during 'on_register'" in caplog.text
