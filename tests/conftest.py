from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

import pytest

from secure_mcp.audit import AuditLogger
from secure_mcp.config import Settings
from secure_mcp.hooks import (
    AuditEnrichmentHook,
    DeadlineHook,
    HookManager,
    PolicyEnforcementHook,
    SandboxPolicyHook,
)
from secure_mcp.orchestrator import ToolOrchestrator
from secure_mcp.policy import CapabilityTokenManager, PolicyEngine
from secure_mcp.registry import ToolRegistry
from secure_mcp.schemas import ExecutionContext, ExecutionResult, ExecutionStatus
from secure_mcp.tools import build_builtin_registry


@dataclass
class FakeSandboxExecutor:
    result: ExecutionResult | None = None
    last_context: ExecutionContext | None = None
    terminated_request_ids: set[str] | None = None

    def ping(self) -> bool:
        return True

    def run(self, ctx: ExecutionContext) -> ExecutionResult:
        self.last_context = ctx
        return self.result or ExecutionResult(
            status=ExecutionStatus.SUCCEEDED,
            output=f"executed:{ctx.tool.name}",
            duration_ms=5,
            exit_code=0,
        )

    def terminate_requests(self, request_ids: set[str]) -> None:
        self.terminated_request_ids = set(request_ids)


@pytest.fixture(autouse=True)
def capability_token_env(monkeypatch) -> None:
    monkeypatch.setenv("SECURE_MCP_DEMO_NETWORK_TOKEN", "demo-network-token")
    monkeypatch.setenv("SECURE_MCP_DEMO_PYTHON_TOKEN", "demo-python-token")
    monkeypatch.setenv("SECURE_MCP_CUSTOM_ACCESS_TOKEN", "my-secret-token-string")


@pytest.fixture
def settings(tmp_path: Path, capability_token_env: None) -> Settings:
    return Settings(
        audit_log_path=tmp_path / "audit.log",
        token_store_path=tmp_path / "capability_tokens.db",
        controls_store_path=tmp_path / "execution_controls.db",
        policy_file=Path("config/policy.example.yaml"),
    )


@pytest.fixture
def runtime(
    settings: Settings,
) -> tuple[ToolOrchestrator, ToolRegistry, FakeSandboxExecutor]:
    hook_manager = HookManager(
        [
            DeadlineHook(),
            SandboxPolicyHook(),
            PolicyEnforcementHook(),
            AuditEnrichmentHook(),
        ]
    )
    registry = ToolRegistry(hook_manager)
    for tool in build_builtin_registry(settings):
        asyncio.run(registry.register(tool))
    executor = FakeSandboxExecutor()
    orchestrator = ToolOrchestrator(
        registry=registry,
        policy_engine=PolicyEngine(
            settings.load_baseline_policy(), settings.load_tool_policies()
        ),
        hook_manager=hook_manager,
        sandbox_executor=executor,  # type: ignore[arg-type]
        audit_logger=AuditLogger(settings.audit_log_path),
        token_manager=CapabilityTokenManager(
            settings.token_store_path, settings.load_capability_tokens()
        ),
        controls_store_path=settings.controls_store_path,
        max_concurrent_executions=2,
        max_concurrent_per_session=1,
        session_rate_limit=5,
        session_rate_limit_window_seconds=60,
        enforce_capability_tokens_for_network=True,
    )
    return orchestrator, registry, executor
