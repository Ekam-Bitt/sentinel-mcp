from __future__ import annotations

import asyncio
import json
import threading
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from secure_mcp.schemas import ErrorCategory, ExecutionRequest, ExecutionResult, ExecutionStatus


@pytest.mark.asyncio
async def test_orchestrator_executes_and_audits(runtime, settings) -> None:
    orchestrator, _registry, executor = runtime

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('hi')"},
            caller_id="tester",
            session_id="unit",
        )
    )

    assert result.status == ExecutionStatus.SUCCEEDED
    assert executor.last_context is not None
    assert "tool:python" in executor.last_context.capability_set
    assert settings.audit_log_path.read_text()


@pytest.mark.asyncio
async def test_http_fetch_requires_capability_token(runtime) -> None:
    orchestrator, _registry, executor = runtime

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="http_fetch",
            arguments={"url": "https://www.google.com", "headers": {}},
            caller_id="tester",
            session_id="unit-http",
        )
    )

    assert result.status == ExecutionStatus.REJECTED
    assert result.error is not None
    assert result.error.category == ErrorCategory.TOKEN
    assert executor.last_context is None


@pytest.mark.asyncio
async def test_http_fetch_succeeds_with_capability_token(runtime) -> None:
    orchestrator, _registry, executor = runtime

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="http_fetch",
            arguments={"url": "https://www.google.com", "headers": {}},
            caller_id="tester",
            session_id="unit-http",
            capability_token="demo-network-token",
        )
    )

    assert result.status == ExecutionStatus.SUCCEEDED
    assert executor.last_context is not None
    assert executor.last_context.token_id == "demo-network"
    assert "network:egress:https" in executor.last_context.capability_set
    assert "network:domain:www.google.com" in executor.last_context.capability_set


@pytest.mark.asyncio
async def test_http_fetch_rejects_unapproved_domain_even_with_token(runtime) -> None:
    orchestrator, _registry, executor = runtime

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="http_fetch",
            arguments={"url": "https://openai.com", "headers": {}},
            caller_id="tester",
            session_id="unit-http",
            capability_token="demo-network-token",
        )
    )

    assert result.status == ExecutionStatus.REJECTED
    assert result.error is not None
    assert result.error.category == ErrorCategory.POLICY
    assert executor.last_context is None


@pytest.mark.asyncio
async def test_rate_limit_rejects_excess_requests(runtime) -> None:
    orchestrator, _registry, _executor = runtime

    for _ in range(5):
        result = await orchestrator.execute(
            ExecutionRequest(
                request_id=str(uuid4()),
                tool_name="run_python",
                arguments={"code": "print('ok')"},
                session_id="rate-limited",
            )
        )
        assert result.status == ExecutionStatus.SUCCEEDED

    rejected = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('ok')"},
            session_id="rate-limited",
        )
    )

    assert rejected.status == ExecutionStatus.REJECTED
    assert rejected.error is not None
    assert rejected.error.category == ErrorCategory.RATE_LIMIT


class BlockingExecutor:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.last_context = None

    def ping(self) -> bool:
        return True

    def run(self, ctx):
        self.last_context = ctx
        self.started.set()
        self.release.wait(timeout=2)
        return ExecutionResult(status=ExecutionStatus.SUCCEEDED, output="blocked", exit_code=0, duration_ms=1)


@pytest.mark.asyncio
async def test_session_concurrency_limit_reports_rejection(runtime, settings) -> None:
    from secure_mcp.audit import AuditLogger
    from secure_mcp.hooks import AuditEnrichmentHook, DeadlineHook, HookManager, PolicyEnforcementHook, SandboxPolicyHook
    from secure_mcp.orchestrator import ToolOrchestrator
    from secure_mcp.policy import CapabilityTokenManager, PolicyEngine
    from secure_mcp.registry import ToolRegistry
    from secure_mcp.tools import build_builtin_registry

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
        await registry.register(tool)
    blocking = BlockingExecutor()
    orchestrator = ToolOrchestrator(
        registry=registry,
        policy_engine=PolicyEngine(settings.load_baseline_policy(), settings.load_tool_policies()),
        hook_manager=hook_manager,
        sandbox_executor=blocking,  # type: ignore[arg-type]
        audit_logger=AuditLogger(settings.audit_log_path),
        token_manager=CapabilityTokenManager(settings.token_store_path, settings.load_capability_tokens()),
        controls_store_path=settings.controls_store_path,
        max_concurrent_executions=2,
        max_concurrent_per_session=1,
        session_rate_limit=20,
        session_rate_limit_window_seconds=60,
        enforce_capability_tokens_for_network=True,
    )

    first = asyncio.create_task(
        orchestrator.execute(
            ExecutionRequest(
                request_id=str(uuid4()),
                tool_name="run_python",
                arguments={"code": "print('hold')"},
                session_id="same-session",
            )
        )
    )
    await asyncio.to_thread(blocking.started.wait, 1)
    second = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('second')"},
            session_id="same-session",
        )
    )
    blocking.release.set()
    first_result = await first

    assert first_result.status == ExecutionStatus.SUCCEEDED
    assert second.status == ExecutionStatus.REJECTED
    assert second.error is not None
    assert second.error.category == ErrorCategory.CONCURRENCY


@pytest.mark.asyncio
async def test_timeout_result_records_cleanup(runtime) -> None:
    orchestrator, _registry, executor = runtime
    executor.result = ExecutionResult(status=ExecutionStatus.TIMED_OUT, duration_ms=1001, exit_code=None)

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "import time; time.sleep(2)"},
            session_id="timeout-session",
            deadline=datetime.now(UTC) + timedelta(seconds=30),
        )
    )

    assert result.status == ExecutionStatus.TIMED_OUT
    assert result.error is not None
    assert result.error.code == "sandbox.timeout"
    assert executor.last_context is not None
    assert executor.last_context.trace_metadata["cleaned_up"] is True


@pytest.mark.asyncio
async def test_execution_context_is_write_restricted_except_trace_metadata(runtime) -> None:
    orchestrator, _registry, executor = runtime

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('freeze')"},
            session_id="freeze-session",
        )
    )

    assert result.status == ExecutionStatus.SUCCEEDED
    assert executor.last_context is not None

    with pytest.raises(Exception):
        executor.last_context.sandbox_config.network_disabled = False
    with pytest.raises(TypeError):
        executor.last_context.request.arguments["code"] = "print('mutated')"

    executor.last_context.set_trace_value("post_check", "ok")
    assert executor.last_context.trace_metadata["post_check"] == "ok"


@pytest.mark.asyncio
async def test_policy_enforcement_hook_rejects_missing_declared_capability(runtime) -> None:
    orchestrator, registry, executor = runtime
    tool = registry.get("run_python")
    registry._tools["run_python"] = tool.model_copy(  # type: ignore[attr-defined]
        update={"capabilities_required": tool.capabilities_required | {"tool:nonexistent"}}
    )

    result = await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('audit')"},
            session_id="hook-session",
        )
    )

    assert result.status == ExecutionStatus.REJECTED
    assert result.error is not None
    assert result.error.category == ErrorCategory.HOOK
    assert executor.last_context is None


@pytest.mark.asyncio
async def test_audit_log_contains_schema_version_and_decision_trace(runtime, settings) -> None:
    orchestrator, _registry, _executor = runtime

    await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('audit')"},
            session_id="audit-session",
        )
    )
    await orchestrator.execute(
        ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('audit-again')"},
            session_id="audit-session-2",
        )
    )

    lines = settings.audit_log_path.read_text().strip().splitlines()
    first_payload = json.loads(lines[0])
    payload = json.loads(lines[-1])

    assert payload["schema_version"] == "1.0"
    assert payload["event_hash"]
    assert payload["previous_event_hash"] == first_payload["event_hash"]
    assert payload["request_id"]
    assert payload["capabilities_used"] == ["tool:python"]
    assert payload["policy_decision_trace"][0]["code"] == "policy.allowed"
    assert payload["trace_metadata"]["audit_enrichment"]["required_capabilities"] == ["tool:python"]
    assert payload["trace_metadata"]["audit_enrichment"]["result"]["status"] == "succeeded"
