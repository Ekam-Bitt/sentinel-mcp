"""Execution lifecycle orchestration."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
import logging
from pathlib import Path

from secure_mcp.audit import AuditLogger
from secure_mcp.errors import (
    CapabilityTokenError,
    CapabilityTokenSessionScopeError,
    ConcurrencyLimitError,
    ControlPlaneBusyError,
    HookExecutionError,
    PolicyViolationError,
    RateLimitExceededError,
    SandboxExecutionError,
    ToolNotFoundError,
    ToolValidationError,
)
from secure_mcp.hooks import HookManager
from secure_mcp.orchestrator.controls import ControlSnapshot, ExecutionControls
from secure_mcp.policy import CapabilityTokenManager, PolicyEngine
from secure_mcp.registry import ToolRegistry
from secure_mcp.sandbox import DockerSandboxExecutor
from secure_mcp.schemas import (
    AuditEvent,
    AuditIncident,
    CapabilityTokenInventory,
    CapabilityTokenRotationResult,
    EgressStrategy,
    ErrorCategory,
    ExecutionContext,
    ExecutionError,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
    IncidentSeverity,
    PolicyDecision,
    SandboxConfig,
)

logger = logging.getLogger(__name__)


class ToolOrchestrator:
    """Owns tool resolution, policy evaluation, execution, hooks, and auditing."""

    def __init__(
        self,
        registry: ToolRegistry,
        policy_engine: PolicyEngine,
        hook_manager: HookManager,
        sandbox_executor: DockerSandboxExecutor,
        audit_logger: AuditLogger,
        token_manager: CapabilityTokenManager | None = None,
        controls_store_path: Path = Path(".secure-mcp/execution_controls.db"),
        max_concurrent_executions: int = 4,
        max_concurrent_per_session: int = 2,
        session_rate_limit: int = 20,
        session_rate_limit_window_seconds: int = 60,
        enforce_capability_tokens_for_network: bool = True,
    ) -> None:
        self._registry = registry
        self._policy_engine = policy_engine
        self._hook_manager = hook_manager
        self._sandbox_executor = sandbox_executor
        self._audit_logger = audit_logger
        self._token_manager = token_manager or CapabilityTokenManager(Path(".secure-mcp/capability_tokens.db"), {})
        self._controls = ExecutionControls(
            store_path=controls_store_path,
            max_concurrent_executions=max_concurrent_executions,
            max_concurrent_per_session=max_concurrent_per_session,
            session_rate_limit=session_rate_limit,
            session_rate_limit_window_seconds=session_rate_limit_window_seconds,
        )
        self._enforce_capability_tokens_for_network = enforce_capability_tokens_for_network

    def ping_sandbox(self) -> bool:
        return self._sandbox_executor.ping()

    def list_capability_tokens(self) -> list[CapabilityTokenInventory]:
        return self._token_manager.list_tokens()

    def rotate_capability_token(self, token_id: str) -> CapabilityTokenRotationResult:
        return self._token_manager.rotate_token(token_id)

    def revoke_capability_token(self, token_id: str) -> CapabilityTokenInventory:
        return self._token_manager.revoke_token(token_id)

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        ctx: ExecutionContext | None = None
        tool = None
        control_snapshot: ControlSnapshot | None = None
        token = None
        acquired_controls = False
        try:
            control_snapshot = await self._controls.acquire(request.session_id)
            acquired_controls = True

            tool = self._registry.get(request.tool_name)
            validated_arguments = self._registry.validate_arguments(tool.name, request.arguments)
            required_capabilities = self._registry.compute_required_capabilities(tool.name, validated_arguments)

            token = self._token_manager.resolve_for_request(request.capability_token)
            self._token_manager.ensure_tool_allowed(token, request.tool_name)
            self._token_manager.ensure_session_allowed(token, request.session_id)
            self._token_manager.record_use(token.token_id if token else None)
            if self._enforce_capability_tokens_for_network and any(
                cap.startswith("network:egress:") for cap in required_capabilities
            ) and token is None:
                raise CapabilityTokenError("Network-capable tools require a capability token")

            policy_set = self._policy_engine.evaluate(
                tool,
                required_capabilities,
                request.requested_capabilities,
                token.allowed_capabilities if token else None,
            )
            sandbox_config = SandboxConfig(
                image=tool.image,
                command=self._registry.build_command(tool.name, validated_arguments),
                timeout_s=tool.timeout_s,
                resource_profile=policy_set.effective_resource_profile,
                network_disabled=policy_set.effective_network_policy.value == "disabled",
                egress_strategy=(
                    EgressStrategy.NONE
                    if policy_set.effective_network_policy.value == "disabled"
                    else EgressStrategy.PROXY
                ),
                egress_allowlist=sorted(
                    cap.removeprefix("network:domain:")
                    for cap in policy_set.resolved_capabilities
                    if cap.startswith("network:domain:")
                ),
            )
            ctx = ExecutionContext(
                request=ExecutionRequest(
                    request_id=request.request_id,
                    tool_name=request.tool_name,
                    arguments=validated_arguments,
                    caller_id=request.caller_id,
                    session_id=request.session_id,
                    requested_capabilities=request.requested_capabilities,
                    capability_token=request.capability_token,
                    deadline=request.deadline,
                ),
                tool=tool,
                policy=policy_set,
                capability_set=policy_set.resolved_capabilities,
                sandbox_config=sandbox_config,
                token_id=token.token_id if token else None,
                trace_metadata={
                    "request_received_at": datetime.now(UTC).isoformat(),
                    "control_snapshot": control_snapshot.to_metadata() if control_snapshot else {},
                },
            )
            await self._hook_manager.before_execute(ctx, tool.hook_chain)
            result = await asyncio.to_thread(self._sandbox_executor.run, ctx)
            if result.status == ExecutionStatus.TIMED_OUT:
                result.error = ExecutionError(
                    code="sandbox.timeout",
                    category=ErrorCategory.SANDBOX,
                    message="Sandbox execution timed out",
                    retryable=True,
                    details={"timeout_s": ctx.sandbox_config.timeout_s},
                )
            elif result.status == ExecutionStatus.FAILED and result.error is None:
                result.error = ExecutionError(
                    code="sandbox.non_zero_exit",
                    category=ErrorCategory.SANDBOX,
                    message="Sandbox execution failed",
                    retryable=False,
                    details={"exit_code": result.exit_code},
                )
            result.policy_decisions.append(
                PolicyDecision(
                    allowed=True,
                    code="policy.allowed",
                    reason="Execution allowed after policy intersection",
                    details={
                        "resolved_capabilities": sorted(ctx.capability_set),
                        "token_id": ctx.token_id,
                        "control_snapshot": control_snapshot.to_metadata() if control_snapshot else {},
                    },
                )
            )
            await self._hook_manager.after_execute(result, ctx, tool.hook_chain)
            result.audit_ref = await self._audit_success(ctx, result)
            return result
        except (
            ToolNotFoundError,
            ToolValidationError,
            PolicyViolationError,
            HookExecutionError,
            SandboxExecutionError,
            RateLimitExceededError,
            ConcurrencyLimitError,
            ControlPlaneBusyError,
            CapabilityTokenError,
        ) as exc:
            if tool is not None:
                await self._hook_manager.on_error(exc, ctx, tool.hook_chain)
            result = self._build_failure_result(exc, control_snapshot)
            result.audit_ref = await self._audit_failure(request, ctx, result)
            return result
        finally:
            if tool is not None and ctx is not None:
                await self._hook_manager.on_cleanup(ctx, tool.hook_chain)
            if acquired_controls:
                try:
                    await self._controls.release(
                        request.session_id,
                        control_snapshot.lease_id if control_snapshot is not None else None,
                    )
                except ControlPlaneBusyError:
                    logger.warning(
                        "Execution controls backend remained busy during release for request %s",
                        request.request_id,
                    )

    def _build_failure_result(self, exc: Exception, control_snapshot: ControlSnapshot | None) -> ExecutionResult:
        category, status, code, retryable, severity = self._classify_error(exc)
        details = {"message": str(exc)}
        if control_snapshot is not None:
            details["control_snapshot"] = control_snapshot.to_metadata()
        return ExecutionResult(
            status=status,
            stderr=str(exc),
            policy_decisions=[
                PolicyDecision(
                    allowed=False,
                    code=code,
                    reason=exc.__class__.__name__,
                    details=details,
                )
            ],
            error=ExecutionError(
                code=code,
                category=category,
                message=str(exc),
                retryable=retryable,
                details=details,
            ),
        )

    async def _audit_success(self, ctx: ExecutionContext, result: ExecutionResult) -> str:
        incident = None
        if result.error is not None:
            incident = AuditIncident(
                code=result.error.code,
                category=result.error.category,
                severity=IncidentSeverity.WARNING if result.status == ExecutionStatus.TIMED_OUT else IncidentSeverity.ERROR,
                message=result.error.message,
                details=result.error.details,
            )
        event = AuditEvent(
            request_id=ctx.request.request_id,
            caller_id=ctx.request.caller_id,
            session_id=ctx.request.session_id,
            tool_name=ctx.tool.name,
            timestamp=datetime.now(UTC),
            decision="allowed",
            token_id=ctx.token_id,
            capabilities_used=sorted(ctx.capability_set),
            requested_capabilities=sorted(ctx.request.requested_capabilities),
            effective_capabilities=sorted(ctx.capability_set),
            policy_decision_trace=result.policy_decisions,
            trace_metadata=ctx.trace_metadata,
            sandbox_settings=ctx.sandbox_config.model_dump(mode="json"),
            outcome=result.model_dump(mode="json"),
            incident=incident,
        )
        return await asyncio.to_thread(self._audit_logger.record, event)

    async def _audit_failure(
        self,
        request: ExecutionRequest,
        ctx: ExecutionContext | None,
        result: ExecutionResult,
    ) -> str:
        severity = IncidentSeverity.WARNING if result.status == ExecutionStatus.REJECTED else IncidentSeverity.ERROR
        incident = None
        if result.error is not None:
            incident = AuditIncident(
                code=result.error.code,
                category=result.error.category,
                severity=severity,
                message=result.error.message,
                details=result.error.details,
            )
        event = AuditEvent(
            request_id=request.request_id,
            caller_id=request.caller_id,
            session_id=request.session_id,
            tool_name=request.tool_name,
            timestamp=datetime.now(UTC),
            decision="denied" if result.status == ExecutionStatus.REJECTED else "failed",
            token_id=ctx.token_id if ctx else None,
            capabilities_used=sorted(ctx.capability_set) if ctx else [],
            requested_capabilities=sorted(request.requested_capabilities),
            effective_capabilities=sorted(ctx.capability_set) if ctx else [],
            policy_decision_trace=result.policy_decisions,
            trace_metadata=ctx.trace_metadata if ctx else {},
            sandbox_settings=ctx.sandbox_config.model_dump(mode="json") if ctx else {},
            outcome=result.model_dump(mode="json"),
            incident=incident,
        )
        return await asyncio.to_thread(self._audit_logger.record, event)

    @staticmethod
    def _classify_error(
        exc: Exception,
    ) -> tuple[ErrorCategory, ExecutionStatus, str, bool, IncidentSeverity]:
        if isinstance(exc, ToolValidationError):
            return ErrorCategory.VALIDATION, ExecutionStatus.FAILED, "validation.invalid_arguments", False, IncidentSeverity.WARNING
        if isinstance(exc, ToolNotFoundError):
            return ErrorCategory.TOOL, ExecutionStatus.FAILED, "tool.not_found", False, IncidentSeverity.WARNING
        if isinstance(exc, PolicyViolationError):
            return ErrorCategory.POLICY, ExecutionStatus.REJECTED, "policy.denied", False, IncidentSeverity.WARNING
        if isinstance(exc, HookExecutionError):
            return ErrorCategory.HOOK, ExecutionStatus.REJECTED, "hook.fail_closed", False, IncidentSeverity.ERROR
        if isinstance(exc, CapabilityTokenSessionScopeError):
            return ErrorCategory.TOKEN, ExecutionStatus.REJECTED, "token.session_scope_mismatch", False, IncidentSeverity.WARNING
        if isinstance(exc, CapabilityTokenError):
            return ErrorCategory.TOKEN, ExecutionStatus.REJECTED, "token.denied", False, IncidentSeverity.WARNING
        if isinstance(exc, RateLimitExceededError):
            return ErrorCategory.RATE_LIMIT, ExecutionStatus.REJECTED, "rate_limit.exceeded", True, IncidentSeverity.WARNING
        if isinstance(exc, ControlPlaneBusyError):
            return ErrorCategory.CONCURRENCY, ExecutionStatus.REJECTED, "concurrency.backend_busy", True, IncidentSeverity.WARNING
        if isinstance(exc, ConcurrencyLimitError):
            return ErrorCategory.CONCURRENCY, ExecutionStatus.REJECTED, "concurrency.exceeded", True, IncidentSeverity.WARNING
        if isinstance(exc, SandboxExecutionError):
            return ErrorCategory.SANDBOX, ExecutionStatus.FAILED, "sandbox.execution_failed", True, IncidentSeverity.ERROR
        return ErrorCategory.TOOL, ExecutionStatus.FAILED, "execution.failed", False, IncidentSeverity.ERROR
