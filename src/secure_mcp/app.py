"""Application entrypoint."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from secure_mcp.audit import AuditLogger
from secure_mcp.auth import RequestAuthenticator
from secure_mcp.config import Settings, get_settings
from secure_mcp.gateway import build_admin_router, build_mcp_server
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
from secure_mcp.sandbox import DockerSandboxExecutor
from secure_mcp.tools import build_builtin_registry


class RequestSizeLimitMiddleware:
    """Buffers small request bodies and rejects oversized payloads without private API mutation."""

    def __init__(self, app: ASGIApp, max_body_size: int) -> None:
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        body = bytearray()
        buffered_messages: list[Message] = []

        while True:
            message = await receive()
            buffered_messages.append(message)
            if message["type"] != "http.request":
                break

            chunk = message.get("body", b"")
            body.extend(chunk)
            if len(body) > self.max_body_size:
                response = JSONResponse(
                    {"detail": "Request payload too large"}, status_code=413
                )
                await response(scope, receive, send)
                return

            if not message.get("more_body", False):
                break

        message_iter = iter(buffered_messages)

        async def replay_receive() -> Message:
            return next(
                message_iter, {"type": "http.request", "body": b"", "more_body": False}
            )

        await self.app(scope, replay_receive, send)


async def build_runtime(settings: Settings) -> tuple[ToolOrchestrator, ToolRegistry]:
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

    orchestrator = ToolOrchestrator(
        registry=registry,
        policy_engine=PolicyEngine(
            settings.load_baseline_policy(), settings.load_tool_policies()
        ),
        hook_manager=hook_manager,
        sandbox_executor=DockerSandboxExecutor(
            proxy_image=settings.proxy_image,
            max_output_bytes=settings.sandbox_output_limit_bytes,
        ),
        audit_logger=AuditLogger(settings.audit_log_path),
        token_manager=CapabilityTokenManager(
            settings.token_store_path, settings.load_capability_tokens()
        ),
        controls_store_path=settings.controls_store_path,
        max_concurrent_executions=settings.max_concurrent_executions,
        max_concurrent_per_session=settings.max_concurrent_per_session,
        session_rate_limit=settings.session_rate_limit,
        session_rate_limit_window_seconds=settings.session_rate_limit_window_seconds,
        lease_ttl_seconds=settings.lease_ttl_seconds,
        lease_heartbeat_interval_seconds=settings.lease_heartbeat_interval_seconds,
        enforce_capability_tokens_for_network=settings.enforce_capability_tokens_for_network,
    )
    return orchestrator, registry


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    authenticator = RequestAuthenticator(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        orchestrator, registry = await build_runtime(settings)
        await orchestrator.reconcile_runtime_state()
        app.state.orchestrator = orchestrator
        app.state.registry = registry
        app.state.settings = settings
        mcp = build_mcp_server(orchestrator)
        mcp_app = mcp.streamable_http_app()
        app.mount(settings.mcp_mount_path, mcp_app)
        try:
            async with mcp_app.router.lifespan_context(mcp_app):
                yield
        finally:
            await orchestrator.shutdown(settings.shutdown_grace_period_seconds)

    app = FastAPI(title=settings.app_name, lifespan=lifespan)
    app.state.settings = settings
    app.state.authenticator = authenticator
    app.add_middleware(
        RequestSizeLimitMiddleware, max_body_size=settings.request_size_limit_bytes
    )

    @app.middleware("http")
    async def enforce_execution_auth(request: Request, call_next):
        try:
            authenticator.authenticate_request(request)
        except HTTPException as exc:
            return JSONResponse(
                {"detail": exc.detail},
                status_code=exc.status_code,
                headers=exc.headers,
            )
        return await call_next(request)

    @app.get("/")
    async def root() -> dict[str, str]:
        return {"name": settings.app_name, "mcp_path": settings.mcp_mount_path}

    app.include_router(build_admin_router(), prefix="/admin")

    return app


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "secure_mcp.app:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level,
    )
