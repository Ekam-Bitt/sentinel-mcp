"""FastAPI admin and health routes."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from secure_mcp.errors import CapabilityTokenError
from secure_mcp.schemas import (
    AuditEvent,
    CapabilityTokenInventory,
    CapabilityTokenRotationResult,
    ExecutionRequest,
    ExecutionResult,
)


class AdminExecutionPayload(BaseModel):
    tool_name: str
    arguments: dict[str, Any]
    caller_id: str = "admin-api"
    session_id: str = "admin-session"
    requested_capabilities: set[str] = Field(default_factory=set)
    capability_token: str | None = None
    deadline: datetime | None = None


class TokenActionResponse(BaseModel):
    ok: bool = True
    token: CapabilityTokenInventory


def build_admin_router() -> APIRouter:
    router = APIRouter()

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/tools")
    async def list_tools(request: Request) -> list[dict[str, Any]]:
        registry = request.app.state.registry
        return [tool.model_dump(mode="json") for tool in registry.list_tools()]

    @router.get("/sandbox/ping")
    async def sandbox_ping(request: Request) -> dict[str, bool]:
        orchestrator = request.app.state.orchestrator
        return {"docker": orchestrator.ping_sandbox()}

    @router.post("/execute", response_model=ExecutionResult)
    async def execute(
        payload: AdminExecutionPayload, request: Request
    ) -> ExecutionResult:
        orchestrator = request.app.state.orchestrator
        execution_request = ExecutionRequest(
            request_id=str(uuid4()),
            tool_name=payload.tool_name,
            arguments=payload.arguments,
            caller_id=payload.caller_id,
            session_id=payload.session_id,
            requested_capabilities=payload.requested_capabilities,
            capability_token=payload.capability_token,
            deadline=payload.deadline,
        )
        return await orchestrator.execute(execution_request)

    @router.get("/audit/{request_id}", response_model=list[AuditEvent])
    async def audit_events(request_id: str, request: Request) -> list[AuditEvent]:
        orchestrator = request.app.state.orchestrator
        return orchestrator.list_audit_events(request_id)

    @router.get("/tokens", response_model=list[CapabilityTokenInventory])
    async def list_tokens(request: Request) -> list[CapabilityTokenInventory]:
        orchestrator = request.app.state.orchestrator
        return orchestrator.list_capability_tokens()

    @router.post(
        "/tokens/{token_id}/rotate", response_model=CapabilityTokenRotationResult
    )
    async def rotate_token(
        token_id: str, request: Request
    ) -> CapabilityTokenRotationResult:
        orchestrator = request.app.state.orchestrator
        try:
            return orchestrator.rotate_capability_token(token_id)
        except CapabilityTokenError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.post("/tokens/{token_id}/revoke", response_model=TokenActionResponse)
    async def revoke_token(token_id: str, request: Request) -> TokenActionResponse:
        orchestrator = request.app.state.orchestrator
        try:
            token = orchestrator.revoke_capability_token(token_id)
        except CapabilityTokenError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return TokenActionResponse(token=token)

    return router
