"""Non-blocking hooks for execution trace and audit enrichment."""

from __future__ import annotations

from datetime import UTC, datetime

from secure_mcp.hooks.base import Hook
from secure_mcp.schemas import ExecutionContext, ExecutionResult, ToolDefinition


class AuditEnrichmentHook(Hook):
    name = "audit_enrichment"

    async def on_register(self, _tool: ToolDefinition) -> None:
        return None

    async def before_execute(self, ctx: ExecutionContext) -> None:
        ctx.set_trace_value("started_at", datetime.now(UTC).isoformat())
        ctx.set_trace_value(
            "audit_enrichment",
            {
                "hook": self.name,
                "token_present": ctx.token_id is not None,
                "network_enabled": not ctx.sandbox_config.network_disabled,
                "network_domains": sorted(
                    cap.removeprefix("network:domain:")
                    for cap in ctx.capability_set
                    if cap.startswith("network:domain:")
                ),
                "required_capabilities": sorted(ctx.tool.capabilities_required),
            },
        )

    async def after_execute(
        self, result: ExecutionResult, ctx: ExecutionContext
    ) -> None:
        ctx.merge_trace(
            {
                "finished_at": datetime.now(UTC).isoformat(),
                "final_status": result.status.value,
            }
        )
        ctx.merge_trace_section(
            "audit_enrichment",
            {
                "result": {
                    "duration_ms": result.duration_ms,
                    "exit_code": result.exit_code,
                    "status": result.status.value,
                    "output_truncated": result.output_truncated,
                    "stderr_truncated": result.stderr_truncated,
                }
            },
        )

    async def on_error(
        self, err: Exception, ctx: ExecutionContext | None = None
    ) -> None:
        if ctx is not None:
            ctx.set_trace_value("error", str(err))
            ctx.merge_trace_section(
                "audit_enrichment", {"error_type": err.__class__.__name__}
            )

    async def on_cleanup(self, ctx: ExecutionContext | None = None) -> None:
        if ctx is not None:
            ctx.set_trace_value("cleaned_up", True)
