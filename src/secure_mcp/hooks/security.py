"""Fail-closed security hooks."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlparse

from secure_mcp.hooks.base import Hook
from secure_mcp.schemas import EgressStrategy, ExecutionContext


class DeadlineHook(Hook):
    name = "deadline"

    async def before_execute(self, ctx: ExecutionContext) -> None:
        if ctx.request.deadline is not None and ctx.request.deadline <= datetime.now(
            UTC
        ):
            raise ValueError("Execution deadline has already passed")


class SandboxPolicyHook(Hook):
    name = "sandbox_policy"

    async def before_execute(self, ctx: ExecutionContext) -> None:
        if ctx.sandbox_config.read_only_rootfs is not True:
            raise ValueError("Sandbox root filesystem must be read-only")
        if "ALL" not in ctx.sandbox_config.cap_drop:
            raise ValueError("Sandbox must drop all Linux capabilities by default")
        if ctx.sandbox_config.user in {"0", "0:0", "root"}:
            raise ValueError("Sandbox must not run as root")
        if (
            any(cap.startswith("network:egress:") for cap in ctx.capability_set)
            and ctx.sandbox_config.network_disabled
        ):
            raise ValueError(
                "Network capability granted but sandbox networking is disabled"
            )
        if (
            not any(cap.startswith("network:egress:") for cap in ctx.capability_set)
            and not ctx.sandbox_config.network_disabled
        ):
            raise ValueError(
                "Sandbox networking enabled without an allowed network capability"
            )
        if any(cap.startswith("network:egress:") for cap in ctx.capability_set):
            if ctx.sandbox_config.egress_strategy != EgressStrategy.PROXY:
                raise ValueError(
                    "Network-enabled execution must use the proxy egress strategy"
                )
            if not ctx.sandbox_config.egress_allowlist:
                raise ValueError(
                    "Network-enabled execution must declare an egress allowlist"
                )


class PolicyEnforcementHook(Hook):
    name = "policy_enforcement"

    async def before_execute(self, ctx: ExecutionContext) -> None:
        missing_required = sorted(ctx.tool.capabilities_required - ctx.capability_set)
        if missing_required:
            raise ValueError(
                "Resolved policy is missing tool-required capabilities: "
                f"{', '.join(missing_required)}"
            )

        egress_caps = {
            cap for cap in ctx.capability_set if cap.startswith("network:egress:")
        }
        domain_caps = {
            cap for cap in ctx.capability_set if cap.startswith("network:domain:")
        }
        if not ctx.sandbox_config.network_disabled:
            if not egress_caps:
                raise ValueError(
                    "Network-enabled execution is missing an egress capability"
                )
            if not domain_caps:
                raise ValueError(
                    "Network-enabled execution is missing a domain capability"
                )

        if ctx.tool.name == "http_fetch":
            url = str(ctx.request.arguments.get("url", ""))
            host = (urlparse(url).hostname or "").lower()
            if not host:
                raise ValueError("http_fetch execution is missing a hostname")
            expected_domain_cap = f"network:domain:{host}"
            if expected_domain_cap not in ctx.capability_set:
                raise ValueError(
                    f"http_fetch target host is not allowed by policy: {host}"
                )
