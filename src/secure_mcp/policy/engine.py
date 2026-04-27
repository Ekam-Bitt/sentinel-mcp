"""Policy resolution and enforcement."""

from __future__ import annotations

from collections.abc import Iterable

from secure_mcp.errors import PolicyViolationError
from secure_mcp.policy.capabilities import capability_allows, normalize_capability
from secure_mcp.schemas import (
    NetworkPolicy,
    PolicyLayer,
    PolicySet,
    ResourceProfile,
    ToolDefinition,
)


class PolicyEngine:
    """Evaluates effective capabilities and runtime limits."""

    def __init__(
        self,
        baseline_policy: PolicyLayer,
        tool_policies: dict[str, PolicyLayer] | None = None,
    ) -> None:
        self._baseline_policy = baseline_policy
        self._tool_policies = tool_policies or {}

    @property
    def baseline_policy(self) -> PolicyLayer:
        return self._baseline_policy

    def evaluate(
        self,
        tool: ToolDefinition,
        required_capabilities: Iterable[str],
        requested_capabilities: Iterable[str] | None = None,
        token_capabilities: Iterable[str] | None = None,
    ) -> PolicySet:
        tool_policy = self._tool_policies.get(
            tool.name,
            PolicyLayer(
                allowed_capabilities=set(tool.capabilities_required),
                resource_profile=tool.resource_profile,
                network_policy=tool.network_policy,
            ),
        )
        override_caps = {
            normalize_capability(cap) for cap in requested_capabilities or set()
        }
        token_caps = {normalize_capability(cap) for cap in token_capabilities or set()}
        request_override_policy = PolicyLayer(
            allowed_capabilities=override_caps,
            resource_profile=tool.resource_profile,
            network_policy=tool_policy.network_policy,
        )

        normalized_required = {
            normalize_capability(cap) for cap in required_capabilities
        }
        allowed = {
            capability
            for capability in normalized_required
            if self._is_allowed_by_layers(
                capability, tool_policy, request_override_policy, token_caps
            )
        }

        missing = normalized_required - allowed
        if missing:
            raise PolicyViolationError(
                f"Capabilities denied by policy: {sorted(missing)}"
            )

        if override_caps:
            unauthorized = {cap for cap in override_caps if cap not in allowed}
            if unauthorized:
                raise PolicyViolationError(
                    f"Requested capabilities are not in the final set: {sorted(unauthorized)}"
                )

        return PolicySet(
            baseline_policy=self._baseline_policy,
            tool_policy=tool_policy,
            request_override_policy=request_override_policy,
            resolved_capabilities=allowed,
            effective_resource_profile=self._resolve_resource_profile(
                tool, tool_policy
            ),
            effective_network_policy=self._resolve_network_policy(tool_policy, allowed),
        )

    def _is_allowed_by_layers(
        self,
        capability: str,
        tool_policy: PolicyLayer,
        request_override_policy: PolicyLayer,
        token_caps: set[str],
    ) -> bool:
        if not self._matches_any(
            self._baseline_policy.allowed_capabilities, capability
        ):
            return False
        if tool_policy.allowed_capabilities and not self._matches_any(
            tool_policy.allowed_capabilities, capability
        ):
            return False
        if request_override_policy.allowed_capabilities and not self._matches_any(
            request_override_policy.allowed_capabilities, capability
        ):
            return False
        return not token_caps or self._matches_any(token_caps, capability)

    def _resolve_resource_profile(
        self, tool: ToolDefinition, tool_policy: PolicyLayer
    ) -> ResourceProfile:
        baseline = self._baseline_policy.resource_profile or ResourceProfile()
        tool_resource = tool_policy.resource_profile or tool.resource_profile
        return ResourceProfile(
            cpus=min(baseline.cpus, tool_resource.cpus),
            memory_limit_mb=min(
                baseline.memory_limit_mb, tool_resource.memory_limit_mb
            ),
            pids_limit=min(baseline.pids_limit, tool_resource.pids_limit),
        )

    def _resolve_network_policy(
        self, tool_policy: PolicyLayer, capabilities: set[str]
    ) -> NetworkPolicy:
        if tool_policy.network_policy == NetworkPolicy.EGRESS and any(
            cap.startswith("network:egress:") for cap in capabilities
        ):
            return NetworkPolicy.EGRESS
        return NetworkPolicy.DISABLED

    @staticmethod
    def _matches_any(patterns: Iterable[str], capability: str) -> bool:
        return any(capability_allows(pattern, capability) for pattern in patterns)
