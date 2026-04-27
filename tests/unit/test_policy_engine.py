from __future__ import annotations

import pytest

from secure_mcp.errors import PolicyViolationError
from secure_mcp.policy import PolicyEngine
from secure_mcp.schemas import (
    NetworkPolicy,
    PolicyLayer,
    ResourceProfile,
    ToolDefinition,
)


def make_tool() -> ToolDefinition:
    return ToolDefinition(
        name="run_python",
        description="test",
        input_schema={},
        image="python:3.12-alpine",
        command=["python", "-c"],
        timeout_s=5,
        capabilities_required={"tool:python"},
        resource_profile=ResourceProfile(cpus=1, memory_limit_mb=512, pids_limit=128),
        network_policy=NetworkPolicy.DISABLED,
    )


def test_policy_engine_allows_capability_when_all_layers_agree() -> None:
    engine = PolicyEngine(
        baseline_policy=PolicyLayer(
            allowed_capabilities={"tool:python", "network:egress:https"},
            resource_profile=ResourceProfile(
                cpus=1, memory_limit_mb=256, pids_limit=64
            ),
        ),
        tool_policies={
            "run_python": PolicyLayer(
                allowed_capabilities={"tool:python"},
                resource_profile=ResourceProfile(
                    cpus=0.5, memory_limit_mb=128, pids_limit=32
                ),
            )
        },
    )

    resolved = engine.evaluate(make_tool(), {"tool:python"})

    assert resolved.resolved_capabilities == {"tool:python"}
    assert resolved.effective_resource_profile.memory_limit_mb == 128


def test_policy_engine_rejects_request_override_that_expands_privileges() -> None:
    engine = PolicyEngine(
        baseline_policy=PolicyLayer(
            allowed_capabilities={"tool:python"},
            resource_profile=ResourceProfile(),
        ),
        tool_policies={"run_python": PolicyLayer(allowed_capabilities={"tool:python"})},
    )

    with pytest.raises(PolicyViolationError):
        engine.evaluate(
            make_tool(), {"tool:python"}, {"tool:python", "network:egress:https"}
        )
