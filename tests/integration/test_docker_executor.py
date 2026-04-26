from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import docker
import pytest

from secure_mcp.sandbox import DockerSandboxExecutor
from secure_mcp.schemas import (
    ExecutionContext,
    ExecutionRequest,
    ExecutionStatus,
    NetworkPolicy,
    PolicyLayer,
    PolicySet,
    ResourceProfile,
    SandboxConfig,
    ToolDefinition,
)


def _docker_ready() -> bool:
    try:
        docker.from_env().ping()
    except Exception:  # noqa: BLE001
        return False
    return True


pytestmark = pytest.mark.skipif(not _docker_ready(), reason="Docker daemon is not available")


@pytest.mark.docker
def test_docker_executor_runs_python_snippet() -> None:
    executor = DockerSandboxExecutor()
    tool = ToolDefinition(
        name="run_python",
        description="test",
        input_schema={},
        image="python:3.12-alpine",
        command=["python", "-c"],
        capabilities_required={"tool:python"},
        timeout_s=5,
    )
    ctx = ExecutionContext(
        request=ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('hi')"},
            deadline=datetime.now(UTC),
        ),
        tool=tool,
        policy=PolicySet(
            baseline_policy=PolicyLayer(allowed_capabilities={"tool:python"}, resource_profile=ResourceProfile()),
            tool_policy=PolicyLayer(allowed_capabilities={"tool:python"}, resource_profile=ResourceProfile()),
            request_override_policy=PolicyLayer(allowed_capabilities=set(), resource_profile=ResourceProfile()),
            resolved_capabilities={"tool:python"},
            effective_resource_profile=ResourceProfile(cpus=0.5, memory_limit_mb=128, pids_limit=64),
            effective_network_policy=NetworkPolicy.DISABLED,
        ),
        capability_set={"tool:python"},
        sandbox_config=SandboxConfig(
            image="python:3.12-alpine",
            command=["python", "-c", "print('hi')"],
            timeout_s=5,
            resource_profile=ResourceProfile(cpus=0.5, memory_limit_mb=128, pids_limit=64),
            network_disabled=True,
        ),
        trace_metadata={},
    )

    result = executor.run(ctx)

    assert result.status == ExecutionStatus.SUCCEEDED
    assert "hi" in result.output


@pytest.mark.docker
def test_docker_executor_truncates_large_output() -> None:
    executor = DockerSandboxExecutor(max_output_bytes=128)
    tool = ToolDefinition(
        name="run_python",
        description="test",
        input_schema={},
        image="python:3.12-alpine",
        command=["python", "-c"],
        capabilities_required={"tool:python"},
        timeout_s=5,
    )
    ctx = ExecutionContext(
        request=ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "print('x' * 4096)"},
            deadline=datetime.now(UTC),
        ),
        tool=tool,
        policy=PolicySet(
            baseline_policy=PolicyLayer(allowed_capabilities={"tool:python"}, resource_profile=ResourceProfile()),
            tool_policy=PolicyLayer(allowed_capabilities={"tool:python"}, resource_profile=ResourceProfile()),
            request_override_policy=PolicyLayer(allowed_capabilities=set(), resource_profile=ResourceProfile()),
            resolved_capabilities={"tool:python"},
            effective_resource_profile=ResourceProfile(cpus=0.5, memory_limit_mb=128, pids_limit=64),
            effective_network_policy=NetworkPolicy.DISABLED,
        ),
        capability_set={"tool:python"},
        sandbox_config=SandboxConfig(
            image="python:3.12-alpine",
            command=["python", "-c", "print('x' * 4096)"],
            timeout_s=5,
            resource_profile=ResourceProfile(cpus=0.5, memory_limit_mb=128, pids_limit=64),
            network_disabled=True,
        ),
        trace_metadata={},
    )

    result = executor.run(ctx)

    assert result.status == ExecutionStatus.SUCCEEDED
    assert result.output_truncated is True
    assert result.output_bytes_captured == 128
    assert "...[truncated after 128 bytes]" in result.output
