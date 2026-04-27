from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import docker
import pytest

from secure_mcp.sandbox import DockerSandboxExecutor
from secure_mcp.schemas import (
    EgressStrategy,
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
    except Exception:
        return False
    return True


pytestmark = pytest.mark.skipif(
    not _docker_ready(), reason="Docker daemon is not available"
)


@pytest.mark.docker
def test_docker_executor_times_out_long_running_command() -> None:
    executor = DockerSandboxExecutor()
    ctx = ExecutionContext(
        request=ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="run_python",
            arguments={"code": "import time; time.sleep(2)"},
            deadline=datetime.now(UTC),
        ),
        tool=ToolDefinition(
            name="run_python",
            description="timeout",
            input_schema={},
            image="python:3.12-alpine",
            command=["python", "-c"],
            capabilities_required={"tool:python"},
            timeout_s=1,
        ),
        policy=PolicySet(
            baseline_policy=PolicyLayer(
                allowed_capabilities={"tool:python"}, resource_profile=ResourceProfile()
            ),
            tool_policy=PolicyLayer(
                allowed_capabilities={"tool:python"}, resource_profile=ResourceProfile()
            ),
            request_override_policy=PolicyLayer(
                allowed_capabilities=set(), resource_profile=ResourceProfile()
            ),
            resolved_capabilities={"tool:python"},
            effective_resource_profile=ResourceProfile(
                cpus=0.5, memory_limit_mb=128, pids_limit=64
            ),
            effective_network_policy=NetworkPolicy.DISABLED,
        ),
        capability_set={"tool:python"},
        sandbox_config=SandboxConfig(
            image="python:3.12-alpine",
            command=["python", "-c", "import time; time.sleep(2)"],
            timeout_s=1,
            resource_profile=ResourceProfile(
                cpus=0.5, memory_limit_mb=128, pids_limit=64
            ),
            network_disabled=True,
        ),
        trace_metadata={},
    )

    result = executor.run(ctx)

    assert result.status == ExecutionStatus.TIMED_OUT


@pytest.mark.docker
def test_docker_executor_denies_networked_fetch_when_network_disabled() -> None:
    executor = DockerSandboxExecutor()
    ctx = ExecutionContext(
        request=ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="http_fetch",
            arguments={"url": "https://www.google.com", "headers": {}},
            deadline=datetime.now(UTC),
        ),
        tool=ToolDefinition(
            name="http_fetch",
            description="network disabled",
            input_schema={},
            image="python:3.12-alpine",
            command=["python", "-c"],
            capabilities_required={"tool:http_fetch", "network:egress:https"},
            timeout_s=5,
        ),
        policy=PolicySet(
            baseline_policy=PolicyLayer(
                allowed_capabilities={"tool:http_fetch", "network:egress:https"},
                resource_profile=ResourceProfile(),
            ),
            tool_policy=PolicyLayer(
                allowed_capabilities={"tool:http_fetch", "network:egress:https"},
                resource_profile=ResourceProfile(),
                network_policy=NetworkPolicy.EGRESS,
            ),
            request_override_policy=PolicyLayer(
                allowed_capabilities=set(), resource_profile=ResourceProfile()
            ),
            resolved_capabilities={"tool:http_fetch", "network:egress:https"},
            effective_resource_profile=ResourceProfile(
                cpus=0.25, memory_limit_mb=64, pids_limit=32
            ),
            effective_network_policy=NetworkPolicy.DISABLED,
        ),
        capability_set={"tool:http_fetch", "network:egress:https"},
        sandbox_config=SandboxConfig(
            image="python:3.12-alpine",
            command=[
                "python",
                "-c",
                ("import socket; socket.create_connection(('1.1.1.1', 443), 0.2)"),
            ],
            timeout_s=5,
            resource_profile=ResourceProfile(
                cpus=0.25, memory_limit_mb=64, pids_limit=32
            ),
            network_disabled=True,
        ),
        trace_metadata={},
    )

    result = executor.run(ctx)

    assert result.status == ExecutionStatus.FAILED


@pytest.mark.docker
def test_docker_executor_routes_networked_fetch_through_proxy() -> None:
    from secure_mcp.tools import build_command

    executor = DockerSandboxExecutor()
    ctx = ExecutionContext(
        request=ExecutionRequest(
            request_id=str(uuid4()),
            tool_name="http_fetch",
            arguments={"url": "https://www.google.com", "headers": {}},
            deadline=datetime.now(UTC),
        ),
        tool=ToolDefinition(
            name="http_fetch",
            description="network via proxy",
            input_schema={},
            image="python:3.12-alpine",
            command=["python", "-c"],
            capabilities_required={
                "tool:http_fetch",
                "network:egress:https",
                "network:domain:www.google.com",
            },
            timeout_s=10,
        ),
        policy=PolicySet(
            baseline_policy=PolicyLayer(
                allowed_capabilities={
                    "tool:http_fetch",
                    "network:egress:https",
                    "network:domain:www.google.com",
                },
                resource_profile=ResourceProfile(),
            ),
            tool_policy=PolicyLayer(
                allowed_capabilities={
                    "tool:http_fetch",
                    "network:egress:https",
                    "network:domain:www.google.com",
                },
                resource_profile=ResourceProfile(),
                network_policy=NetworkPolicy.EGRESS,
            ),
            request_override_policy=PolicyLayer(
                allowed_capabilities=set(), resource_profile=ResourceProfile()
            ),
            resolved_capabilities={
                "tool:http_fetch",
                "network:egress:https",
                "network:domain:www.google.com",
            },
            effective_resource_profile=ResourceProfile(
                cpus=0.25, memory_limit_mb=64, pids_limit=32
            ),
            effective_network_policy=NetworkPolicy.EGRESS,
        ),
        capability_set={
            "tool:http_fetch",
            "network:egress:https",
            "network:domain:www.google.com",
        },
        sandbox_config=SandboxConfig(
            image="python:3.12-alpine",
            command=build_command(
                "http_fetch", {"url": "https://www.google.com", "headers": {}}
            ),
            timeout_s=10,
            resource_profile=ResourceProfile(
                cpus=0.25, memory_limit_mb=64, pids_limit=32
            ),
            network_disabled=False,
            egress_strategy=EgressStrategy.PROXY,
            egress_allowlist=["www.google.com"],
        ),
        trace_metadata={},
    )

    result = executor.run(ctx)

    assert result.status == ExecutionStatus.SUCCEEDED
    assert "Google" in result.output
