from __future__ import annotations

from pathlib import Path

import docker
import pytest
from fastapi.testclient import TestClient

from secure_mcp.app import create_app
from secure_mcp.config import Settings


def _docker_ready_with_python_image() -> bool:
    try:
        client = docker.from_env()
        client.ping()
        try:
            client.images.get("python:3.12-alpine")
        except Exception:
            client.images.get("docker.io/library/python:3.12-alpine")
    except Exception:
        return False
    return True


pytestmark = pytest.mark.skipif(
    not _docker_ready_with_python_image(),
    reason="Docker daemon or required runtime image is not available",
)


@pytest.mark.docker
def test_admin_execute_runs_real_docker_sandbox(tmp_path: Path) -> None:
    settings = Settings(
        execution_auth_mode="bearer",
        execution_bearer_token="integration-secret",
        audit_log_path=tmp_path / "audit.log",
        token_store_path=tmp_path / "capability_tokens.db",
        controls_store_path=tmp_path / "execution_controls.db",
        policy_file=Path("config/policy.example.yaml"),
    )

    app = create_app(settings)
    with TestClient(app) as client:
        response = client.post(
            "/admin/execute",
            headers={"authorization": "Bearer integration-secret"},
            json={
                "tool_name": "run_python",
                "arguments": {"code": "print('hello from real docker')"},
            },
        )

    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "succeeded"
    assert body["output"] == "hello from real docker\n"
