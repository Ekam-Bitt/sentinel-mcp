from __future__ import annotations

from fastapi.testclient import TestClient

from secure_mcp.app import create_app
from secure_mcp.config import Settings


def test_admin_execute_endpoint(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)

    app = create_app()
    with TestClient(app) as client:
        response = client.post(
            "/admin/execute",
            json={"tool_name": "run_python", "arguments": {"code": "print('hi')"}},
        )
        audit_request_id = response.json()["audit_ref"].split(":", 1)[0]
        audit_response = client.get(f"/admin/audit/{audit_request_id}")

    body = response.json()
    audit_body = audit_response.json()
    assert response.status_code == 200
    assert audit_response.status_code == 200
    assert body["status"] == "succeeded"
    assert body["output"] == "executed:run_python"
    assert audit_body[0]["request_id"] == audit_request_id


def test_admin_http_fetch_rejects_without_token(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)

    app = create_app()
    with TestClient(app) as client:
        response = client.post(
            "/admin/execute",
            json={
                "tool_name": "http_fetch",
                "arguments": {"url": "https://www.google.com", "headers": {}},
            },
        )

    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "rejected"
    assert body["error"]["category"] == "token"


def test_request_payload_limit_checks_actual_body(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)

    app = create_app()
    with TestClient(app) as client:
        response = client.post(
            "/admin/execute",
            content=b"x" * 40000,
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 413


def test_admin_token_inventory_and_lifecycle(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)

    app = create_app()
    with TestClient(app) as client:
        listed = client.get("/admin/tokens")
        rotated = client.post("/admin/tokens/demo-network/rotate")
        revoked = client.post("/admin/tokens/demo-network/revoke")

    listed_body = listed.json()
    rotated_body = rotated.json()
    revoked_body = revoked.json()

    assert listed.status_code == 200
    assert {token["token_id"] for token in listed_body} >= {
        "demo-network",
        "demo-python",
    }
    assert rotated.status_code == 200
    assert rotated_body["token_id"] == "demo-network"
    assert rotated_body["token"]
    assert rotated_body["inventory"]["active"] is True
    assert revoked.status_code == 200
    assert revoked_body["ok"] is True
    assert revoked_body["token"]["active"] is False


def test_admin_routes_require_bearer_auth_when_configured(
    monkeypatch, runtime, tmp_path
) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)

    app = create_app(
        Settings(
            execution_auth_mode="bearer",
            execution_bearer_token="top-secret",
            audit_log_path=tmp_path / "audit.log",
            token_store_path=tmp_path / "capability_tokens.db",
            controls_store_path=tmp_path / "execution_controls.db",
            policy_file=Settings().policy_file,
        )
    )
    with TestClient(app) as client:
        unauthorized = client.get("/admin/tools")
        authorized = client.get(
            "/admin/tools", headers={"authorization": "Bearer top-secret"}
        )

    assert unauthorized.status_code == 401
    assert authorized.status_code == 200


def test_app_lifespan_invokes_orchestrator_shutdown(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime
    shutdown_calls: list[float] = []

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    async def fake_shutdown(grace_period_seconds: float) -> None:
        shutdown_calls.append(grace_period_seconds)

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)
    monkeypatch.setattr(orchestrator, "shutdown", fake_shutdown)

    app = create_app()
    with TestClient(app):
        pass

    assert shutdown_calls == [15]
