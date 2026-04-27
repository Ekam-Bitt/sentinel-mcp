from __future__ import annotations

from fastapi.testclient import TestClient

from secure_mcp.app import create_app


def test_root_and_tools_listing(monkeypatch, runtime) -> None:
    orchestrator, registry, _executor = runtime

    async def fake_build_runtime(_settings):
        return orchestrator, registry

    monkeypatch.setattr("secure_mcp.app.build_runtime", fake_build_runtime)

    app = create_app()
    with TestClient(app) as client:
        root = client.get("/")
        tools = client.get("/admin/tools")
        tokens = client.get("/admin/tokens")

    assert root.status_code == 200
    assert root.json()["mcp_path"] == "/mcp"
    assert tools.status_code == 200
    assert tokens.status_code == 200
    assert {tool["name"] for tool in tools.json()} == {
        "run_python",
        "run_shell",
        "http_fetch",
    }
