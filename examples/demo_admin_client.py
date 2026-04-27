"""Minimal admin API demo client."""

from __future__ import annotations

import json

import httpx

BASE_URL = "http://127.0.0.1:8000"


def call_admin(tool_name: str, arguments: dict) -> dict:
    response = httpx.post(
        f"{BASE_URL}/admin/execute",
        json={
            "tool_name": tool_name,
            "arguments": arguments,
            "caller_id": "demo-admin-client",
            "session_id": "demo-admin-session",
        },
        timeout=20.0,
    )
    response.raise_for_status()
    return response.json()


def main() -> None:
    print("== admin health ==")
    print(httpx.get(f"{BASE_URL}/admin/healthz", timeout=10.0).json())

    print("\n== run_python ==")
    print(
        json.dumps(
            call_admin("run_python", {"code": "print('hello from sandbox')"}), indent=2
        )
    )

    print("\n== run_shell ==")
    print(
        json.dumps(call_admin("run_shell", {"command": "echo hello-shell"}), indent=2)
    )

    print("\n== http_fetch (without token, expected rejection) ==")
    print(
        json.dumps(
            call_admin("http_fetch", {"url": "https://www.google.com", "headers": {}}),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
