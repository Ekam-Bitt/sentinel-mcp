"""Small CLI wrapper for local demos and smoke checks."""

from __future__ import annotations

import argparse
import json
import os

import anyio
import docker
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def _admin_headers(admin_token: str | None) -> dict[str, str]:
    if not admin_token:
        return {}
    return {"authorization": f"Bearer {admin_token}"}


def _admin_post(base_url: str, payload: dict, admin_token: str | None) -> dict:
    response = httpx.post(
        f"{base_url}/admin/execute",
        json=payload,
        headers=_admin_headers(admin_token),
        timeout=20.0,
    )
    response.raise_for_status()
    return response.json()


def _admin_get(path: str, base_url: str, admin_token: str | None) -> dict | list[dict]:
    response = httpx.get(
        f"{base_url}{path}", headers=_admin_headers(admin_token), timeout=20.0
    )
    response.raise_for_status()
    return response.json()


def _admin_post_raw(path: str, base_url: str, admin_token: str | None) -> dict:
    response = httpx.post(
        f"{base_url}{path}", headers=_admin_headers(admin_token), timeout=20.0
    )
    response.raise_for_status()
    return response.json()


def _request_id_from_ref(value: str) -> str:
    return value.split(":", 1)[0]


async def _mcp_run_python(base_url: str, session_id: str, caller_id: str) -> dict:
    return await _mcp_run_python_with_auth(base_url, session_id, caller_id, None)


async def _mcp_run_python_with_auth(
    base_url: str,
    session_id: str,
    caller_id: str,
    admin_token: str | None,
) -> dict:
    async with httpx.AsyncClient(
        headers=_admin_headers(admin_token), timeout=20.0
    ) as http_client:
        async with streamable_http_client(
            f"{base_url}/mcp/", http_client=http_client
        ) as streams:
            read_stream, write_stream, _session_id = streams
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(
                    "run_python",
                    {
                        "code": "print('hello from mcp cli')",
                        "session_id": session_id,
                        "caller_id": caller_id,
                    },
                )
                return result.model_dump(mode="json")


def _cmd_admin_python(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            _admin_post(
                args.base_url,
                {
                    "tool_name": "run_python",
                    "arguments": {"code": args.code},
                    "caller_id": args.caller_id,
                    "session_id": args.session_id,
                },
                args.admin_token,
            ),
            indent=2,
        )
    )


def _cmd_admin_shell(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            _admin_post(
                args.base_url,
                {
                    "tool_name": "run_shell",
                    "arguments": {"command": args.command},
                    "caller_id": args.caller_id,
                    "session_id": args.session_id,
                },
                args.admin_token,
            ),
            indent=2,
        )
    )


def _cmd_admin_http(args: argparse.Namespace) -> None:
    payload = {
        "tool_name": "http_fetch",
        "arguments": {"url": args.url, "headers": {}},
        "caller_id": args.caller_id,
        "session_id": args.session_id,
        "capability_token": args.capability_token,
    }
    print(json.dumps(_admin_post(args.base_url, payload, args.admin_token), indent=2))


def _cmd_mcp_demo(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            anyio.run(
                _mcp_run_python_with_auth,
                args.base_url,
                args.session_id,
                args.caller_id,
                args.admin_token,
            ),
            indent=2,
        )
    )


def _cmd_pull_images(_args: argparse.Namespace) -> None:
    client = docker.from_env()
    for image in ("python:3.12-alpine", "alpine:3.20"):
        print(f"Pulling {image}...")
        client.images.pull(image)


def _cmd_token_list(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            _admin_get("/admin/tokens", args.base_url, args.admin_token), indent=2
        )
    )


def _cmd_token_rotate(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            _admin_post_raw(
                f"/admin/tokens/{args.token_id}/rotate", args.base_url, args.admin_token
            ),
            indent=2,
        )
    )


def _cmd_token_revoke(args: argparse.Namespace) -> None:
    print(
        json.dumps(
            _admin_post_raw(
                f"/admin/tokens/{args.token_id}/revoke", args.base_url, args.admin_token
            ),
            indent=2,
        )
    )


def _cmd_audit_search(args: argparse.Namespace) -> None:
    request_id = _request_id_from_ref(args.request_ref)
    print(
        json.dumps(
            _admin_get(f"/admin/audit/{request_id}", args.base_url, args.admin_token),
            indent=2,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secure-mcp-demo")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--session-id", default="cli-session")
    parser.add_argument("--caller-id", default="cli-demo")
    parser.add_argument(
        "--admin-token",
        default=os.getenv("SECURE_MCP_EXECUTION_BEARER_TOKEN")
        or os.getenv("SECURE_MCP_ADMIN_API_TOKEN"),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    admin_python = subparsers.add_parser("admin-python")
    admin_python.add_argument("--code", default="print('hello from admin cli')")
    admin_python.set_defaults(func=_cmd_admin_python)

    admin_shell = subparsers.add_parser("admin-shell")
    admin_shell.add_argument("--command", default="echo hello-shell-cli")
    admin_shell.set_defaults(func=_cmd_admin_shell)

    admin_http = subparsers.add_parser("admin-http")
    admin_http.add_argument("--url", default="https://www.google.com")
    admin_http.add_argument(
        "--capability-token", default=os.getenv("SECURE_MCP_DEMO_NETWORK_TOKEN")
    )
    admin_http.set_defaults(func=_cmd_admin_http)

    mcp_demo = subparsers.add_parser("mcp-python")
    mcp_demo.set_defaults(func=_cmd_mcp_demo)

    pull_images = subparsers.add_parser("pull-images")
    pull_images.set_defaults(func=_cmd_pull_images)

    token_list = subparsers.add_parser("token-list")
    token_list.set_defaults(func=_cmd_token_list)

    token_rotate = subparsers.add_parser("token-rotate")
    token_rotate.add_argument("token_id")
    token_rotate.set_defaults(func=_cmd_token_rotate)

    token_revoke = subparsers.add_parser("token-revoke")
    token_revoke.add_argument("token_id")
    token_revoke.set_defaults(func=_cmd_token_revoke)

    audit_search = subparsers.add_parser("audit-search")
    audit_search.add_argument(
        "request_ref", help="Request ID or audit_ref from a prior execution"
    )
    audit_search.set_defaults(func=_cmd_audit_search)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)
