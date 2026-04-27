"""Built-in tool definitions and validation."""

from __future__ import annotations

import ipaddress
import json
import shlex
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import AnyHttpUrl, BaseModel, Field, ValidationError

from secure_mcp.config import Settings
from secure_mcp.errors import ToolValidationError
from secure_mcp.schemas import (
    HookBinding,
    HookFailureMode,
    NetworkPolicy,
    ResourceProfile,
    ToolDefinition,
)

ALLOWED_SHELL_COMMANDS = {
    "cat",
    "date",
    "echo",
    "head",
    "ls",
    "printf",
    "pwd",
    "tail",
    "whoami",
}


class RunPythonArgs(BaseModel):
    code: str = Field(min_length=1, max_length=8_000)


class RunShellArgs(BaseModel):
    command: str = Field(min_length=1, max_length=1_024)


class HTTPFetchArgs(BaseModel):
    url: AnyHttpUrl
    method: Literal["GET"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)


ARGUMENT_MODELS: dict[str, type[BaseModel]] = {
    "run_python": RunPythonArgs,
    "run_shell": RunShellArgs,
    "http_fetch": HTTPFetchArgs,
}


def validate_arguments(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    model = ARGUMENT_MODELS[tool_name]
    try:
        return model.model_validate(arguments).model_dump(mode="json")
    except ValidationError as exc:
        raise ToolValidationError(f"Invalid arguments for {tool_name}") from exc


def compute_required_capabilities(
    tool_name: str, arguments: dict[str, Any]
) -> set[str]:
    if tool_name == "run_python":
        return {"tool:python"}
    if tool_name == "run_shell":
        return {"tool:shell"}
    if tool_name == "http_fetch":
        url = str(arguments["url"])
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if scheme not in {"http", "https"}:
            raise ToolValidationError(
                f"Unsupported URL scheme for http_fetch: {scheme}"
            )
        if not host:
            raise ToolValidationError("http_fetch requires a URL with a hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ToolValidationError(
                "http_fetch requires a DNS hostname, not a literal IP address"
            )
        return {"tool:http_fetch", f"network:egress:{scheme}", f"network:domain:{host}"}
    raise ToolValidationError(f"Unknown tool for capability resolution: {tool_name}")


def build_command(tool_name: str, arguments: dict[str, Any]) -> list[str]:
    if tool_name == "run_python":
        return ["python", "-c", arguments["code"]]
    if tool_name == "run_shell":
        tokens = shlex.split(arguments["command"])
        if not tokens:
            raise ToolValidationError("Shell command cannot be empty")
        if tokens[0] not in ALLOWED_SHELL_COMMANDS:
            raise ToolValidationError(f"Command '{tokens[0]}' is not in the allowlist")
        return tokens
    if tool_name == "http_fetch":
        parsed = urlparse(str(arguments["url"]))
        host = (parsed.hostname or "").lower()
        script = "\n".join(
            [
                "import json",
                "import sys",
                "import urllib.parse",
                "import urllib.request",
                f"url = {json.dumps(str(arguments['url']))}",
                f"allowed_host = {json.dumps(host)}",
                f"headers = json.loads({json.dumps(json.dumps(arguments.get('headers', {})))})",
                "parsed = urllib.parse.urlparse(url)",
                "host = (parsed.hostname or '').lower()",
                "if host != allowed_host:",
                "    raise SystemExit('target host is not permitted')",
                "class NoRedirect(urllib.request.HTTPRedirectHandler):",
                "    def redirect_request(self, req, fp, code, msg, headers, newurl):",
                "        raise RuntimeError('redirects are not allowed for http_fetch')",
                "request = urllib.request.Request(url, headers=headers, method='GET')",
                "opener = urllib.request.build_opener(NoRedirect)",
                "response = opener.open(request, timeout=10)",
                "sys.stdout.write(response.read(4096).decode('utf-8', errors='replace'))",
                "response.close()",
            ]
        )
        return [
            "python",
            "-c",
            script,
        ]
    raise ToolValidationError(f"Unknown tool for command rendering: {tool_name}")


def build_builtin_registry(settings: Settings) -> list[ToolDefinition]:
    hooks = [
        HookBinding(name="deadline", failure_mode=HookFailureMode.FAIL),
        HookBinding(name="sandbox_policy", failure_mode=HookFailureMode.FAIL),
        HookBinding(name="policy_enforcement", failure_mode=HookFailureMode.FAIL),
        HookBinding(name="audit_enrichment", failure_mode=HookFailureMode.CONTINUE),
    ]
    return [
        ToolDefinition(
            name="run_python",
            description="Execute a constrained Python snippet in an isolated container.",
            input_schema=RunPythonArgs.model_json_schema(),
            image=settings.python_image,
            command=["python", "-c"],
            timeout_s=5,
            capabilities_required={"tool:python"},
            resource_profile=ResourceProfile(
                cpus=0.5, memory_limit_mb=128, pids_limit=64
            ),
            network_policy=NetworkPolicy.DISABLED,
            hook_chain=hooks,
        ),
        ToolDefinition(
            name="run_shell",
            description="Execute an allowlisted shell command in an isolated container.",
            input_schema=RunShellArgs.model_json_schema(),
            image=settings.shell_image,
            command=[],
            timeout_s=5,
            capabilities_required={"tool:shell"},
            resource_profile=ResourceProfile(
                cpus=0.25, memory_limit_mb=64, pids_limit=32
            ),
            network_policy=NetworkPolicy.DISABLED,
            hook_chain=hooks,
        ),
        ToolDefinition(
            name="http_fetch",
            description="Fetch an HTTP or HTTPS resource in an isolated container.",
            input_schema=HTTPFetchArgs.model_json_schema(),
            image=settings.http_image,
            command=["python", "-c"],
            timeout_s=10,
            capabilities_required={"tool:http_fetch"},
            resource_profile=ResourceProfile(
                cpus=0.25, memory_limit_mb=64, pids_limit=32
            ),
            network_policy=NetworkPolicy.EGRESS,
            hook_chain=hooks,
        ),
    ]
