"""Shared authentication and exposure policy for execution surfaces."""

from __future__ import annotations

import ipaddress

from fastapi import HTTPException, Request, status

from secure_mcp.config import Settings

_LOCAL_HOST_ALIASES = {"localhost", "testclient", "testserver"}


class RequestAuthenticator:
    """Applies a single auth policy to every execution-capable HTTP surface."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def protects_path(self, path: str) -> bool:
        return self._matches_mount(path, "/admin") or self._matches_mount(
            path, self._settings.mcp_mount_path
        )

    def authenticate_request(self, request: Request) -> None:
        if not self.protects_path(request.url.path):
            return

        mode = self._settings.execution_auth_mode
        if mode == "disabled":
            return
        if mode == "local-only":
            self._require_local_client(request)
            return
        if mode == "bearer":
            self._require_bearer_token(request)
            return
        raise RuntimeError(f"Unsupported execution auth mode: {mode}")

    def _require_local_client(self, request: Request) -> None:
        client = request.client
        if client is None:
            raise self._unauthorized("Local execution access is required")

        host = client.host
        if host in _LOCAL_HOST_ALIASES:
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise self._unauthorized("Local execution access is required")

    def _require_bearer_token(self, request: Request) -> None:
        expected_token = self._settings.resolved_execution_bearer_token
        if not expected_token:
            raise RuntimeError("Bearer auth mode is configured without a bearer token")
        expected_header = f"Bearer {expected_token}"
        if request.headers.get("authorization", "") != expected_header:
            raise self._unauthorized(
                "Execution API authentication required", challenge="Bearer"
            )

    @staticmethod
    def _matches_mount(path: str, prefix: str) -> bool:
        normalized = prefix.rstrip("/") or "/"
        return path == normalized or path.startswith(f"{normalized}/")

    @staticmethod
    def _unauthorized(detail: str, challenge: str | None = None) -> HTTPException:
        headers = {"WWW-Authenticate": challenge} if challenge else None
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers=headers,
        )
