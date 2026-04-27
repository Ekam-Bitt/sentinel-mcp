"""Application configuration."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from secure_mcp.schemas import (
    CapabilityToken,
    NetworkPolicy,
    PolicyLayer,
    ResourceProfile,
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SECURE_MCP_", env_file=".env", extra="ignore"
    )

    app_name: str = "Secure MCP Tool Execution Platform"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "info"
    mcp_mount_path: str = "/mcp"
    execution_auth_mode: str = "local-only"
    execution_bearer_token: str | None = None
    admin_api_token: str | None = None
    audit_log_path: Path = Path(".secure-mcp/audit.log")
    token_store_path: Path = Path(".secure-mcp/capability_tokens.db")
    controls_store_path: Path = Path(".secure-mcp/execution_controls.db")
    policy_file: Path = Path("config/policy.example.yaml")
    python_image: str = "python:3.12-alpine"
    shell_image: str = "alpine:3.20"
    http_image: str = "python:3.12-alpine"
    proxy_image: str = "python:3.12-alpine"
    baseline_cpus: float = 0.5
    baseline_memory_limit_mb: int = 128
    baseline_pids_limit: int = 64
    request_size_limit_bytes: int = 32_768
    max_concurrent_executions: int = 4
    max_concurrent_per_session: int = 2
    session_rate_limit: int = 20
    session_rate_limit_window_seconds: int = 60
    lease_ttl_seconds: int = 30
    lease_heartbeat_interval_seconds: int = 5
    shutdown_grace_period_seconds: int = 15
    sandbox_output_limit_bytes: int = 65_536
    enforce_capability_tokens_for_network: bool = True
    enable_redis_features: bool = False
    redis_url: str | None = None

    @model_validator(mode="after")
    def _validate_auth_configuration(self) -> Settings:
        allowed_modes = {"disabled", "local-only", "bearer"}
        if self.execution_auth_mode not in allowed_modes:
            raise ValueError(
                "execution_auth_mode must be one of: disabled, local-only, bearer"
            )
        if (
            self.execution_auth_mode == "bearer"
            and self.resolved_execution_bearer_token is None
        ):
            raise ValueError(
                "execution_auth_mode='bearer' requires SECURE_MCP_EXECUTION_BEARER_TOKEN "
                "or SECURE_MCP_ADMIN_API_TOKEN"
            )
        if self.lease_ttl_seconds <= 0:
            raise ValueError("lease_ttl_seconds must be greater than zero")
        if self.lease_heartbeat_interval_seconds <= 0:
            raise ValueError(
                "lease_heartbeat_interval_seconds must be greater than zero"
            )
        if self.lease_heartbeat_interval_seconds >= self.lease_ttl_seconds:
            raise ValueError(
                "lease_heartbeat_interval_seconds must be less than lease_ttl_seconds"
            )
        if self.shutdown_grace_period_seconds <= 0:
            raise ValueError("shutdown_grace_period_seconds must be greater than zero")
        return self

    @property
    def resolved_execution_bearer_token(self) -> str | None:
        return self.execution_bearer_token or self.admin_api_token

    def load_policy_document(self) -> dict[str, Any]:
        if not self.policy_file.exists():
            return {}
        return yaml.safe_load(self.policy_file.read_text()) or {}

    def default_baseline_policy(self) -> PolicyLayer:
        return PolicyLayer(
            allowed_capabilities={
                "tool:python",
                "tool:shell",
                "tool:http_fetch",
                "network:egress:http",
                "network:egress:https",
                "network:domain:www.google.com",
            },
            resource_profile=ResourceProfile(
                cpus=self.baseline_cpus,
                memory_limit_mb=self.baseline_memory_limit_mb,
                pids_limit=self.baseline_pids_limit,
            ),
            network_policy=NetworkPolicy.DISABLED,
        )

    def load_tool_policies(self) -> dict[str, PolicyLayer]:
        data = self.load_policy_document().get("tool_policies", {})
        return {
            name: PolicyLayer.model_validate(config) for name, config in data.items()
        }

    def load_capability_tokens(self) -> dict[str, CapabilityToken]:
        data = self.load_policy_document().get("capability_tokens", {})
        resolved: dict[str, CapabilityToken] = {}
        for name, config in data.items():
            token_config = dict(config)
            token_config["token"] = self._resolve_secret_value(
                str(token_config["token"])
            )
            resolved[name] = CapabilityToken.model_validate(token_config)
        return resolved

    def load_baseline_policy(self) -> PolicyLayer:
        data = self.load_policy_document().get("baseline_policy")
        if not data:
            return self.default_baseline_policy()
        return PolicyLayer.model_validate(data)

    def _resolve_secret_value(self, raw_value: str) -> str:
        if raw_value.startswith("env:"):
            env_name = raw_value.removeprefix("env:").strip()
            if not env_name:
                raise ValueError(
                    "Capability token env reference is missing a variable name"
                )
            value = os.getenv(env_name)
            if value is None or value == "":
                raise ValueError(
                    f"Capability token env reference '{env_name}' is not set"
                )
            return value
        if raw_value.startswith("file:"):
            file_name = raw_value.removeprefix("file:").strip()
            if not file_name:
                raise ValueError("Capability token file reference is missing a path")
            secret_path = Path(file_name)
            if not secret_path.is_absolute():
                secret_path = self.policy_file.parent / secret_path
            try:
                value = secret_path.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise ValueError(
                    f"Capability token file reference '{secret_path}' could not be read"
                ) from exc
            if not value:
                raise ValueError(
                    f"Capability token file reference '{secret_path}' is empty"
                )
            return value
        return raw_value


@lru_cache
def get_settings() -> Settings:
    return Settings()
