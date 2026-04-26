"""Application configuration."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from secure_mcp.schemas import CapabilityToken, NetworkPolicy, PolicyLayer, ResourceProfile


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECURE_MCP_", env_file=".env", extra="ignore")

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
        if self.execution_auth_mode == "bearer" and self.resolved_execution_bearer_token is None:
            raise ValueError(
                "execution_auth_mode='bearer' requires SECURE_MCP_EXECUTION_BEARER_TOKEN "
                "or SECURE_MCP_ADMIN_API_TOKEN"
            )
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
        return {name: PolicyLayer.model_validate(config) for name, config in data.items()}

    def load_capability_tokens(self) -> dict[str, CapabilityToken]:
        data = self.load_policy_document().get("capability_tokens", {})
        return {name: CapabilityToken.model_validate(config) for name, config in data.items()}

    def load_baseline_policy(self) -> PolicyLayer:
        data = self.load_policy_document().get("baseline_policy")
        if not data:
            return self.default_baseline_policy()
        return PolicyLayer.model_validate(data)


@lru_cache
def get_settings() -> Settings:
    return Settings()
