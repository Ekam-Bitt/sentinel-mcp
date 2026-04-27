"""Shared Pydantic models for the platform."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from copy import deepcopy
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    field_serializer,
    field_validator,
)


def _freeze_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze_value(item) for key, item in value.items()}
        )
    if isinstance(value, tuple):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, list):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, frozenset):
        return frozenset(_freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(item) for item in value)
    return deepcopy(value)


def _thaw_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _thaw_value(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_value(item) for item in value]
    if isinstance(value, frozenset):
        return [_thaw_value(item) for item in value]
    return deepcopy(value)


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)


class FrozenMapping(Mapping[str, Any]):
    def __init__(self, value: Mapping[str, Any] | None = None) -> None:
        payload = value or {}
        self._data = MappingProxyType(
            {str(key): _freeze_value(item) for key, item in payload.items()}
        )

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def to_dict(self) -> dict[str, Any]:
        return _thaw_value(self._data)


class NetworkPolicy(StrEnum):
    DISABLED = "disabled"
    EGRESS = "egress"


class EgressStrategy(StrEnum):
    NONE = "none"
    PROXY = "proxy"


class HookFailureMode(StrEnum):
    FAIL = "fail"
    CONTINUE = "continue"


class ExecutionStatus(StrEnum):
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"
    TIMED_OUT = "timed_out"


class ErrorCategory(StrEnum):
    VALIDATION = "validation"
    POLICY = "policy"
    TOKEN = "token"
    RATE_LIMIT = "rate_limit"
    CONCURRENCY = "concurrency"
    SANDBOX = "sandbox"
    HOOK = "hook"
    TOOL = "tool"


class IncidentSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ResourceProfile(FrozenModel):
    cpus: float = Field(default=0.5, gt=0)
    memory_limit_mb: int = Field(default=128, gt=0)
    pids_limit: int = Field(default=64, gt=0)


class HookBinding(FrozenModel):
    name: str
    failure_mode: HookFailureMode = HookFailureMode.FAIL


class PolicyLayer(FrozenModel):
    allowed_capabilities: frozenset[str] = Field(default_factory=frozenset)
    resource_profile: ResourceProfile | None = None
    network_policy: NetworkPolicy = NetworkPolicy.DISABLED


class CapabilityToken(FrozenModel):
    token_id: str
    token: str
    description: str = ""
    allowed_capabilities: frozenset[str] = Field(default_factory=frozenset)
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    session_prefix: str | None = None
    expires_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class CapabilityTokenInventory(FrozenModel):
    token_id: str
    description: str = ""
    allowed_capabilities: tuple[str, ...] = Field(default_factory=tuple)
    allowed_tools: tuple[str, ...] = Field(default_factory=tuple)
    session_prefix: str | None = None
    expires_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    active: bool = True


class CapabilityTokenRotationResult(FrozenModel):
    token_id: str
    token: str
    inventory: CapabilityTokenInventory


class ToolDefinition(FrozenModel):
    name: str
    description: str
    input_schema: dict[str, Any]
    executor_kind: str = "docker"
    image: str
    command: tuple[str, ...]
    timeout_s: int = Field(default=5, gt=0)
    capabilities_required: frozenset[str] = Field(default_factory=frozenset)
    resource_profile: ResourceProfile = Field(default_factory=ResourceProfile)
    network_policy: NetworkPolicy = NetworkPolicy.DISABLED
    hook_chain: tuple[HookBinding, ...] = Field(default_factory=tuple)


class ExecutionRequest(FrozenModel):
    request_id: str
    tool_name: str
    arguments: FrozenMapping
    caller_id: str = "anonymous"
    session_id: str = "default"
    requested_capabilities: frozenset[str] = Field(default_factory=frozenset)
    capability_token: str | None = None
    deadline: datetime | None = None

    @field_validator("arguments", mode="before")
    @classmethod
    def _freeze_arguments(cls, value: Any) -> Mapping[str, Any]:
        payload = value or {}
        if not isinstance(payload, Mapping):
            raise TypeError("Execution request arguments must be a mapping")
        return FrozenMapping(payload)

    @field_serializer("arguments")
    def _serialize_arguments(self, value: FrozenMapping) -> dict[str, Any]:
        return value.to_dict()


class SandboxConfig(FrozenModel):
    image: str
    command: tuple[str, ...]
    timeout_s: int
    resource_profile: ResourceProfile
    network_disabled: bool = True
    egress_strategy: EgressStrategy = EgressStrategy.NONE
    egress_allowlist: tuple[str, ...] = Field(default_factory=tuple)
    user: str = "65534:65534"
    read_only_rootfs: bool = True
    tmpfs: tuple[str, ...] = Field(
        default_factory=lambda: ("/tmp:rw,noexec,nosuid,size=64m",)  # noqa: S108
    )
    cap_drop: tuple[str, ...] = Field(default_factory=lambda: ("ALL",))


class PolicyDecision(FrozenModel):
    allowed: bool
    code: str = "policy.decision"
    reason: str
    details: dict[str, Any] = Field(default_factory=dict)


class PolicySet(FrozenModel):
    baseline_policy: PolicyLayer
    tool_policy: PolicyLayer
    request_override_policy: PolicyLayer
    resolved_capabilities: frozenset[str] = Field(default_factory=frozenset)
    effective_resource_profile: ResourceProfile
    effective_network_policy: NetworkPolicy


class ExecutionContext(FrozenModel):
    request: ExecutionRequest
    tool: ToolDefinition
    policy: PolicySet
    capability_set: frozenset[str]
    sandbox_config: SandboxConfig
    token_id: str | None = None
    _trace_metadata: dict[str, Any] = PrivateAttr(default_factory=dict)

    def __init__(self, **data: Any) -> None:
        trace_metadata = _thaw_value(_freeze_value(data.pop("trace_metadata", {})))
        super().__init__(**data)
        object.__setattr__(self, "_trace_metadata", trace_metadata)

    @property
    def trace_metadata(self) -> dict[str, Any]:
        return deepcopy(self._trace_metadata)

    def set_trace_value(self, key: str, value: Any) -> None:
        self._trace_metadata[key] = _thaw_value(_freeze_value(value))

    def merge_trace(self, updates: Mapping[str, Any]) -> None:
        for key, value in updates.items():
            self.set_trace_value(key, value)

    def merge_trace_section(self, key: str, updates: Mapping[str, Any]) -> None:
        current = self._trace_metadata.get(key)
        if current is None:
            current_section: dict[str, Any] = {}
        elif isinstance(current, dict):
            current_section = deepcopy(current)
        else:
            raise TypeError(f"Trace metadata section '{key}' is not mergeable")
        for field_name, value in updates.items():
            current_section[field_name] = _thaw_value(_freeze_value(value))
        self._trace_metadata[key] = current_section


class ExecutionError(BaseModel):
    code: str
    category: ErrorCategory
    message: str
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class AuditIncident(BaseModel):
    code: str
    category: ErrorCategory
    severity: IncidentSeverity
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class ExecutionResult(BaseModel):
    status: ExecutionStatus
    output: str = ""
    stderr: str = ""
    exit_code: int | None = None
    duration_ms: int = 0
    output_truncated: bool = False
    stderr_truncated: bool = False
    output_bytes_captured: int = 0
    stderr_bytes_captured: int = 0
    policy_decisions: list[PolicyDecision] = Field(default_factory=list)
    error: ExecutionError | None = None
    audit_ref: str | None = None


class AuditEvent(BaseModel):
    schema_version: str = "1.0"
    previous_event_hash: str | None = None
    event_hash: str | None = None
    request_id: str
    caller_id: str
    session_id: str
    tool_name: str
    timestamp: datetime
    decision: str
    token_id: str | None = None
    capabilities_used: list[str] = Field(default_factory=list)
    requested_capabilities: list[str] = Field(default_factory=list)
    effective_capabilities: list[str] = Field(default_factory=list)
    policy_decision_trace: list[PolicyDecision] = Field(default_factory=list)
    trace_metadata: dict[str, Any] = Field(default_factory=dict)
    sandbox_settings: dict[str, Any] = Field(default_factory=dict)
    outcome: dict[str, Any] = Field(default_factory=dict)
    incident: AuditIncident | None = None
