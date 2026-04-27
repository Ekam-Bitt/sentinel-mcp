"""Domain errors used across the service."""


class SecureMCPError(Exception):
    """Base class for platform errors."""


class ToolNotFoundError(SecureMCPError):
    """Raised when a tool name is not registered."""


class ToolValidationError(SecureMCPError):
    """Raised when tool arguments are invalid."""


class PolicyViolationError(SecureMCPError):
    """Raised when the resolved policy denies execution."""


class HookExecutionError(SecureMCPError):
    """Raised when a fail-closed hook rejects a request."""


class SandboxExecutionError(SecureMCPError):
    """Raised when sandbox execution cannot complete successfully."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "sandbox.execution_failed",
        retryable: bool = True,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.details = details or {}


class RateLimitExceededError(SecureMCPError):
    """Raised when a session exceeds the configured request quota."""


class ConcurrencyLimitError(SecureMCPError):
    """Raised when global or per-session concurrency caps are reached."""


class CapabilityTokenError(SecureMCPError):
    """Raised when a capability token is required, invalid, or insufficient."""


class CapabilityTokenSessionScopeError(CapabilityTokenError):
    """Raised when a token is used outside its configured session scope."""


class ControlPlaneBusyError(ConcurrencyLimitError):
    """Raised when the shared execution-control backend is temporarily locked."""
