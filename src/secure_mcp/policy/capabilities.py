"""Capability parsing and matching helpers."""

from __future__ import annotations

from pathlib import PurePosixPath


def normalize_capability(capability: str) -> str:
    parts = capability.split(":", 2)
    if len(parts) < 2:
        raise ValueError(f"Malformed capability: {capability}")
    if parts[0] == "fs":
        if len(parts) != 3:
            raise ValueError(f"Filesystem capability must include a path: {capability}")
        action, path_expr = parts[1], parts[2]
        if not action:
            raise ValueError(f"Filesystem capability missing action: {capability}")
        normalized_path = _normalize_path_expr(path_expr)
        return f"fs:{action}:{normalized_path}"
    if len(parts) == 2:
        return capability.strip()
    return ":".join(part.strip() for part in parts)


def capability_allows(pattern: str, capability: str) -> bool:
    normalized_pattern = normalize_capability(pattern)
    normalized_capability = normalize_capability(capability)

    if normalized_pattern == normalized_capability:
        return True

    pattern_parts = normalized_pattern.split(":", 2)
    capability_parts = normalized_capability.split(":", 2)

    if pattern_parts[0] != capability_parts[0]:
        return False

    if pattern_parts[0] == "fs":
        return _filesystem_match(normalized_pattern, normalized_capability)

    return normalized_pattern.endswith(":*") and normalized_capability.startswith(
        normalized_pattern[:-1]
    )


def _normalize_path_expr(path_expr: str) -> str:
    wildcard_suffix = ""
    base_expr = path_expr
    if path_expr.endswith("/**"):
        wildcard_suffix = "/**"
        base_expr = path_expr[:-3]
    elif path_expr.endswith("/*"):
        wildcard_suffix = "/*"
        base_expr = path_expr[:-2]

    path = PurePosixPath(base_expr)
    normalized = str(path)
    if ".." in path.parts:
        raise ValueError(f"Path traversal is not allowed: {path_expr}")
    if not normalized.startswith("/"):
        raise ValueError(f"Filesystem capability must use absolute paths: {path_expr}")
    return f"{normalized}{wildcard_suffix}"


def _filesystem_match(pattern: str, capability: str) -> bool:
    _, pattern_action, pattern_path = pattern.split(":", 2)
    _, capability_action, capability_path = capability.split(":", 2)
    if pattern_action != capability_action:
        return False
    if pattern_path.endswith("/**"):
        prefix = pattern_path[:-3].rstrip("/")
        return capability_path == prefix or capability_path.startswith(f"{prefix}/")
    if pattern_path.endswith("/*"):
        prefix = pattern_path[:-2].rstrip("/")
        if not capability_path.startswith(f"{prefix}/"):
            return False
        remainder = capability_path[len(prefix) + 1 :]
        return remainder != "" and "/" not in remainder
    return pattern_path == capability_path
