from __future__ import annotations

import pytest

from secure_mcp.policy import capability_allows, normalize_capability


def test_normalize_capability_rejects_traversal() -> None:
    with pytest.raises(ValueError, match="Path traversal is not allowed"):
        normalize_capability("fs:read:/tmp/../etc/passwd")


def test_filesystem_recursive_match() -> None:
    assert capability_allows("fs:read:/data/**", "fs:read:/data/reports/summary.txt")
    assert not capability_allows("fs:read:/data/*", "fs:read:/data/reports/summary.txt")
