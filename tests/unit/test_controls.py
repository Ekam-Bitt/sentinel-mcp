from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from secure_mcp.errors import ConcurrencyLimitError, ControlPlaneBusyError
from secure_mcp.orchestrator.controls import ExecutionControls


@pytest.mark.asyncio
async def test_execution_controls_prune_stale_sessions(monkeypatch, tmp_path: Path) -> None:
    current_time = [0.0]
    monkeypatch.setattr("secure_mcp.orchestrator.controls.time.time", lambda: current_time[0])

    controls = ExecutionControls(
        store_path=tmp_path / "execution_controls.db",
        max_concurrent_executions=4,
        max_concurrent_per_session=2,
        session_rate_limit=5,
        session_rate_limit_window_seconds=1,
    )

    await controls.acquire("session-a")
    await controls.release("session-a")
    await controls.acquire("session-b")
    await controls.release("session-b")

    assert controls.tracked_session_count() == 2

    current_time[0] = 2.0
    await controls.acquire("session-fresh")
    await controls.release("session-fresh")

    assert controls.tracked_session_count() == 1


@pytest.mark.asyncio
async def test_execution_controls_share_limits_across_instances(tmp_path: Path) -> None:
    store_path = tmp_path / "execution_controls.db"
    first = ExecutionControls(
        store_path=store_path,
        max_concurrent_executions=1,
        max_concurrent_per_session=1,
        session_rate_limit=5,
        session_rate_limit_window_seconds=60,
    )
    second = ExecutionControls(
        store_path=store_path,
        max_concurrent_executions=1,
        max_concurrent_per_session=1,
        session_rate_limit=5,
        session_rate_limit_window_seconds=60,
    )

    snapshot = await first.acquire("shared-session")
    with pytest.raises(ConcurrencyLimitError) as exc_info:
        await second.acquire("other-session")

    assert "Global concurrency limit reached" in str(exc_info.value)
    await first.release("shared-session", snapshot.lease_id)


@pytest.mark.asyncio
async def test_execution_controls_surface_retryable_busy_error_on_sqlite_lock(tmp_path: Path) -> None:
    store_path = tmp_path / "execution_controls.db"
    controls = ExecutionControls(
        store_path=store_path,
        max_concurrent_executions=2,
        max_concurrent_per_session=2,
        session_rate_limit=5,
        session_rate_limit_window_seconds=60,
        sqlite_busy_timeout_seconds=0.01,
        lock_retry_attempts=1,
        retry_base_delay_seconds=0.001,
        retry_jitter_seconds=0.0,
    )

    locking_conn = sqlite3.connect(store_path, timeout=0.01, isolation_level=None)
    try:
        locking_conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(ControlPlaneBusyError):
            await controls.acquire("busy-session")
    finally:
        locking_conn.rollback()
        locking_conn.close()
