from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from secure_mcp.audit import AuditLogger
from secure_mcp.schemas import AuditEvent


def _event(request_id: str, timestamp: datetime) -> AuditEvent:
    return AuditEvent(
        request_id=request_id,
        caller_id="tester",
        session_id="session-1",
        tool_name="run_python",
        timestamp=timestamp,
        decision="allowed",
        capabilities_used=["tool:python"],
        effective_capabilities=["tool:python"],
    )


def test_audit_logger_indexes_events_by_request_id(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    logger = AuditLogger(log_path)
    started_at = datetime.now(UTC)

    logger.record(_event("request-a", started_at))
    logger.record(_event("request-a", started_at + timedelta(seconds=1)))
    logger.record(_event("request-b", started_at + timedelta(seconds=2)))

    request_a_events = logger.events_for_request("request-a")

    assert [event.request_id for event in request_a_events] == [
        "request-a",
        "request-a",
    ]
    assert log_path.with_suffix(".log.idx.sqlite").exists()

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    second_payload = json.loads(lines[1])

    assert (
        second_payload["previous_event_hash"]
        == hashlib.sha256(lines[0].encode("utf-8")).hexdigest()
    )
    assert second_payload["event_hash"]


def test_audit_logger_reuses_indexed_state_after_restart(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    logger = AuditLogger(log_path)
    started_at = datetime.now(UTC)

    logger.record(_event("request-a", started_at))

    restarted = AuditLogger(log_path)
    restarted._last_line_hash_from_tail = lambda _handle: (_ for _ in ()).throw(
        AssertionError("tail scan used")
    )  # type: ignore[method-assign]
    restarted.record(_event("request-b", started_at + timedelta(seconds=1)))

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    payload = json.loads(lines[1])

    assert payload["request_id"] == "request-b"
    assert (
        payload["previous_event_hash"]
        == hashlib.sha256(lines[0].encode("utf-8")).hexdigest()
    )
