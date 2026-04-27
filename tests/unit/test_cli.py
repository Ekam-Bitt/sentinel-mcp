from __future__ import annotations

import json

from secure_mcp.cli import build_parser


def test_audit_search_cli_uses_request_id_from_audit_ref(monkeypatch, capsys) -> None:
    calls: list[tuple[str, str, str | None]] = []

    def fake_admin_get(path: str, base_url: str, admin_token: str | None):
        calls.append((path, base_url, admin_token))
        return [{"request_id": "request-123", "decision": "allowed"}]

    monkeypatch.setattr("secure_mcp.cli._admin_get", fake_admin_get)

    parser = build_parser()
    args = parser.parse_args(["audit-search", "request-123:2026-04-27T10:00:00+00:00"])
    args.func(args)

    output = json.loads(capsys.readouterr().out)
    assert output[0]["request_id"] == "request-123"
    assert calls == [("/admin/audit/request-123", "http://127.0.0.1:8000", None)]
